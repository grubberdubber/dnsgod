package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/cobra"

	"github.com/grubberdubber/dnsgod/internal/bulk"
	"github.com/grubberdubber/dnsgod/internal/query"
	"github.com/grubberdubber/dnsgod/internal/resolver"
	"github.com/grubberdubber/dnsgod/internal/scope"
	tsq "github.com/grubberdubber/dnsgod/pkg/typosquat"
)

func parseQType(s string) (uint16, string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return dns.TypeA, "A", nil
	}
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		name := dns.TypeToString[uint16(n)]
		if name == "" {
			name = fmt.Sprintf("TYPE%d", n)
		}
		return uint16(n), name, nil
	}
	name := strings.ToUpper(s)
	if t, ok := dns.StringToType[name]; ok {
		return t, name, nil
	}
	return 0, "", fmt.Errorf("unknown DNS record type %q (use e.g. A, AAAA, MX, TXT, CNAME, NS, SOA, SRV, CAA, DS, DNSKEY, RRSIG, NSEC, TLSA, HTTPS, SVCB, ANY)", s)
}

func newQueryCommand() *cobra.Command {
	var (
		qtype        string
		scopeFlag    string
		resolvers    []string
		port         int
		tcp          bool
		dnssec       bool
		trace        bool
		short        bool
		jsonOut      bool
		allowPrivate bool
		timeout      time.Duration
		dohEndpoint  string
		dotAddr      string
		doqAddr      string
	)
	cmd := &cobra.Command{
		Use:   "query <name> [type]",
		Short: "Dig/delv-style DNS query with DNSSEC validation and delegation trace",
		Long: `Run a single DNS query (dig replacement) with EDNS/DNSSEC support, and
optional DNSSEC chain validation (delv replacement) and suffix delegation
trace (dnsviz-style overview).

Requires an explicit authorized --scope. Use --resolvers to pick the server.`,
		Example: `  dnsgod query example.com A -s example.com
  dnsgod query example.com MX -s example.com -r 1.1.1.1 --short
  dnsgod query example.com A -s example.com --dnssec --trace
  dnsgod query example.com DNSKEY -s example.com --json --tcp`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(args[0])), ".")
			if name == "" {
				return fmt.Errorf("query: name required")
			}
			typeStr := qtype
			if len(args) == 2 {
				typeStr = args[1]
			}
			qt, qtName, err := parseQType(typeStr)
			if err != nil {
				return err
			}
			scopes := splitList([]string{scopeFlag})
			if len(scopes) == 0 {
				return fmt.Errorf("explicit --scope is required for query (authorized domain)")
			}
			guard, err := scope.New(scopes, nil, allowPrivate)
			if err != nil {
				return err
			}
			if err := guard.ValidateDomain(name); err != nil {
				if isIPAddress(name) {
					if ierr := guard.ValidateIP(name); ierr != nil {
						return ierr
					}
				} else {
					return err
				}
			}
			if port <= 0 {
				port = 53
			}
			_ = qtName
			selected := 0
			for _, v := range []string{dohEndpoint, dotAddr, doqAddr} {
				if v != "" {
					selected++
				}
			}
			if selected > 1 {
				return fmt.Errorf("query: --doh, --dot and --doq are mutually exclusive")
			}
			pool := resolver.New(resolver.Config{
				Servers: splitList(resolvers),
				Timeout: timeout,
				TCP:     tcp,
				Port:    port,
				EDNS0:   true,
			})
			var transport resolver.Querier = pool
			serverLabel := strings.Join(pool.Servers(), ", ")
			if dohEndpoint != "" {
				dc := query.NewDoHClient(dohEndpoint, timeout)
				transport = dc
				serverLabel = dc.Endpoint
			} else if dotAddr != "" {
				tc := query.NewDoTClient(dotAddr, timeout)
				transport = tc
				serverLabel = tc.Addr
			} else if doqAddr != "" {
				qc := query.NewDoQClient(doqAddr, timeout)
				transport = qc
				serverLabel = qc.Addr
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout+2*time.Second)
			defer cancel()
			res, err := query.Run(ctx, transport, name, query.Options{
				QType:  qt,
				DNSSEC: dnssec,
				Trace:  trace,
				TCP:    tcp,
			})
			if err != nil {
				return fmt.Errorf("query %s %s: %w", name, qtName, err)
			}
			if serverLabel != "" {
				res.Server = serverLabel
			}
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}
			if short {
				for _, line := range res.Answer {
					fmt.Fprintln(cmd.OutOrStdout(), rrShort(line))
				}
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), ";; ->>HEADER<<- status: %s, id: -; flags: %s\n", res.Rcode, strings.Join(res.Flags, " "))
			fmt.Fprintf(cmd.OutOrStdout(), ";; QUESTION SECTION:\n;%s. IN %s\n", res.Name, res.QType)
			if len(res.Answer) > 0 {
				fmt.Fprintln(cmd.OutOrStdout(), ";; ANSWER SECTION:")
				for _, a := range res.Answer {
					fmt.Fprintln(cmd.OutOrStdout(), a)
				}
			}
			if len(res.Authority) > 0 {
				fmt.Fprintln(cmd.OutOrStdout(), ";; AUTHORITY SECTION:")
				for _, a := range res.Authority {
					fmt.Fprintln(cmd.OutOrStdout(), a)
				}
			}
			if len(res.Additional) > 0 {
				fmt.Fprintln(cmd.OutOrStdout(), ";; ADDITIONAL SECTION:")
				for _, a := range res.Additional {
					fmt.Fprintln(cmd.OutOrStdout(), a)
				}
			}
			if res.DNSSEC != nil {
				fmt.Fprintf(cmd.OutOrStdout(), ";; DNSSEC: %s (%s)\n", res.DNSSEC.Status, res.DNSSEC.Reason)
				for _, c := range res.DNSSEC.Checks {
					fmt.Fprintf(cmd.OutOrStdout(), ";;   check: %s\n", c)
				}
			}
			if len(res.Trace) > 0 {
				fmt.Fprintln(cmd.OutOrStdout(), ";; DELEGATION TRACE:")
				for _, h := range res.Trace {
					line := fmt.Sprintf(";;   %s", h.Zone)
					if len(h.NS) > 0 {
						line += " NS=" + strings.Join(h.NS, ",")
					}
					if len(h.DS) > 0 {
						line += " DS=" + strings.Join(h.DS, ",")
					}
					if h.Error != "" {
						line += " error=" + h.Error
					}
					fmt.Fprintln(cmd.OutOrStdout(), line)
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), ";; Query time: %.1f ms\n", float64(res.DurationNS)/1e6)
			if res.Server != "" {
				fmt.Fprintf(cmd.OutOrStdout(), ";; SERVER: %s\n", res.Server)
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&qtype, "type", "t", "A", "record type (A, AAAA, MX, TXT, CNAME, NS, DS, DNSKEY, ...)")
	fl.StringVarP(&scopeFlag, "scope", "s", "", "authorized domain scope (required)")
	fl.StringSliceVarP(&resolvers, "resolvers", "r", nil, "resolver server(s) IP[:port]")
	fl.IntVar(&port, "port", 53, "resolver port")
	fl.BoolVar(&tcp, "tcp", false, "use TCP")
	fl.BoolVar(&dnssec, "dnssec", false, "set DO bit and validate DNSSEC chain")
	fl.BoolVar(&trace, "trace", false, "show delegation trace (NS/DS at each suffix)")
	fl.BoolVar(&short, "short", false, "short output: answer values only")
	fl.BoolVarP(&jsonOut, "json", "j", false, "JSON output")
	fl.BoolVar(&allowPrivate, "allow-private", false, "allow private/loopback targets and resolvers")
	fl.Var(durationValue{&timeout}, "timeout", "query timeout (default 5s)")
	fl.StringVar(&dohEndpoint, "doh", "", "query over DNS-over-HTTPS endpoint (e.g. https://cloudflare-dns.com/dns-query)")
	fl.StringVar(&dotAddr, "dot", "", "query over DNS-over-TLS server (host or host:853)")
	fl.StringVar(&doqAddr, "doq", "", "query over DNS-over-QUIC server (host or host:853)")
	return cmd
}

func rrShort(line string) string {
	parts := strings.SplitN(line, "\t", 5)
	if len(parts) == 5 {
		return parts[4]
	}
	fields := strings.Fields(line)
	if len(fields) > 4 {
		return strings.Join(fields[4:], " ")
	}
	return line
}

func isIPAddress(s string) bool {
	return net.ParseIP(strings.Trim(s, "[]")) != nil
}

func newTyposquatCommand() *cobra.Command {
	var (
		resolve          bool
		scopeFlag        string
		resolvers        []string
		port             int
		includeSub       bool
		maxPer           int
		jsonOut          bool
		allowPrivate     bool
		timeout          time.Duration
		concurrencyLimit int
	)
	cmd := &cobra.Command{
		Use:   "typosquat <domain>",
		Short: "Generate dnstwist-style lookalike domains, optionally resolve in-scope variants",
		Long: `Generate typosquatting, homoglyph, bitsquatting, omission, repetition,
replacement, transposition, insertion, hyphenation and TLD-swap variants of a
domain. Generation is passive. With --resolve, only variants allowed by an
explicit authorized --scope are queried.`,
		Example: `  dnsgod typosquat example.com
  dnsgod typosquat example.com --include-subdomains --json
  dnsgod typosquat example.com --resolve -s example.com`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(args[0])), ".")
			if domain == "" {
				return fmt.Errorf("typosquat: domain required")
			}
			variants := tsq.Generate(domain, tsq.Options{IncludeSubdomains: includeSub, MaxPerFuzzer: maxPer})
			type row struct {
				Domain  string   `json:"domain"`
				Fuzzer  string   `json:"fuzzer"`
				Unicode string   `json:"unicode,omitempty"`
				Allowed bool     `json:"in_scope,omitempty"`
				IPs     []string `json:"ips,omitempty"`
			}
			rows := make([]row, len(variants))
			for i, v := range variants {
				rows[i] = row{Domain: v.Domain, Fuzzer: v.Fuzzer, Unicode: v.Unicode}
			}
			outOfScope := 0
			if resolve {
				scopes := splitList([]string{scopeFlag})
				if len(scopes) == 0 {
					return fmt.Errorf("--resolve requires an explicit authorized --scope (lookalike domains are third-party targets)")
				}
				guard, err := scope.New(scopes, nil, allowPrivate)
				if err != nil {
					return err
				}
				var hosts []string
				for i := range rows {
					if guard.DomainAllowed(rows[i].Domain) {
						rows[i].Allowed = true
						hosts = append(hosts, rows[i].Domain)
					} else {
						outOfScope++
					}
				}
				if len(hosts) > 0 {
					if port <= 0 {
						port = 53
					}
					pool := resolver.New(resolver.Config{
						Servers: splitList(resolvers), Timeout: timeout, TCP: false, Port: port, EDNS0: true,
					})
					ctx, cancel := context.WithTimeout(context.Background(), timeout+2*time.Second)
					defer cancel()
					results := bulk.Resolve(ctx, pool, hosts, []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME}, concurrencyLimit)
					byHost := map[string][]string{}
					for _, r := range results {
						var vals []string
						for _, t := range []string{"A", "AAAA", "CNAME"} {
							vals = append(vals, r.Records[t]...)
						}
						byHost[r.Host] = vals
					}
					for i := range rows {
						if rows[i].Allowed {
							rows[i].IPs = byHost[rows[i].Domain]
						}
					}
				}
			}
			if jsonOut {
				doc := map[string]any{
					"domain":       domain,
					"count":        len(rows),
					"out_of_scope": outOfScope,
					"variants":     rows,
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(doc)
			}
			for _, r := range rows {
				line := fmt.Sprintf("%s\t%s", r.Domain, r.Fuzzer)
				if r.Unicode != "" {
					line += "\t" + r.Unicode
				}
				if resolve {
					if !r.Allowed {
						line += "\tout-of-scope"
					} else if len(r.IPs) == 0 {
						line += "\tunresolved"
					} else {
						line += "\t" + strings.Join(r.IPs, ",")
					}
				}
				fmt.Fprintln(cmd.OutOrStdout(), line)
			}
			if resolve && outOfScope > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "typosquat: %d variant(s) skipped (outside authorized scope)\n", outOfScope)
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.BoolVar(&resolve, "resolve", false, "resolve in-scope variants (A/AAAA/CNAME; requires --scope)")
	fl.StringVarP(&scopeFlag, "scope", "s", "", "authorized domain scope for --resolve")
	fl.StringSliceVarP(&resolvers, "resolvers", "r", nil, "resolver server(s) IP[:port]")
	fl.IntVar(&port, "port", 53, "resolver port")
	fl.BoolVar(&includeSub, "include-subdomains", false, "include www-/login- style subdomain variants")
	fl.IntVar(&maxPer, "max-per-fuzzer", 0, "limit variants per fuzzer (0 = unlimited)")
	fl.BoolVarP(&jsonOut, "json", "j", false, "JSON output")
	fl.BoolVar(&allowPrivate, "allow-private", false, "allow private/loopback targets")
	fl.Var(durationValue{&timeout}, "timeout", "query timeout (default 5s)")
	fl.IntVarP(&concurrencyLimit, "concurrency", "T", 16, "concurrent resolution workers")
	return cmd
}

func newResolveCommand() *cobra.Command {
	var (
		types            string
		listFile         string
		scopeFlag        string
		resolvers        []string
		port             int
		concurrencyLimit int
		jsonOut          bool
		jsonl            bool
		allowPrivate     bool
		timeout          time.Duration
		tcp              bool
		filterWildcard   bool
	)
	cmd := &cobra.Command{
		Use:   "resolve [host...]",
		Short: "Bulk DNS resolution across record types (dnsx-style)",
		Long: `Resolve many hostnames concurrently for selected record types. Hosts can be
passed as arguments, read from --list file, or piped on stdin (use --list -).
Every host is checked against an explicit authorized --scope; out-of-scope
hosts are skipped and counted.`,
		Example: `  dnsgod resolve www.example.com api.example.com -s example.com
  cat hosts.txt | dnsgod resolve --list - -s example.com -t A,AAAA,CNAME
  dnsgod resolve --list hosts.txt -s example.com --jsonl`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			hosts := append([]string(nil), args...)
			if listFile != "" {
				var r io.Reader = os.Stdin
				if listFile != "-" {
					f, err := os.Open(listFile)
					if err != nil {
						return fmt.Errorf("resolve: open list: %w", err)
					}
					defer f.Close()
					r = f
				}
				sc := bufio.NewScanner(r)
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if line == "" || strings.HasPrefix(line, "#") {
						continue
					}
					hosts = append(hosts, line)
				}
				if err := sc.Err(); err != nil {
					return fmt.Errorf("resolve: read list: %w", err)
				}
			}
			if len(hosts) == 0 {
				return fmt.Errorf("resolve: provide hosts as arguments or use --list")
			}
			scopes := splitList([]string{scopeFlag})
			if len(scopes) == 0 {
				return fmt.Errorf("explicit --scope is required for resolve (authorized domain)")
			}
			guard, err := scope.New(scopes, nil, allowPrivate)
			if err != nil {
				return err
			}
			allowed := make([]string, 0, len(hosts))
			skipped := 0
			for _, h := range hosts {
				h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
				if h == "" {
					continue
				}
				if err := guard.ValidateDomain(h); err != nil {
					skipped++
					continue
				}
				allowed = append(allowed, h)
			}
			if len(allowed) == 0 {
				return fmt.Errorf("resolve: no hosts are inside the authorized scope")
			}
			qtypes, err := bulk.ParseTypes(types)
			if err != nil {
				return err
			}
			if port <= 0 {
				port = 53
			}
			pool := resolver.New(resolver.Config{
				Servers: splitList(resolvers), Timeout: timeout, TCP: tcp, Port: port, EDNS0: true,
			})
			ctx, cancel := context.WithTimeout(context.Background(), timeout+5*time.Second)
			defer cancel()
			results := bulk.Resolve(ctx, pool, allowed, qtypes, concurrencyLimit)
			removedWildcards := 0
			if filterWildcard {
				wc := bulk.DetectWildcards(ctx, pool, scopes, qtypes, concurrencyLimit)
				removedWildcards, results = bulk.FilterWildcards(results, wc, scopes)
			}
			if jsonOut || jsonl {
				enc := json.NewEncoder(cmd.OutOrStdout())
				if jsonOut {
					enc.SetIndent("", "  ")
					if err := enc.Encode(results); err != nil {
						return err
					}
				} else {
					for _, r := range results {
						if err := enc.Encode(r); err != nil {
							return err
						}
					}
				}
				return nil
			}
			rows := 0
			for _, r := range results {
				if len(r.Records) == 0 {
					continue
				}
				keys := make([]string, 0, len(r.Records))
				for k := range r.Records {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					for _, v := range r.Records[k] {
						fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", r.Host, k, v)
						rows++
					}
				}
				if r.CDN != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "%s\tCDN\t%s\n", r.Host, r.CDN)
				}
			}
			if filterWildcard {
				fmt.Fprintf(cmd.ErrOrStderr(), "resolve: %d wildcard record(s) filtered\n", removedWildcards)
			}
			if skipped > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "resolve: %d host(s) skipped (outside authorized scope)\n", skipped)
			}
			if rows == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "resolve: no records found")
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&types, "type", "t", "A,AAAA,CNAME,NS,MX,TXT", "comma-separated record types")
	fl.StringVarP(&listFile, "list", "l", "", "file with one host per line (- for stdin)")
	fl.StringVarP(&scopeFlag, "scope", "s", "", "authorized domain scope (required)")
	fl.StringSliceVarP(&resolvers, "resolvers", "r", nil, "resolver server(s) IP[:port]")
	fl.IntVar(&port, "port", 53, "resolver port")
	fl.IntVarP(&concurrencyLimit, "concurrency", "T", 16, "concurrent workers")
	fl.BoolVarP(&jsonOut, "json", "j", false, "JSON array output")
	fl.BoolVar(&jsonl, "jsonl", false, "JSON Lines output (one host per line)")
	fl.BoolVar(&tcp, "tcp", false, "use TCP")
	fl.BoolVar(&allowPrivate, "allow-private", false, "allow private/loopback targets")
	fl.Var(durationValue{&timeout}, "timeout", "query timeout (default 5s)")
	fl.BoolVar(&filterWildcard, "filter-wildcard", false, "detect wildcard DNS per scope zone and remove matching records")
	return cmd
}
