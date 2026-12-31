package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/grubberdubber/dnsgod/internal/dnsanalyze"
)

func newAnalyzeCommand() *cobra.Command {
	var (
		listFile string
		jsonOut  bool
	)
	cmd := &cobra.Command{
		Use:   "analyze [qname...]",
		Short: "Passive DNS log analysis for tunneling, DGA and beaconing (Zeek/RITA-style)",
		Long: `Read DNS query logs without sending network traffic and report tunneling,
exfiltration, DGA and beaconing indicators.

Accepted line formats:
  qname.tld
  client qname.tld
  timestamp client qname.tld [rcode]
  {"time":"...","client":"...","qname":"...","rcode":"NXDOMAIN"}

Timestamps can be Unix seconds or RFC3339. Use "analyze --list -" to read stdin.`,
		Example: `  cat dns.log | dnsgod analyze --list -
  dnsgod analyze www.example.com mf4xg5dfozsxe3lbnbsxq2lomfxw4zlj.example.com --json`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			lines := []string{}
			if listFile != "" {
				var r io.Reader = os.Stdin
				if listFile != "-" {
					f, err := os.Open(listFile)
					if err != nil {
						return fmt.Errorf("analyze: open list: %w", err)
					}
					defer f.Close()
					r = f
				}
				sc := bufio.NewScanner(r)
				sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
				for sc.Scan() {
					lines = append(lines, sc.Text())
				}
				if err := sc.Err(); err != nil {
					return fmt.Errorf("analyze: read list: %w", err)
				}
			}
			queries := []dnsanalyze.Query{}
			parse := func(line string) {
				if q, ok := parseAnalyzeLine(line); ok {
					queries = append(queries, q)
				}
			}
			for _, a := range args {
				parse(a)
			}
			for _, line := range lines {
				parse(line)
			}
			if len(queries) == 0 {
				return fmt.Errorf("analyze: no DNS queries provided")
			}
			rep := dnsanalyze.Analyze(queries)
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(rep)
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "Queries: %d  Unique QNAMEs: %d  Clients: %d\n", rep.TotalQueries, rep.UniqueQNames, rep.UniqueClients)
			fmt.Fprintf(w, "NXDOMAIN: %d (%s)  Avg label len: %.1f  Max label len: %d  Avg entropy: %.2f bits\n",
				rep.NXDomain, rep.NXDomainRatioString(), rep.AvgLabelLength, rep.MaxLabelLength, rep.AvgEntropy)
			fmt.Fprintf(w, "Suspicious names: %d\n", rep.SuspiciousCount)
			if len(rep.Findings) == 0 {
				fmt.Fprintln(w, "No tunneling/DGA/beaconing indicators found.")
				return nil
			}
			for _, f := range rep.Findings {
				fmt.Fprintf(w, "\n[%s] %s (%s)\n  %s\n", strings.ToUpper(f.Severity), f.Title, f.Kind, f.Detail)
				if len(f.Samples) > 0 {
					fmt.Fprintf(w, "  Samples: %s\n", strings.Join(f.Samples, ", "))
				}
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&listFile, "list", "l", "", "log file with queries (- for stdin)")
	fl.BoolVarP(&jsonOut, "json", "j", false, "JSON output")
	return cmd
}

func parseAnalyzeLine(line string) (dnsanalyze.Query, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return dnsanalyze.Query{}, false
	}
	if strings.HasPrefix(line, "{") {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			return dnsanalyze.Query{}, false
		}
		str := func(keys ...string) string {
			for _, k := range keys {
				if v, ok := raw[k]; ok {
					var s string
					if json.Unmarshal(v, &s) == nil && s != "" {
						return s
					}
					var n json.Number
					if json.Unmarshal(v, &n) == nil {
						return n.String()
					}
				}
			}
			return ""
		}
		q := dnsanalyze.Query{
			Client: str("client", "src", "src_ip", "id.orig_h"),
			QName:  str("qname", "name", "query"),
			Rcode:  str("rcode", "rcode_name", "response_code"),
		}
		if q.QName == "" {
			return q, false
		}
		if t := parseAnalyzeTime(str("time", "timestamp", "ts")); !t.IsZero() {
			q.Time = t
		}
		return q, true
	}
	fields := strings.Fields(line)
	n := len(fields)
	if n == 0 {
		return dnsanalyze.Query{}, false
	}
	if n == 1 {
		return dnsanalyze.Query{QName: fields[0]}, true
	}
	if n >= 4 {
		q := dnsanalyze.Query{QName: fields[n-2], Rcode: fields[n-1]}
		if t := parseAnalyzeTime(fields[0]); !t.IsZero() {
			q.Time = t
			q.Client = fields[1]
		}
		return q, true
	}
	if n == 3 {
		if t := parseAnalyzeTime(fields[0]); !t.IsZero() {
			return dnsanalyze.Query{Time: t, Client: fields[1], QName: fields[2]}, true
		}
		return dnsanalyze.Query{Client: fields[0], QName: fields[1], Rcode: fields[2]}, true
	}
	if t := parseAnalyzeTime(fields[0]); !t.IsZero() {
		return dnsanalyze.Query{Time: t, QName: fields[1]}, true
	}
	return dnsanalyze.Query{Client: fields[0], QName: fields[1]}, true
}

func parseAnalyzeTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
		if f > 1e12 {
			return time.UnixMilli(int64(f)).UTC()
		}
		return time.Unix(int64(f), 0).UTC()
	}
	return time.Time{}
}
