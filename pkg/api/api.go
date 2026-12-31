// Package api exposes DNSGod over HTTP: health, module/profile discovery and
// scan execution. Every scan requires an explicit authorized scope.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/core"
	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/internal/reporting"
	"github.com/grubberdubber/dnsgod/internal/resolver"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

// Server serves the DNSGod HTTP API.
type Server struct {
	registry *core.Registry
	version  string
	apiKey   string
}

// Option configures a Server.
type Option func(*Server)

// WithAPIKey requires clients to present this key as a Bearer token or in the
// X-API-Key header for all /api/v1 endpoints. /health stays open.
func WithAPIKey(key string) Option {
	return func(s *Server) { s.apiKey = strings.TrimSpace(key) }
}

// New creates a Server backed by the given module registry.
func New(reg *core.Registry, version string, opts ...Option) *Server {
	s := &Server{registry: reg, version: version}
	for _, o := range opts {
		o(s)
	}
	return s
}

type moduleInfo struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Mode        string `json:"mode"`
	Tier        string `json:"tier"`
	Description string `json:"description"`
}

type scanRequest struct {
	Target               string            `json:"target"`
	Profile              string            `json:"profile"`
	Scope                []string          `json:"scope"`
	CIDRs                []string          `json:"cidrs"`
	AllowPrivate         bool              `json:"allow_private"`
	Resolvers            []string          `json:"resolvers"`
	Modules              []string          `json:"modules"`
	Categories           []string          `json:"categories"`
	Presets              []string          `json:"presets"`
	Exclude              []string          `json:"exclude"`
	MinSeverity          string            `json:"min_severity"`
	Wordlist             []string          `json:"wordlist"`
	TimeoutSeconds       int               `json:"timeout_seconds"`
	ModuleTimeoutSeconds int               `json:"module_timeout_seconds"`
	Rate                 float64           `json:"rate"`
	Concurrency          int               `json:"concurrency"`
	Depth                int               `json:"depth"`
	Extra                map[string]string `json:"extra"`
	Format               string            `json:"format"`
	TCP                  bool              `json:"tcp"`
	EDNS0                bool              `json:"edns0"`
	LogLevel             string            `json:"log_level"`
}

// Handler returns the HTTP handler for the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/api/v1/modules", s.handleModules)
	mux.HandleFunc("/api/v1/profiles", s.handleProfiles)
	mux.HandleFunc("/api/v1/scan", s.handleScan)
	if s.apiKey == "" {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			mux.ServeHTTP(w, r)
			return
		}
		key := ""
		if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
			key = strings.TrimSpace(h[7:])
		}
		if key == "" {
			key = strings.TrimSpace(r.Header.Get("X-API-Key"))
		}
		if subtle.ConstantTimeCompare([]byte(key), []byte(s.apiKey)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized: provide a valid API key")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"tool":    "dnsgod",
		"version": s.version,
		"modules": len(s.registry.List()),
	})
}

func (s *Server) handleModules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	out := make([]moduleInfo, 0)
	for _, m := range s.registry.List() {
		out = append(out, moduleInfo{
			Name:        m.Name(),
			Category:    string(m.Category()),
			Mode:        string(m.Mode()),
			Tier:        string(m.Tier()),
			Description: m.Description(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"modules": out})
}

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	names := make([]string, 0, len(engine.Profiles))
	for n := range engine.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]engine.Profile, 0, len(names))
	for _, n := range names {
		out = append(out, engine.Profiles[n])
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": out})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req scanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		writeError(w, http.StatusBadRequest, "target is required")
		return
	}
	if len(req.Scope) == 0 && len(req.CIDRs) == 0 {
		writeError(w, http.StatusBadRequest, "explicit authorized scope is required (scope and/or cidrs)")
		return
	}
	if req.Profile == "" {
		req.Profile = "active"
	}

	target := models.Target{}
	scanCIDRs := append([]string(nil), req.CIDRs...)
	if strings.Contains(req.Target, "/") {
		target.CIDRs = []string{req.Target}
		scanCIDRs = append(scanCIDRs, req.Target)
	} else {
		target.Domain = strings.TrimSuffix(strings.ToLower(req.Target), ".")
		target.Resolvers = append([]string(nil), req.Resolvers...)
	}
	guard, err := scope.New(req.Scope, scanCIDRs, req.AllowPrivate)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if target.Domain != "" && len(req.Scope) == 0 {
		writeError(w, http.StatusBadRequest, "domain target requires an authorized scope domain")
		return
	}

	timeout := 10 * time.Second
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	level, lerr := zerolog.ParseLevel(req.LogLevel)
	if lerr != nil || req.LogLevel == "" {
		level = zerolog.Disabled
	}
	logger := zerolog.Nop().Level(level)

	pool := resolver.New(resolver.Config{
		Servers: req.Resolvers,
		Timeout: timeout,
		TCP:     req.TCP,
		EDNS0:   req.EDNS0,
	})
	opts := models.Options{
		Resolvers:     req.Resolvers,
		Wordlist:      req.Wordlist,
		Timeout:       timeout,
		ModuleTimeout: time.Duration(req.ModuleTimeoutSeconds) * time.Second,
		Rate:          req.Rate,
		Concurrency:   req.Concurrency,
		Profile:       req.Profile,
		Depth:         req.Depth,
		MinSeverity:   req.MinSeverity,
		Extra:         req.Extra,
	}
	res, err := engine.Run(r.Context(), engine.ScanRequest{
		Target:     target,
		Profile:    req.Profile,
		Guard:      guard,
		Resolver:   pool,
		Options:    opts,
		Modules:    req.Modules,
		Categories: req.Categories,
		Presets:    req.Presets,
		Exclude:    req.Exclude,
		Logger:     logger,
		Registry:   s.registry,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rep := reporting.Build(res, "dnsgod", s.version)
	format := req.Format
	if format == "" {
		format = "json"
	}
	out, err := reporting.Render(rep, format)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", scanContentType(format))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func scanContentType(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "html":
		return "text/html; charset=utf-8"
	case "md", "markdown":
		return "text/markdown; charset=utf-8"
	case "terminal", "text", "txt":
		return "text/plain; charset=utf-8"
	case "jsonl", "ndjson":
		return "application/x-ndjson"
	case "sarif":
		return "application/sarif+json"
	case "csv":
		return "text/csv; charset=utf-8"
	default:
		return "application/json"
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg, "status": status})
}
