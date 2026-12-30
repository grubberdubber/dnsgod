// Package core defines the plugin contract, dependency injection and module
// registry for DNSGod.
package core

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/resolver"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

// ErrNoDeps is returned when a module runs without injected dependencies.
var ErrNoDeps = errors.New("dnsgod: run dependencies missing from context")

// Deps carries shared dependencies injected by the engine into module runs.
type Deps struct {
	Resolver resolver.Querier
	Guard    *scope.Guard
	Log      zerolog.Logger
}

type depsKey struct{}

// WithDeps stores deps in ctx.
func WithDeps(ctx context.Context, d Deps) context.Context {
	return context.WithValue(ctx, depsKey{}, d)
}

// DepsFrom extracts deps from ctx.
func DepsFrom(ctx context.Context) (Deps, error) {
	d, ok := ctx.Value(depsKey{}).(Deps)
	if !ok || d.Resolver == nil || d.Guard == nil {
		return Deps{}, ErrNoDeps
	}
	return d, nil
}

// Module is the plugin interface every DNSGod module implements.
type Module interface {
	Name() string
	Category() models.Category
	Mode() models.Mode
	Description() string
	Tier() models.Tier
	Run(ctx context.Context, target models.Target, opts models.Options) (models.Result, error)
}

// Registry stores registered modules in deterministic order.
type Registry struct {
	mu    sync.RWMutex
	mods  map[string]Module
	order []string
}

// NewRegistry creates an empty Registry.
func NewRegistry() *Registry {
	return &Registry{mods: make(map[string]Module)}
}

// Register adds a module, rejecting duplicates and nil modules.
func (r *Registry) Register(m Module) error {
	if m == nil {
		return fmt.Errorf("core: nil module")
	}
	name := m.Name()
	if name == "" {
		return fmt.Errorf("core: module with empty name")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.mods[name]; exists {
		return fmt.Errorf("core: module %q already registered", name)
	}
	r.mods[name] = m
	r.order = append(r.order, name)
	return nil
}

// Get returns a module by name.
func (r *Registry) Get(name string) (Module, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.mods[name]
	return m, ok
}

// List returns all modules sorted by name.
func (r *Registry) List() []Module {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Module, 0, len(r.mods))
	for _, name := range r.order {
		out = append(out, r.mods[name])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// ByCategory returns modules in a category sorted by name.
func (r *Registry) ByCategory(c models.Category) []Module {
	var out []Module
	for _, m := range r.List() {
		if m.Category() == c {
			out = append(out, m)
		}
	}
	return out
}
