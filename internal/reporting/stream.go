package reporting

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

// StreamMeta is the scan header written as the first JSONL line when
// streaming findings before the scan completes.
type StreamMeta struct {
	Tool        string        `json:"tool"`
	Version     string        `json:"version"`
	Target      models.Target `json:"target"`
	Profile     string        `json:"profile"`
	Scope       string        `json:"scope"`
	GeneratedAt time.Time     `json:"generated_at"`
}

type streamHeaderLine struct {
	Type string `json:"type"`
	StreamMeta
}

type streamFindingLine struct {
	Type string `json:"type"`
	models.Finding
}

// JSONLStream decouples event production from JSONL serialization using a
// bounded channel drained by a background goroutine. When the consumer falls
// behind, senders block (backpressure). Close closes the event channel, waits
// for all queued lines to be written and returns the first write error.
type JSONLStream struct {
	events    chan engine.Event
	done      chan struct{}
	closeOnce sync.Once
	err       error
}

// NewJSONLStream starts a streaming JSONL writer. buffer bounds the event
// queue (default 32). The scan header line is written first, followed by
// finding, module_error, module_warning and scan_finished lines.
func NewJSONLStream(out io.Writer, meta StreamMeta, buffer int) *JSONLStream {
	if buffer <= 0 {
		buffer = 32
	}
	s := &JSONLStream{
		events: make(chan engine.Event, buffer),
		done:   make(chan struct{}),
	}
	go s.run(out, meta)
	return s
}

// Events returns the bounded channel the engine must receive on.
func (s *JSONLStream) Events() chan<- engine.Event { return s.events }

// Close closes the event stream, waits for the writer goroutine to drain and
// returns any serialization/write error.
func (s *JSONLStream) Close() error {
	s.closeOnce.Do(func() { close(s.events) })
	<-s.done
	return s.err
}

func (s *JSONLStream) run(out io.Writer, meta StreamMeta) {
	defer close(s.done)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	write := func(v any) {
		if s.err != nil {
			return
		}
		if err := enc.Encode(v); err != nil {
			s.err = err
		}
	}
	write(streamHeaderLine{Type: "scan", StreamMeta: meta})
	finished := false
	for ev := range s.events {
		if s.err != nil {
			continue
		}
		switch ev.Type {
		case engine.EventFinding:
			if ev.Finding == nil {
				continue
			}
			write(streamFindingLine{Type: "finding", Finding: ev.Finding.Canonicalize()})
		case engine.EventModuleFinished:
			if ev.Error != "" {
				write(map[string]any{
					"type":   "module_error",
					"module": ev.Module,
					"error":  ev.Error,
					"time":   ev.Time,
				})
			}
			for _, warning := range ev.Warnings {
				if warning == "" {
					continue
				}
				write(map[string]any{
					"type":    "module_warning",
					"module":  ev.Module,
					"warning": warning,
					"time":    ev.Time,
				})
			}
		case engine.EventScanFinished:
			write(map[string]any{
				"type":           "scan_finished",
				"time":           ev.Time,
				"findings_count": ev.Findings,
			})
			finished = true
		}
	}
	if s.err == nil && !finished {
		write(map[string]any{
			"type": "scan_finished",
			"time": time.Now().UTC(),
		})
	}
}
