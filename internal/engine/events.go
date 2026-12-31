package engine

import (
	"context"
	"time"

	"github.com/grubberdubber/dnsgod/pkg/models"
)

// EventType identifies a scan lifecycle or finding event.
type EventType string

const (
	EventScanStarted    EventType = "scan_started"
	EventModuleStarted  EventType = "module_started"
	EventFinding        EventType = "finding"
	EventModuleFinished EventType = "module_finished"
	EventScanFinished   EventType = "scan_finished"
)

// Event is emitted to ScanRequest.Events when the caller provides a channel.
// Sending respects context cancellation and the channel's capacity, providing
// natural backpressure to the producer when a consumer falls behind.
type Event struct {
	Type        EventType       `json:"type"`
	Time        time.Time       `json:"time"`
	Module      string          `json:"module,omitempty"`
	Finding     *models.Finding `json:"finding,omitempty"`
	Error       string          `json:"error,omitempty"`
	Warnings    []string        `json:"warnings,omitempty"`
	Duration    time.Duration   `json:"duration_ns,omitempty"`
	Findings    int             `json:"findings_count,omitempty"`
	ModulesDone int             `json:"modules_done,omitempty"`
}

func emitEvent(ctx context.Context, ch chan<- Event, ev Event) bool {
	if ch == nil {
		return true
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	select {
	case ch <- ev:
		return true
	case <-ctx.Done():
		return false
	}
}
