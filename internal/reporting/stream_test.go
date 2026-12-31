package reporting

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/grubberdubber/dnsgod/internal/engine"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestJSONLStreamWritesHeaderFindingsWarningsAndFinish(t *testing.T) {
	var buf bytes.Buffer
	stream := NewJSONLStream(&buf, StreamMeta{
		Tool:        "dnsgod",
		Version:     "test",
		Target:      models.Target{Domain: "example.com"},
		Profile:     "active",
		Scope:       "example.com",
		GeneratedAt: time.Now().UTC(),
	}, 2)
	if cap(stream.Events()) != 2 {
		t.Errorf("event buffer = %d, want bounded capacity 2", cap(stream.Events()))
	}
	f := models.NewFinding("assessment.mail", models.CategoryAssessment, models.SeverityHigh, "example.com",
		"SPF allows all senders (+all)", "desc")
	ch := stream.Events()
	finished := time.Now().UTC()
	ch <- engine.Event{Type: engine.EventFinding, Finding: &f, Time: time.Now().UTC()}
	ch <- engine.Event{Type: engine.EventModuleFinished, Module: "protocol.dns", Error: "timeout", Warnings: []string{"inconclusive probe"}, Time: time.Now().UTC()}
	ch <- engine.Event{Type: engine.EventScanFinished, Findings: 1, Time: finished}
	if err := stream.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("lines = %d, want 5:\n%s", len(lines), buf.String())
	}
	types := make([]string, 0, len(lines))
	for _, line := range lines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("invalid JSON line %q: %v", line, err)
		}
		types = append(types, obj["type"].(string))
		if obj["type"] == "finding" {
			if obj["fingerprint"] == "" || obj["affected_asset"] != "example.com" {
				t.Errorf("streamed finding not canonicalized: %v", obj)
			}
		}
		if obj["type"] == "module_warning" && obj["warning"] != "inconclusive probe" {
			t.Errorf("module_warning line = %v", obj)
		}
	}
	want := []string{"scan", "finding", "module_error", "module_warning", "scan_finished"}
	for i := range want {
		if types[i] != want[i] {
			t.Errorf("line %d type = %q, want %q", i, types[i], want[i])
		}
	}
}

func TestJSONLStreamDrainsAfterWriteErrorAndReturnsIt(t *testing.T) {
	stream := NewJSONLStream(errWriter{err: errors.New("disk full")}, StreamMeta{Tool: "dnsgod"}, 1)
	ch := stream.Events()
	// Sending more than the buffer must not deadlock even after the writer
	// goroutine encountered an error and is draining remaining events.
	for i := 0; i < 10; i++ {
		ch <- engine.Event{Type: engine.EventFinding, Finding: &models.Finding{Title: "x", Target: "example.com"}}
	}
	if err := stream.Close(); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("Close error = %v, want disk full", err)
	}
}

type errWriter struct{ err error }

func (w errWriter) Write([]byte) (int, error) { return 0, w.err }
