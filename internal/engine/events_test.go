package engine

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/grubberdubber/dnsgod/internal/resolver/testutil"
	"github.com/grubberdubber/dnsgod/internal/scope"
	"github.com/grubberdubber/dnsgod/pkg/models"
)

func TestRunEmitsBoundedLifecycleAndFindingEvents(t *testing.T) {
	guard, err := scope.New([]string{"example.com"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan Event, 1) // tiny buffer exercises backpressure while draining
	var got []Event
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ev := range events {
			got = append(got, ev)
		}
	}()
	// Consumer also acks after each event so the test exercises send blocking
	// without artificial sleeps.
	res, err := Run(context.Background(), ScanRequest{
		Target:   models.Target{Domain: "example.com"},
		Profile:  "active",
		Guard:    guard,
		Resolver: &testutil.MockQuerier{},
		Options:  models.Options{Timeout: time.Second, Concurrency: 2},
		Registry: testRegistry(t),
		Logger:   zerolog.Nop(),
		Events:   events,
	})
	close(events)
	wg.Wait()
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 merged finding", len(res.Findings))
	}
	counts := map[EventType]int{}
	for _, ev := range got {
		counts[ev.Type]++
		if ev.Type == EventFinding {
			if ev.Finding == nil || ev.Finding.Fingerprint == "" || ev.Finding.AffectedAsset == "" {
				t.Errorf("finding event not canonicalized: %+v", ev.Finding)
			}
		}
	}
	want := map[EventType]int{
		EventScanStarted:    1,
		EventModuleStarted:  2,
		EventFinding:        2,
		EventModuleFinished: 2,
		EventScanFinished:   1,
	}
	for typ, n := range want {
		if counts[typ] != n {
			t.Errorf("event %s count = %d, want %d (all=%v)", typ, counts[typ], n, counts)
		}
	}
	last := got[len(got)-1]
	if last.Type != EventScanFinished || last.Findings != 1 {
		t.Errorf("last event = %+v, want scan_finished with 1 merged finding", last)
	}
}

func TestEmitEventUnblocksOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ch := make(chan Event) // unbuffered, no consumer
	if emitEvent(ctx, ch, Event{Type: EventScanStarted}) {
		t.Fatal("emitEvent should fail once context is canceled")
	}
}
