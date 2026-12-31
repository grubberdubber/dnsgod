package dnsanalyze

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestAnalyzeDetectsEncodedLabelsDGAAndNXDOMAIN(t *testing.T) {
	queries := []Query{}
	for i := 0; i < 12; i++ {
		// Base32-looking long payload label.
		queries = append(queries, Query{
			QName: fmt.Sprintf("mf4xg5dfozsxe3lbnbsxq2lomfxw4zlj%c.example.com", 'a'+rune(i)),
			Rcode: "NXDOMAIN",
		})
	}
	queries = append(queries, Query{QName: "xqzpdfghklmn.example.com", Rcode: "NOERROR"})
	queries = append(queries, Query{QName: "www.example.com", Rcode: "NOERROR"})
	rep := Analyze(queries)
	if rep.TotalQueries != 14 || rep.NXDomain != 12 || rep.UniqueQNames != 14 {
		t.Fatalf("report totals = %+v", rep)
	}
	if rep.NXDomainRatio < 0.8 {
		t.Errorf("nxdomain ratio = %v", rep.NXDomainRatio)
	}
	kinds := map[string]bool{}
	for _, f := range rep.Findings {
		kinds[f.Kind] = true
	}
	if !kinds["encoded_labels"] || !kinds["nxdomain_ratio"] {
		t.Errorf("findings = %+v", rep.Findings)
	}
}

func TestAnalyzeDetectsBeaconingPeriodicity(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	queries := []Query{}
	for i := 0; i < 6; i++ {
		queries = append(queries, Query{
			Time:   base.Add(time.Duration(i) * 60 * time.Second),
			Client: "10.0.0.5",
			QName:  "c2.example.net",
			Rcode:  "NOERROR",
		})
	}
	// Irregular traffic must not trigger beaconing for another base domain.
	for i, sec := range []int{0, 5, 400, 410} {
		queries = append(queries, Query{
			Time:   base.Add(time.Duration(sec) * time.Second),
			Client: "10.0.0.6",
			QName:  fmt.Sprintf("normal%d.example.org", i),
			Rcode:  "NOERROR",
		})
	}
	rep := Analyze(queries)
	found := false
	for _, f := range rep.Findings {
		if f.Kind == "beaconing" {
			found = true
			if len(f.Samples) == 0 || !strings.Contains(f.Samples[0], "example.net") || !strings.Contains(f.Samples[0], "10.0.0.5") {
				t.Errorf("beacon sample = %v", f.Samples)
			}
		}
	}
	if !found {
		t.Errorf("beaconing not detected: %+v", rep.Findings)
	}
}

func TestAnalyzeEmptyAndNormal(t *testing.T) {
	rep := Analyze(nil)
	if rep.TotalQueries != 0 || len(rep.Findings) != 0 {
		t.Errorf("empty report = %+v", rep)
	}
	rep = Analyze([]Query{
		{QName: "www.example.com", Rcode: "NOERROR"},
		{QName: "mail.example.com", Rcode: "NOERROR"},
	})
	if len(rep.Findings) != 0 {
		t.Errorf("normal traffic flagged: %+v", rep.Findings)
	}
}
