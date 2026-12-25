package client

import (
	"testing"
)

func TestParseCloudflareTraceBody(t *testing.T) {
	body := "fl=618f190\nh=1.1.1.1\nip=154.29.146.149\nts=1798180891.000\ncolo=LAX\nloc=us\ntls=TLSv1.3\n"
	ip, country, colo, ok := parseCloudflareTraceBody(body)
	if !ok {
		t.Fatal("expected valid cloudflare trace parse")
	}
	if ip != "154.29.146.149" || country != "US" || colo != "LAX" {
		t.Fatalf("unexpected parse result: ip=%q country=%q colo=%q", ip, country, colo)
	}

	if _, _, _, ok := parseCloudflareTraceBody("invalid body"); ok {
		t.Fatal("expected invalid trace body to return ok=false")
	}
}

func TestEngineExitMonitorSetAndClear(t *testing.T) {
	e := &Engine{exitProbeWake: make(chan struct{}, 1)}
	e.setExitMonitorSnapshot(ExitMonitorSnapshot{
		IP:        "154.29.146.149",
		Country:   "US",
		Colo:      "LAX",
		CheckedAt: 1798180891,
	})
	st := e.ExitMonitorStatus()
	if st.IP != "154.29.146.149" || st.Country != "US" || st.Colo != "LAX" || st.CheckedAt != 1798180891 {
		t.Fatalf("unexpected snapshot: %+v", st)
	}
	e.clearExitMonitor()
	if st := e.ExitMonitorStatus(); st.IP != "" || st.Country != "" || st.CheckedAt != 0 {
		t.Fatalf("expected cleared snapshot, got %+v", st)
	}
}
