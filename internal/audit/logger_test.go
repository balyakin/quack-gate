package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoggerWritesJSONLAndRecent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := New(path, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Write(Event{RequestID: "r1", Method: "GET", Path: "/healthz", Status: 200, GatewayDecision: "allow"})
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"request_id":"r1"`) {
		t.Fatalf("audit file missing event: %s", data)
	}
	if got := len(l.Recent()); got != 1 {
		t.Fatalf("recent = %d, want 1", got)
	}
}
