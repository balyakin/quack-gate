package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"
)

type Event struct {
	Timestamp       time.Time `json:"ts"`
	RequestID       string    `json:"request_id"`
	RemoteAddr      string    `json:"remote_addr"`
	ClientIP        string    `json:"client_ip"`
	Method          string    `json:"method"`
	Path            string    `json:"path"`
	Status          int       `json:"status"`
	UpstreamStatus  int       `json:"upstream_status,omitempty"`
	DurationMS      int64     `json:"duration_ms"`
	BytesSent       int64     `json:"bytes_sent"`
	GatewayDecision string    `json:"gateway_decision"`
	WouldDenyIP     bool      `json:"would_deny_ip"`
	WouldRateLimit  bool      `json:"would_rate_limit"`
}

type Logger struct {
	mu        sync.Mutex
	file      io.Closer
	writer    *bufio.Writer
	encoder   *json.Encoder
	ticker    *time.Ticker
	done      chan struct{}
	recent    []Event
	maxRecent int
	log       *slog.Logger
}

func New(path string, flushInterval time.Duration, log *slog.Logger) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if flushInterval <= 0 {
		flushInterval = time.Second
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	w := bufio.NewWriter(f)
	l := &Logger{
		file:      f,
		writer:    w,
		encoder:   json.NewEncoder(w),
		ticker:    time.NewTicker(flushInterval),
		done:      make(chan struct{}),
		maxRecent: 50,
		log:       log,
	}
	go l.flushLoop()
	return l, nil
}

func (l *Logger) Write(event Event) {
	if l == nil {
		return
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.encoder.Encode(event); err != nil {
		l.log.Error("audit write failed", "error", err)
	}
	l.recent = append(l.recent, event)
	if len(l.recent) > l.maxRecent {
		keep := l.recent[len(l.recent)-l.maxRecent:]
		copy(l.recent, keep)
		clear(l.recent[l.maxRecent:])
		l.recent = l.recent[:l.maxRecent]
	}
}

func (l *Logger) Recent() []Event {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Event, len(l.recent))
	copy(out, l.recent)
	return out
}

func (l *Logger) Flush() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.writer.Flush()
}

func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	close(l.done)
	l.ticker.Stop()
	var err error
	if flushErr := l.Flush(); flushErr != nil {
		err = flushErr
	}
	if closeErr := l.file.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	return err
}

func (l *Logger) flushLoop() {
	for {
		select {
		case <-l.ticker.C:
			if err := l.Flush(); err != nil {
				l.log.Error("audit flush failed", "error", err)
			}
		case <-l.done:
			return
		}
	}
}

func FormatEvent(event Event) string {
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Sprintf(`{"error":%q}`, err.Error())
	}
	return string(data)
}
