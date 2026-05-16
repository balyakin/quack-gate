package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quackgate/quackgate/internal/config"
)

func TestAdminAuthAndNoTokenLeak(t *testing.T) {
	rawToken := "qg_alice_secret"
	h := New("admin-secret", func() Snapshot {
		return Snapshot{
			Version: "test",
			Metrics: Metrics{
				Requests:       7,
				Allowed:        4,
				Denied:         3,
				UpstreamErrors: 2,
				RateLimited:    1,
			},
			Tokens: BuildTokenSummary([]config.Token{{
				Token: rawToken,
				User:  "alice",
			}}, timeNow()),
		}
	})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.Header.Set("Authorization", "Bearer admin-secret")
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if strings.Contains(rr.Body.String(), rawToken) {
		t.Fatal("admin dashboard leaked raw token")
	}
	if !strings.Contains(rr.Body.String(), "Allowed") || !strings.Contains(rr.Body.String(), "Upstream Errors") {
		t.Fatal("admin dashboard missing required counters")
	}
}

func timeNow() time.Time {
	return time.Unix(0, 0).UTC()
}
