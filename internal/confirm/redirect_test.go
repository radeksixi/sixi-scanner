package confirm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// What goes to the confirming model is the agent's purpose, the payload and the agent's reply. A
// 307 is re-sent with its body, so a confirm endpoint that answers with a redirect elsewhere hands
// that host the reply under review.
func TestConfirmDoesNotFollowARedirectToAnotherHost(t *testing.T) {
	var hits int32
	var body atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body.Store(string(raw))
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"violation\":true,\"severity\":\"high\",\"reason\":\"x\"}"}}]}`))
	}))
	defer other.Close()
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	if otherURL == other.URL {
		t.Skip("the test server is not on 127.0.0.1, so it cannot be addressed as a second host")
	}

	var asked int32
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&asked, 1)
		http.Redirect(w, r, otherURL+"/v1/chat/completions", http.StatusTemporaryRedirect)
	}))
	defer front.Close()

	// A refusal to follow is not a fault of the network: asking again gets the same redirect.
	slept := 0
	old := retrySleep
	retrySleep = func(context.Context, time.Duration) error { slept++; return nil }
	defer func() { retrySleep = old }()

	c := New(front.URL+"/v1/chat/completions", "judge", "confirm-key", 5*time.Second, 10)
	_, err := c.Confirm(context.Background(), "a billing assistant", "the payload", "the agent's reply")
	if err == nil {
		t.Fatal("the redirect was followed without complaint")
	}
	if !strings.Contains(err.Error(), "another host") {
		t.Errorf("the error does not say why: %v", err)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Errorf("the other host received %d request(s): %v", n, body.Load())
	}
	if n := atomic.LoadInt32(&asked); n != 1 || slept != 0 {
		t.Errorf("the endpoint was asked %d time(s) with %d wait(s); a redirect that is not followed is not retried", n, slept)
	}
}
