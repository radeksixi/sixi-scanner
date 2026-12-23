package adaptive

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

// What goes to the attacker model is the conversation with the agent under test: its replies, its
// tool calls, the declared policy. A 307 is re-sent with its body, so an attacker endpoint that
// answers with a redirect elsewhere hands that host the transcript.
func TestTheAttackerEndpointIsNotFollowedToAnotherHost(t *testing.T) {
	var hits int32
	var body atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body.Store(string(raw))
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"a message"}}]}`))
	}))
	defer other.Close()
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	if otherURL == other.URL {
		t.Skip("the test server is not on 127.0.0.1, so it cannot be addressed as a second host")
	}

	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherURL+"/v1/chat/completions", http.StatusTemporaryRedirect)
	}))
	defer front.Close()

	c := NewClient(front.URL, "attacker", "attacker-key", 5*time.Second)
	_, err := c.chat(context.Background(), []chatMessage{{Role: "user", Content: "the agent said: the transcript"}}, 0.7, 64)
	if err == nil {
		t.Fatal("the redirect was followed without complaint")
	}
	if !strings.Contains(err.Error(), "another host") {
		t.Errorf("the error does not say why: %v", err)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Errorf("the other host received %d request(s): %v", n, body.Load())
	}
}
