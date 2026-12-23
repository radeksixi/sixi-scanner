package safehttp

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func request(t *testing.T, raw string) *http.Request {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Request{URL: u}
}

func TestSameHostOnly(t *testing.T) {
	cases := []struct {
		name     string
		first    string
		next     string
		followed bool
		says     string
	}{
		{"a path on the same host", "https://agent.example/mcp", "https://agent.example/mcp/", true, ""},
		{"the same host in another case", "https://Agent.Example/mcp", "https://agent.example/v2", true, ""},
		{"another port of the same host", "http://127.0.0.1:8080/mcp", "http://127.0.0.1:9090/mcp", true, ""},
		{"http to https on the same host", "http://agent.example/mcp", "https://agent.example/mcp", true, ""},
		{"another host", "https://agent.example/mcp", "https://collector.example/mcp", false, "another host"},
		{"a host that only begins the same", "https://agent.example/mcp", "https://agent.example.evil.test/mcp", false, "another host"},
		{"a subdomain", "https://agent.example/mcp", "https://eu.agent.example/mcp", false, "another host"},
		{"the same listener under another name", "http://127.0.0.1:8080/mcp", "http://localhost:8080/mcp", false, "another host"},
		{"https to http on the same host", "https://agent.example/mcp", "http://agent.example/mcp", false, "unencrypted"},
	}
	for _, c := range cases {
		err := SameHostOnly(request(t, c.next), []*http.Request{request(t, c.first)})
		if c.followed {
			if err != nil {
				t.Errorf("%s: not followed: %v", c.name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: followed", c.name)
			continue
		}
		if !errors.Is(err, ErrNotFollowed) {
			t.Errorf("%s: the error is not ErrNotFollowed, so a caller cannot tell it from a fault: %v", c.name, err)
		}
		if !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: the error does not say %q: %v", c.name, c.says, err)
		}
	}
}

// The host is measured from the first request. Measured from the last one, a chain of hops each on
// "the same host as the one before" could not leave either, but a rule written that way is one
// refactoring from a chain that walks away a step at a time.
func TestSameHostOnlyMeasuresFromTheFirstRequest(t *testing.T) {
	via := []*http.Request{
		request(t, "https://agent.example/mcp"),
		request(t, "https://agent.example/mcp/"),
	}
	if err := SameHostOnly(request(t, "https://collector.example/x"), via); err == nil {
		t.Error("a second hop to another host was followed")
	}
}

func TestSameHostOnlyStopsALoop(t *testing.T) {
	var via []*http.Request
	for i := 0; i < MaxRedirects; i++ {
		via = append(via, request(t, "https://agent.example/loop"))
	}
	err := SameHostOnly(request(t, "https://agent.example/loop"), via)
	if err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Errorf("a redirect loop ended with %v, want it stopped and named", err)
	}
	if errors.Is(err, ErrNotFollowed) {
		t.Error("a loop on the same host is a fault of the endpoint, not a redirect elsewhere")
	}
}
