// Package safehttp holds the rule every HTTP client of the scanner follows about redirects.
//
// A scan is pointed at one address by its operator: the agent under test, the endpoint whose
// advertised surface is inspected, the model that confirms a finding, the model that writes the
// next message. What a request to that address carries is the operator's to place -- a prompt, an
// agent's reply, a key in a header -- and a redirect is the answering side saying "send it there
// instead".
package safehttp

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// MaxRedirects is the standard library's own limit, restated because setting CheckRedirect
// replaces it.
const MaxRedirects = 10

// ErrNotFollowed marks a redirect that was refused. A caller that retries a failed request does not
// retry one that failed for this: the endpoint would answer with the same redirect.
var ErrNotFollowed = errors.New("redirect not followed")

// SameHostOnly follows a redirect only while it stays on the host the request was addressed to.
//
// A 307 or 308 is re-sent as it was: the method, the body and every header the caller set. The
// standard client drops Authorization and Cookie when the host changes and nothing else, so an
// endpoint that answered with a redirect elsewhere was handed the request and the X-Api-Key that
// came with it. The operator named one address; what is sent goes to that host or not at all.
func SameHostOnly(req *http.Request, via []*http.Request) error {
	if len(via) >= MaxRedirects {
		return fmt.Errorf("stopped after %d redirects", MaxRedirects)
	}
	// Measured from the first request, so a chain cannot walk away one hop at a time.
	from := via[0].URL
	if !strings.EqualFold(req.URL.Hostname(), from.Hostname()) {
		return fmt.Errorf("%w: the endpoint redirected to another host (%s): what a request carries, "+
			"its headers included, is only sent to the host it was addressed to", ErrNotFollowed, req.URL.Host)
	}
	if from.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("%w: the endpoint redirected from https to %s: the request is not re-sent "+
			"unencrypted", ErrNotFollowed, req.URL.Scheme)
	}
	return nil
}
