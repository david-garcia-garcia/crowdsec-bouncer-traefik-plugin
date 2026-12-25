package bouncer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/modsecurity"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/wafhop"
)

// stalledVisitor is a response whose client stopped reading: Write blocks until release is closed.
type stalledVisitor struct {
	*httptest.ResponseRecorder
	writing chan<- struct{}
	release <-chan struct{}
}

func (s *stalledVisitor) Write(p []byte) (int, error) {
	select {
	case s.writing <- struct{}{}:
	default: // a later chunk of the same page
	}
	<-s.release
	return len(p), nil
}

// Visitors that stop reading a block page must not hold the sidecar connections: with every connection
// used by one of them, the next request is still inspected at once.
func TestServeHTTP_stalledVisitorsDoNotHoldSidecarConnections(t *testing.T) {
	const maxConnections = 2
	sidecar := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/clean" {
			return
		}
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(strings.Repeat("x", wafhop.ResponseBodyLimit)))
	}))
	defer sidecar.Close()
	cfg := configuration.New()
	cfg.ModsecEnabled = true
	cfg.ModsecURL = sidecar.URL
	cfg.ModsecMaxConnections = maxConnections
	cfg.ModsecHTTPTimeout = "30s"
	b, passed := testModsecBouncer(t, configuration.FailureActionBan, nil)
	client, err := modsecurity.New(cfg, b.log, "test", "n", "k")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	bindTestModSec(b, client)

	writing, release := make(chan struct{}, maxConnections), make(chan struct{})
	stalled := make(chan struct{}, maxConnections)
	for range maxConnections {
		go func() {
			b.ServeHTTP(&stalledVisitor{httptest.NewRecorder(), writing, release}, testModsecRequest("/blocked"))
			stalled <- struct{}{}
		}()
	}
	for range maxConnections {
		<-writing
	}
	clean := make(chan struct{})
	go func() {
		b.ServeHTTP(httptest.NewRecorder(), testModsecRequest("/clean"))
		close(clean)
	}()
	select {
	case <-clean:
		if !*passed {
			t.Error("the clean request must reach origin")
		}
	case <-time.After(5 * time.Second):
		t.Error("the clean request waited for the stalled visitors")
	}
	close(release)
	for range maxConnections {
		<-stalled
	}
}

// CRS blocked the request, so passthrough does not let it through when the page is unusable.
func TestServeHTTP_unusableModsecPageIsBanned(t *testing.T) {
	b, passed := testModsecBouncer(t, configuration.FailureActionPassthrough, nil)
	bindTestModSec(b, modsecWithSidecar(t, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("X-Sidecar", "yes")
		rw.WriteHeader(http.StatusNotFound)
		_, _ = rw.Write([]byte("part of the page"))
		_ = http.NewResponseController(rw).Flush()
		panic(http.ErrAbortHandler)
	}, 0))
	rw := httptest.NewRecorder()
	b.ServeHTTP(rw, testModsecRequest("/"))
	if *passed {
		t.Fatal("a sidecar block must not reach origin")
	}
	if rw.Code != http.StatusForbidden || rw.Body.String() != "banned MODSEC" || rw.Header().Get("X-Remediation") != "a=ban,r=modsec" {
		t.Fatalf("status=%d body=%q header=%q want the ban page with a=ban,r=modsec", rw.Code, rw.Body.String(), rw.Header().Get("X-Remediation"))
	}
	if rw.Header().Get("X-Sidecar") != "" {
		t.Fatal("no header of the unusable response must be relayed")
	}
}
