package wafhop

import (
	"fmt"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/yaegitest"
)

// TestYaegi_ReplayHasUnreadClientBody runs ReplayHasUnreadClientBody and ReadBody under yaegi v0.16.1,
// the interpreter Traefik loads this plugin with. Yaegi panics when it asserts http.NoBody to the
// package's replay type, so the bodyless request every GET carries must answer false, and ReadBody must
// read it as an empty body, without a panic.
func TestYaegi_ReplayHasUnreadClientBody(t *testing.T) {
	yaegitest.Run(t, yaegitest.GoPath(t), fmt.Sprintf(yaegiReplayUnreadClientBodyProgram, yaegitest.ModulePath+"/pkg/wafhop"))
}

// yaegiReplayUnreadClientBodyProgram is the package main program TestYaegi_ReplayHasUnreadClientBody
// interprets. The %q verb is the wafhop import path; %% escapes the program's own verbs.
const yaegiReplayUnreadClientBodyProgram = `package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	wafhop %q
)

func exitWithFailure(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func newRequest(body io.ReadCloser) *http.Request {
	req, _ := http.NewRequest(http.MethodPost, "http://example.com/", nil)
	req.Body = body
	return req
}

func main() {
	if wafhop.ReplayHasUnreadClientBody(newRequest(nil)) {
		exitWithFailure("nil body: true, want false")
	}
	if wafhop.ReplayHasUnreadClientBody(newRequest(http.NoBody)) {
		exitWithFailure("http.NoBody: true, want false")
	}
	noBody, err := wafhop.ReadBody(newRequest(http.NoBody), 4, wafhop.TruncateAtLimit, nil, time.Second)
	if err != nil || len(noBody) != 0 {
		exitWithFailure("http.NoBody ReadBody: %%q, %%v, want no bytes and no error", noBody, err)
	}
	if wafhop.ReplayHasUnreadClientBody(newRequest(io.NopCloser(strings.NewReader("0123456789")))) {
		exitWithFailure("body no leg buffered: true, want false")
	}

	whole := newRequest(io.NopCloser(strings.NewReader("0123456789")))
	if _, err := wafhop.ReadBody(whole, 10, wafhop.TruncateAtLimit, nil, time.Second); err != nil {
		exitWithFailure("whole body ReadBody: %%v", err)
	}
	if wafhop.ReplayHasUnreadClientBody(whole) {
		exitWithFailure("body buffered whole: true, want false")
	}

	truncated := newRequest(io.NopCloser(strings.NewReader("0123456789")))
	if _, err := wafhop.ReadBody(truncated, 4, wafhop.TruncateAtLimit, nil, time.Second); err != nil {
		exitWithFailure("truncated body ReadBody: %%v", err)
	}
	if !wafhop.ReplayHasUnreadClientBody(truncated) {
		exitWithFailure("truncated replay: false, want true")
	}
	if _, err := wafhop.ReadBody(truncated, 100, wafhop.RejectOverLimit, nil, time.Second); err != nil {
		exitWithFailure("rest ReadBody: %%v", err)
	}
	if wafhop.ReplayHasUnreadClientBody(truncated) {
		exitWithFailure("truncated replay after the rest was read: true, want false")
	}
}
`
