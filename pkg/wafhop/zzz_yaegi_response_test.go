package wafhop

import (
	"fmt"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/yaegitest"
)

// TestYaegi_ReadResponseBody runs the shared WAF response read under yaegi, the interpreter Traefik
// loads this plugin with: a whole page, a page over the cap, and a page the WAF cuts in the middle.
func TestYaegi_ReadResponseBody(t *testing.T) {
	yaegitest.Run(t, yaegitest.GoPath(t), fmt.Sprintf(yaegiReadResponseBodyProgram, yaegitest.ModulePath+"/pkg/wafhop"))
}

// yaegiReadResponseBodyProgram is the package main program TestYaegi_ReadResponseBody interprets.
// The %q verb is the wafhop import path; %% escapes the program's own verbs.
const yaegiReadResponseBodyProgram = `package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"

	wafhop %q
)

func main() {
	waf := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/page":
			_, _ = rw.Write([]byte("page"))
		case "/large":
			_, _ = rw.Write([]byte(strings.Repeat("x", wafhop.ResponseBodyLimit+1)))
		case "/cut":
			_, _ = rw.Write([]byte("part"))
			_ = http.NewResponseController(rw).Flush()
			panic(http.ErrAbortHandler)
		}
	}))
	for path, want := range map[string]error{"/page": nil, "/large": wafhop.ErrResponseTooLarge, "/cut": io.ErrUnexpectedEOF} {
		res, err := http.Get(waf.URL + path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		body, err := wafhop.ReadResponseBody(res)
		wafhop.ReleaseResponse(res)
		if !errors.Is(err, want) || (want == nil && string(body) != "page") {
			fmt.Fprintf(os.Stderr, "%%s: %%d bytes, error %%v, want error %%v\n", path, len(body), err, want)
			os.Exit(1)
		}
	}
	waf.Close()
}
`
