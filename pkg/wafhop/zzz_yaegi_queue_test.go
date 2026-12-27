package wafhop

import (
	"fmt"
	"testing"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/yaegitest"
)

// TestYaegi_queue runs Queue under yaegi: a client that leaves the line ends its call, and a client that
// leaves after its call was sent does not.
func TestYaegi_queue(t *testing.T) {
	yaegitest.Run(t, yaegitest.GoPath(t), fmt.Sprintf(yaegiQueueProgram, yaegitest.ModulePath+"/pkg/wafhop"))
}

// yaegiQueueProgram is the package main program TestYaegi_queue interprets.
// The %q verb is the wafhop import path; %% escapes the program's own verbs.
const yaegiQueueProgram = `package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	wafhop %q
)

func main() {
	time.AfterFunc(20*time.Second, func() {
		fmt.Fprintln(os.Stderr, "no result within 20s")
		os.Exit(1)
	})
	started, release := make(chan struct{}, 2), make(chan struct{})
	waf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
	}))
	client := &http.Client{Timeout: 10 * time.Second}
	queue := wafhop.NewQueue(true, 1)
	call := func(ctx context.Context, done chan error) {
		req, _ := http.NewRequest(http.MethodGet, waf.URL, nil)
		res, err := queue.Do(ctx, client, req)
		if err == nil {
			_ = res.Body.Close()
		}
		done <- err
	}
	inFlight, queued := make(chan error, 1), make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	queuedCtx, cancelQueued := context.WithCancel(context.Background())
	go call(ctx, inFlight)
	<-started
	go call(queuedCtx, queued)
	time.Sleep(100 * time.Millisecond)
	cancel()
	cancelQueued()
	if err := <-queued; !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "queued call error %%v, want context.Canceled\n", err)
		os.Exit(1)
	}
	close(release)
	if err := <-inFlight; err != nil {
		fmt.Fprintf(os.Stderr, "sent call error %%v, want none\n", err)
		os.Exit(1)
	}
	if len(started) != 0 {
		fmt.Fprintln(os.Stderr, "the WAF received the queued call")
		os.Exit(1)
	}
}
`
