package lapi

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/yaegitest"
)

// Test_lapiHasNoSelectStatement fails if non-test code in pkg/lapi uses a select statement.
// yaegi v0.16.1 shares one select case slice per statement across every goroutine that runs it,
// so the loops of different Clients would wait on each other's channels.
func Test_lapiHasNoSelectStatement(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var found []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, parseErr := parser.ParseFile(fset, file, nil, 0)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			if _, ok := node.(*ast.SelectStmt); ok {
				found = append(found, fset.Position(node.Pos()).String())
			}
			return true
		})
	}
	if len(found) > 0 {
		t.Fatalf("pkg/lapi must not use select (yaegi shares its cases across Clients): %v", found)
	}
}

// waitPollRuns waits until counter reaches want or fails after five seconds.
func waitPollRuns(t *testing.T, counter *int64, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for atomic.LoadInt64(counter) < want {
		if time.Now().After(deadline) {
			t.Fatalf("poll timer ran %d times, want at least %d", atomic.LoadInt64(counter), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// Test_pollTimer_rearmsAfterWork fails if the timer runs work only once.
func Test_pollTimer_rearmsAfterWork(t *testing.T) {
	var runs int64
	poll := startPollTimerEvery("test", time.Millisecond, discardLoggerForTest(), func() { atomic.AddInt64(&runs, 1) })
	t.Cleanup(poll.stop)
	waitPollRuns(t, &runs, 3)
}

// Test_pollTimer_workRunsBeforeRearm fails if the timer re-arms before work returns
// (fixed rate instead of fixed delay): a slow work would then overlap itself.
func Test_pollTimer_workRunsBeforeRearm(t *testing.T) {
	var runs, inFlight, maxInFlight int64
	poll := startPollTimerEvery("test", time.Millisecond, discardLoggerForTest(), func() {
		current := atomic.AddInt64(&inFlight, 1)
		for {
			seen := atomic.LoadInt64(&maxInFlight)
			if current <= seen || atomic.CompareAndSwapInt64(&maxInFlight, seen, current) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		atomic.AddInt64(&inFlight, -1)
		atomic.AddInt64(&runs, 1)
	})
	t.Cleanup(poll.stop)
	waitPollRuns(t, &runs, 4)
	if got := atomic.LoadInt64(&maxInFlight); got != 1 {
		t.Fatalf("one poll timer ran %d work calls at once, want 1", got)
	}
}

// Test_pollTimer_stopEndsOnlyThatTimer fails if stopping one timer stops or stalls another.
func Test_pollTimer_stopEndsOnlyThatTimer(t *testing.T) {
	var stoppedRuns, liveRuns int64
	stopped := startPollTimerEvery("stopped", time.Millisecond, discardLoggerForTest(), func() { atomic.AddInt64(&stoppedRuns, 1) })
	live := startPollTimerEvery("live", time.Millisecond, discardLoggerForTest(), func() { atomic.AddInt64(&liveRuns, 1) })
	t.Cleanup(live.stop)
	waitPollRuns(t, &stoppedRuns, 2)
	stopped.stop()
	// A fire that passed the stopped check before stop may still finish once.
	time.Sleep(20 * time.Millisecond)
	frozen := atomic.LoadInt64(&stoppedRuns)
	liveBefore := atomic.LoadInt64(&liveRuns)
	waitPollRuns(t, &liveRuns, liveBefore+5)
	if got := atomic.LoadInt64(&stoppedRuns); got != frozen {
		t.Fatalf("stopped timer kept running: %d after stop, then %d", frozen, got)
	}
}

// Test_pollTimer_stopDuringWorkDoesNotRearm fails if a fire in progress re-arms after stop.
func Test_pollTimer_stopDuringWorkDoesNotRearm(t *testing.T) {
	var runs int64
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	poll := startPollTimerEvery("test", time.Millisecond, discardLoggerForTest(), func() {
		if atomic.AddInt64(&runs, 1) == 1 {
			entered <- struct{}{}
			<-release
		}
	})
	<-entered
	poll.stop()
	close(release)
	time.Sleep(50 * time.Millisecond)
	if got := atomic.LoadInt64(&runs); got != 1 {
		t.Fatalf("timer stopped during work ran %d times, want 1", got)
	}
}

// Test_pollTimer_stopIsNilSafeAndIdempotent fails if stop panics on nil or on a second call.
func Test_pollTimer_stopIsNilSafeAndIdempotent(t *testing.T) {
	var nilTimer *pollTimer
	nilTimer.stop()
	poll := startPollTimerEvery("test", time.Hour, discardLoggerForTest(), func() {})
	poll.stop()
	poll.stop()
	if !poll.isStopped() {
		t.Fatal("stop must mark the timer stopped")
	}
}

// Test_clientSleepWakeClose_restartsAndStopsPollTimers fails if Sleep/Close leave a poll timer
// running or Wake does not start new ones.
func Test_clientSleepWakeClose_restartsAndStopsPollTimers(t *testing.T) {
	client, _ := NewTestClient(discardLoggerForTest())
	client.updateInterval = 3600
	// Set before any lifecycle call: Sleep reads it on its async drain. The test Client has no
	// MetricsReporter, so that drain POSTs nothing.
	client.metricsInterval = 3600
	client.streamTimer = startPollTimer("stream", client.updateInterval, client.log, func() {})
	client.metricsTimer = startPollTimer("metrics", client.metricsInterval, client.log, func() {})
	stream, metrics := client.streamTimer, client.metricsTimer

	client.Sleep()
	if client.streamTimer != nil || client.metricsTimer != nil {
		t.Fatal("Sleep must clear both poll timers")
	}
	if !stream.isStopped() || !metrics.isStopped() {
		t.Fatal("Sleep must stop both poll timers")
	}

	client.decisionStore.TryBeginStreamPoll() // Wake's first poll skips instead of calling LAPI.
	client.Wake()
	if client.streamTimer == nil || client.metricsTimer == nil {
		t.Fatal("Wake must start both poll timers")
	}
	stream, metrics = client.streamTimer, client.metricsTimer

	client.Close()
	if !stream.isStopped() || !metrics.isStopped() {
		t.Fatal("Close must stop both poll timers")
	}
}

// TestYaegi_pollTimer_manyLoopsStopIndependently runs many production poll timers under yaegi
// v0.16.1, the interpreter Traefik uses, stops half, and fails if a stopped loop keeps running
// or a live loop stalls. On master the select-based loops shared one case slice per statement.
func TestYaegi_pollTimer_manyLoopsStopIndependently(t *testing.T) {
	yaegitest.Run(t, yaegitest.GoPath(t), pollTimerManyLoopsYaegiSource())
}

// pollTimerManyLoopsYaegiSource is a package main that drives many production poll timers.
func pollTimerManyLoopsYaegiSource() string {
	return fmt.Sprintf(`package main

import (
	"fmt"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	lapi %q
)

const loops = 16

func main() {
	runtime.GOMAXPROCS(2)
	var counts [loops]int64
	stops := make([]func(), loops)
	for i := 0; i < loops; i++ {
		counter := &counts[i]
		stops[i] = lapi.StartPollTimerForTest(time.Millisecond, func() { atomic.AddInt64(counter, 1) })
	}
	defer func() {
		for _, stop := range stops {
			stop()
		}
	}()
	for i := 0; i < loops; i++ {
		waitAtLeast(&counts[i], 5)
	}
	for i := 0; i < loops; i += 2 {
		stops[i]()
	}
	// A fire that passed the stopped check before stop may still finish once.
	time.Sleep(20 * time.Millisecond)
	var frozen [loops]int64
	for i := 0; i < loops; i++ {
		frozen[i] = atomic.LoadInt64(&counts[i])
	}
	for i := 1; i < loops; i += 2 {
		waitAtLeast(&counts[i], frozen[i]+20)
	}
	for i := 0; i < loops; i += 2 {
		if got := atomic.LoadInt64(&counts[i]); got != frozen[i] {
			fmt.Fprintf(os.Stderr, "stopped loop %%d kept running: %%d then %%d\n", i, frozen[i], got)
			os.Exit(1)
		}
	}
}

func waitAtLeast(counter *int64, want int64) {
	deadline := time.Now().Add(10 * time.Second)
	for atomic.LoadInt64(counter) < want {
		if time.Now().After(deadline) {
			fmt.Fprintf(os.Stderr, "loop stalled at %%d, want at least %%d\n", atomic.LoadInt64(counter), want)
			os.Exit(1)
		}
		time.Sleep(time.Millisecond)
	}
}
`, yaegitest.ModulePath+"/pkg/lapi")
}

// Test_pollLoop_failedWorkRetriesThenSucceedsAtInterval fails if a failed work call waits the full
// interval instead of the retry, or if a successful one does not go back to the interval.
func Test_pollLoop_failedWorkRetriesThenSucceedsAtInterval(t *testing.T) {
	var runs int64
	poll := startPollLoop("test", 0, time.Hour, func() time.Duration { return time.Millisecond }, discardLoggerForTest(), func() bool {
		return atomic.AddInt64(&runs, 1) >= 3
	})
	t.Cleanup(poll.stop)
	// Two failures each re-arm at the 1 ms retry; the third run succeeds.
	waitPollRuns(t, &runs, 3)
	time.Sleep(50 * time.Millisecond)
	if got := atomic.LoadInt64(&runs); got != 3 {
		t.Fatalf("poll ran %d times, want 3: a success must wait the 1 h interval", got)
	}
}

// Test_startRetryPollTimer_firstPollRunsNow fails if the stream timer waits one interval before
// its first poll: with a 7200 s alone interval, a failed first poll would then be 2 hours late.
func Test_startRetryPollTimer_firstPollRunsNow(t *testing.T) {
	var runs int64
	poll := startRetryPollTimer("test", 3600, discardLoggerForTest(), func() bool {
		atomic.AddInt64(&runs, 1)
		return true
	}, func() time.Duration { return failedPollRetry })
	t.Cleanup(poll.stop)
	waitPollRuns(t, &runs, 1)
	if poll.interval != time.Hour || poll.retry() != failedPollRetry {
		t.Fatalf("interval=%s retry=%s, want 1h and %s", poll.interval, poll.retry(), failedPollRetry)
	}
}

// Test_failedPollDelay fails if a failed poll waits longer than failedPollRetry, or longer than
// one interval when the interval is shorter.
func Test_failedPollDelay(t *testing.T) {
	cases := []struct {
		interval time.Duration
		want     time.Duration
	}{
		{interval: 7200 * time.Second, want: 60 * time.Second},
		{interval: 60 * time.Second, want: 60 * time.Second},
		{interval: 10 * time.Second, want: 10 * time.Second},
	}
	for _, delayCase := range cases {
		if got := failedPollDelay(delayCase.interval); got != delayCase.want {
			t.Fatalf("failedPollDelay(%s)=%s, want %s", delayCase.interval, got, delayCase.want)
		}
	}
}
