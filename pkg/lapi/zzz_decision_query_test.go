package lapi

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/decisionstore"
	logger "github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/logger"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/reclaim"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/yaegitest"
)

// reservedQueryWord has every character that would change a query if it were not encoded.
const reservedQueryWord = "a&startup=true#b+c%20d e"

// queryRecorder keeps the raw query of each decision request a fake LAPI or CAPI answers.
type queryRecorder struct {
	mu      sync.Mutex
	queries []string
	host    string
}

// newQueryRecorder starts a fake LAPI and CAPI with no decisions.
func newQueryRecorder(t *testing.T) *queryRecorder {
	t.Helper()
	recorder := &queryRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		switch {
		case strings.Contains(req.URL.Path, crowdsecCapiLoginRoute):
			_, _ = rw.Write([]byte(`{"code":200,"token":"fresh","expire":"later"}`))
		case strings.Contains(req.URL.Path, "decisions/stream"):
			recorder.add(req.URL.RawQuery)
			_, _ = rw.Write([]byte(`{"new":[],"deleted":[]}`))
		case strings.Contains(req.URL.Path, "decisions"):
			recorder.add(req.URL.RawQuery)
			_, _ = rw.Write([]byte("null"))
		}
	}))
	t.Cleanup(server.Close)
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	recorder.host = parsed.Host
	return recorder
}

// add records one raw query.
func (r *queryRecorder) add(rawQuery string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, rawQuery)
}

// seen is a copy of the recorded raw queries.
func (r *queryRecorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.queries...)
}

// waitFor is the first want raw queries, once the server has recorded them. Client.StreamFetches counts
// a poll before its request is sent, so it cannot tell that the query arrived.
func (r *queryRecorder) waitFor(t *testing.T, want int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if queries := r.seen(); len(queries) >= want {
			return queries[:want]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("recorded queries = %q, want %d", r.seen(), want)
	return nil
}

// newFilteredClient builds a Client in mode against recorder, closed on cleanup.
func newFilteredClient(t *testing.T, recorder *queryRecorder, mode string, configure func(cfg *configuration.Config)) *Client {
	t.Helper()
	cfg := testStreamConfig(recorder.host, 0)
	cfg.LapiMode = mode
	if mode == configuration.AloneMode {
		cfg.LapiCapiMachineID = "machine"
		cfg.LapiCapiPassword = "secret"
	}
	configure(cfg)
	log := logger.New("ERROR")
	client, err := New(cfg, log, "test", decisionstore.NewMemory(log), "router", "bind")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// parseTestQuery decodes rawQuery as LAPI does.
func parseTestQuery(t *testing.T, rawQuery string) url.Values {
	t.Helper()
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		t.Fatalf("query %q: %v", rawQuery, err)
	}
	return values
}

// TestStreamQuery_NoFilterIsUnchanged proves the exact stream query without filters or extra scopes.
func TestStreamQuery_NoFilterIsUnchanged(t *testing.T) {
	recorder := newQueryRecorder(t)
	newFilteredClient(t, recorder, configuration.StreamMode, func(cfg *configuration.Config) {
		cfg.LapiScenariosNotContaining = []string{" ", ","}
	})
	if got := recorder.waitFor(t, 1)[0]; got != "startup=true&scopes=ip,range" {
		t.Fatalf("stream query = %q", got)
	}
}

// TestStreamQuery_EncodesReservedCharacters proves a scope or filter word cannot change the query.
func TestStreamQuery_EncodesReservedCharacters(t *testing.T) {
	recorder := newQueryRecorder(t)
	newFilteredClient(t, recorder, configuration.StreamMode, func(cfg *configuration.Config) {
		cfg.LapiStreamScopes = []string{reservedQueryWord}
		cfg.LapiOrigins = []string{reservedQueryWord}
		cfg.LapiScenariosContaining = []string{reservedQueryWord}
		cfg.LapiScenariosNotContaining = []string{reservedQueryWord}
	})
	want := url.Values{
		"startup":                  {"true"},
		"scopes":                   {"ip,range," + reservedQueryWord},
		"origins":                  {reservedQueryWord},
		"scenarios_containing":     {reservedQueryWord},
		"scenarios_not_containing": {reservedQueryWord},
	}
	if got := parseTestQuery(t, recorder.waitFor(t, 1)[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("stream query decodes to %v, want %v", got, want)
	}
}

// TestStreamQuery_CarriesFiltersOnEveryPoll proves startup=true and startup=false both send the filters.
func TestStreamQuery_CarriesFiltersOnEveryPoll(t *testing.T) {
	recorder := newQueryRecorder(t)
	newFilteredClient(t, recorder, configuration.StreamMode, func(cfg *configuration.Config) {
		cfg.LapiOrigins = []string{"cscli", "crowdsec"}
		cfg.LapiScenariosContaining = []string{"HTTP"}
		cfg.LapiScenariosNotContaining = []string{"probing"}
		cfg.LapiUpdateIntervalSeconds = 1
	})
	const filters = "&scopes=ip,range&origins=crowdsec,cscli&scenarios_containing=http&scenarios_not_containing=probing"
	want := []string{"startup=true" + filters, "startup=false" + filters}
	if got := recorder.waitFor(t, 2); !reflect.DeepEqual(got, want) {
		t.Fatalf("stream queries = %q, want %q", got, want)
	}
}

// TestStreamQuery_AloneSendsOnlyStartup proves CAPI gets neither scopes nor filters.
func TestStreamQuery_AloneSendsOnlyStartup(t *testing.T) {
	recorder := newQueryRecorder(t)
	newFilteredClient(t, recorder, configuration.AloneMode, func(cfg *configuration.Config) {
		cfg.LapiOrigins = []string{"cscli"}
		cfg.LapiScenariosContaining = []string{"http"}
		cfg.LapiScenariosNotContaining = []string{"probing"}
		cfg.LapiUpdateIntervalSeconds = 1
	})
	want := []string{"startup=true", "startup=false"}
	if got := recorder.waitFor(t, 2); !reflect.DeepEqual(got, want) {
		t.Fatalf("CAPI queries = %q, want %q", got, want)
	}
}

// TestLiveLookup_BothQueriesCarryFilters proves the IP and header-scope queries send the filters in live and none.
func TestLiveLookup_BothQueriesCarryFilters(t *testing.T) {
	for _, mode := range []string{configuration.LiveMode, configuration.NoneMode} {
		t.Run(mode, func(t *testing.T) {
			recorder := newQueryRecorder(t)
			client := newFilteredClient(t, recorder, mode, func(cfg *configuration.Config) {
				cfg.LapiOrigins = []string{"console"}
				cfg.LapiScenariosContaining = []string{reservedQueryWord}
				cfg.LapiScenariosNotContaining = []string{"http-probing"}
			})
			if _, _, err := client.LiveLookup("203.0.113.7", map[string]string{"Country": "FR"}, 60); err != nil {
				t.Fatal(err)
			}
			queries := recorder.seen()
			if len(queries) != 2 {
				t.Fatalf("live queries = %q, want the IP and the header-scope query", queries)
			}
			for i, want := range []url.Values{{"ip": {"203.0.113.7"}}, {"scope": {"Country"}, "value": {"FR"}}} {
				want.Set("origins", "console")
				want.Set("scenarios_containing", reservedQueryWord)
				want.Set("scenarios_not_containing", "http-probing")
				if got := parseTestQuery(t, queries[i]); !reflect.DeepEqual(got, want) {
					t.Errorf("query %d decodes to %v, want %v", i, got, want)
				}
			}
		})
	}
}

// TestLiveLookup_NoFilterIsUnchanged proves the exact live IP query without filters.
func TestLiveLookup_NoFilterIsUnchanged(t *testing.T) {
	for _, mode := range []string{configuration.LiveMode, configuration.NoneMode} {
		recorder := newQueryRecorder(t)
		client := newFilteredClient(t, recorder, mode, func(*configuration.Config) {})
		if _, _, err := client.LiveLookup("203.0.113.7", nil, 60); err != nil {
			t.Fatal(err)
		}
		if got := recorder.seen(); !reflect.DeepEqual(got, []string{"ip=203.0.113.7"}) {
			t.Errorf("%s: live queries = %q", mode, got)
		}
	}
}

// TestOpen_DecisionFilterWarnings proves which WARN lines a connection logs about its filters, each once,
// and that a second Open of the same connection adds none.
func TestOpen_DecisionFilterWarnings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     string
		origins  []string
		exclude  []string
		wantMsgs []string
		// wantOrigins is the origins attribute of the WARN, or empty when it has none.
		wantOrigins string
	}{
		{name: "no filter", mode: configuration.StreamMode},
		{name: "stream with blanks", mode: configuration.StreamMode, origins: []string{" , "}, exclude: []string{""}},
		{name: "known origins in stream", mode: configuration.StreamMode, origins: []string{"capi", "cscli"}, exclude: []string{"http"}, wantMsgs: []string{MsgStreamFiltersHideDecisions}},
		{name: "scenario in stream", mode: configuration.StreamMode, exclude: []string{"http"}, wantMsgs: []string{MsgStreamFiltersHideDecisions}},
		{name: "known origins in live", mode: configuration.LiveMode, origins: []string{"capi", "cscli"}, exclude: []string{"http"}},
		{name: "profile origin", mode: configuration.LiveMode, origins: []string{"crowdsec/my-Profile"}},
		{name: "unknown origins in stream", mode: configuration.StreamMode, origins: []string{"cscli", "foo", "bar"}, wantMsgs: []string{MsgUnknownOrigins, MsgStreamFiltersHideDecisions}, wantOrigins: "bar,foo"},
		{name: "unknown origin in none", mode: configuration.NoneMode, origins: []string{"crowdsec/"}, wantMsgs: []string{MsgUnknownOrigins}, wantOrigins: "crowdsec/"},
		{name: "alone with an unknown origin", mode: configuration.AloneMode, origins: []string{"foo"}, wantMsgs: []string{MsgDecisionFiltersIgnored}},
		{name: "alone with a scenario", mode: configuration.AloneMode, exclude: []string{"http"}, wantMsgs: []string{MsgDecisionFiltersIgnored}},
		{name: "alone with blanks", mode: configuration.AloneMode, origins: []string{" , "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reclaim.ResetForTestWith(0)
			t.Cleanup(func() { reclaim.ResetForTest() })
			recorder := newQueryRecorder(t)
			cfg := testStreamConfig(recorder.host, 0)
			cfg.LapiMode = tc.mode
			cfg.LapiOrigins = tc.origins
			cfg.LapiScenariosNotContaining = tc.exclude
			log, sink := newTestLogSink(slog.LevelWarn)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			var incarnations [2]string
			for i := range incarnations {
				client, err := Open(ctx, cfg, log, "router", "test")
				if err != nil {
					t.Fatal(err)
				}
				incarnations[i] = client.Incarnation()
			}
			if incarnations[0] != incarnations[1] {
				t.Fatal("the second Open did not reuse the connection")
			}

			logged := sink.String()
			for _, msg := range []string{MsgUnknownOrigins, MsgDecisionFiltersIgnored, MsgStreamFiltersHideDecisions} {
				want := 0
				if slices.Contains(tc.wantMsgs, msg) {
					want = 1
				}
				if got := strings.Count(logged, msg); got != want {
					t.Errorf("%q logged %d times, want %d:\n%s", msg, got, want, logged)
				}
			}
			if tc.wantOrigins != "" && !strings.Contains(logged, `"origins":"`+tc.wantOrigins+`"`) {
				t.Errorf("WARN does not name %q:\n%s", tc.wantOrigins, logged)
			}
		})
	}
}

// TestYaegi_DecisionFilters runs validation, both identities, the WARN and the live query with filters
// under Yaegi, the way Traefik loads the plugin.
func TestYaegi_DecisionFilters(t *testing.T) {
	yaegitest.Run(t, yaegitest.GoPath(t), yaegiDecisionFiltersProgram)
}

// yaegiDecisionFiltersProgram is the package main program TestYaegi_DecisionFilters interprets.
const yaegiDecisionFiltersProgram = `package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"

	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	"github.com/david-garcia-garcia/crowdsec-bouncer-traefik-plugin/pkg/lapi"
)

func exitWithFailure(message string) {
	println(message)
	os.Exit(1)
}

func main() {
	var queries []string
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		queries = append(queries, req.URL.RawQuery)
		_, _ = rw.Write([]byte("null"))
	}))
	defer server.Close()

	cfg := configuration.New()
	cfg.LapiEnabled = true
	cfg.LapiKey = "test-key"
	cfg.LapiHost = strings.TrimPrefix(server.URL, "http://")
	cfg.LapiMetricsUpdateIntervalSeconds = 0
	noFilterKey := lapi.OwnershipKey(cfg, "router")
	noFilterSession := lapi.SessionHex(cfg)

	var logged bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logged, nil))
	cfg.LapiOrigins = []string{"cscli,Lists:x"}
	if _, err := configuration.ValidateParams(cfg, log); err == nil || !strings.Contains(err.Error(), "Lists:x") {
		exitWithFailure("lists:<name> must fail validation")
	}
	cfg.LapiOrigins = []string{"capi, foo", "CSCLI"}
	cfg.LapiScenariosNotContaining = []string{"A&b,"}
	if _, err := configuration.ValidateParams(cfg, log); err != nil {
		exitWithFailure(err.Error())
	}
	if lapi.OwnershipKey(cfg, "router") == noFilterKey || lapi.SessionHex(cfg) == noFilterSession {
		exitWithFailure("filters must change both keys")
	}

	client, err := lapi.Open(context.Background(), cfg, log, "router", "test")
	if err != nil {
		exitWithFailure(err.Error())
	}
	if _, _, err := client.LiveLookup("203.0.113.7", nil, 0); err != nil {
		exitWithFailure(err.Error())
	}
	want := "ip=203.0.113.7&origins=CAPI,cscli,foo&scenarios_not_containing=a%26b"
	if len(queries) != 1 || queries[0] != want {
		exitWithFailure("live query: " + strings.Join(queries, " | "))
	}
	if strings.Count(logged.String(), lapi.MsgUnknownOrigins) != 1 || !strings.Contains(logged.String(), "\"origins\":\"foo\"") {
		exitWithFailure("unknown-origin WARN: " + logged.String())
	}
	if strings.Contains(logged.String(), lapi.MsgStreamFiltersHideDecisions) {
		exitWithFailure("a live connection must not log the stream WARN: " + logged.String())
	}
}
`
