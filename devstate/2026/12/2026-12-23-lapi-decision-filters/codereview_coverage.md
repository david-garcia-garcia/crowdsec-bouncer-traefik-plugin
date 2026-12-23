# Test coverage

1. [hard] Stream query tests race the request — `pkg/lapi/zzz_decision_query_test.go:161` — `waitStreamFetches` returns when the Client counts a poll, before the request is sent, so `recorder.seen()[:2]` can panic with one recorded query; the full local run failed this way in `TestStreamQuery_AloneSendsOnlyStartup`, and a repeated run in `TestStreamQuery_CarriesFiltersOnEveryPoll`
   Fix: Wait until the fake server has recorded the wanted number of queries, in all four stream query tests
   Status: done
   Argument: `queryRecorder.waitFor` waits on the recorded queries; the query, live and WARN tests pass 40 times in a row.
