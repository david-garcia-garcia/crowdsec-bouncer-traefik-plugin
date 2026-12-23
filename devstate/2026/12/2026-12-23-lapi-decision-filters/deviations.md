# Deviations

- [x] taken  equal filters share the decision store, not the connection
  Asked: values are de-duplicated and sorted "so equivalent configurations share one connection".
  Instead: two middlewares with equal filters share one decision store and keep one connection each; equivalent spellings keep one middleware's connection across a reload.
  Owner: `pkg/lapi/identity.go`
  Why: the connection key includes the middleware name for every LAPI setting (`core_plugin_lapi_reclaim-key`).
  By: explore
  Requester: not asked
- [x] taken  filters stay out of the identity in `alone`
  Asked: the filters are part of the identity of the LAPI connection and of the decision store.
  Instead: they are, in `stream`, `live` and `none`. In `alone` they are ignored, stay out of both keys, and log one warning at connection start.
  Owner: `pkg/lapi/identity.go`
  Why: `alone` does not send them, and `liveGatePeriodSecs` already keeps a setting its mode ignores from reopening the connection.
  By: explore
  Requester: not asked
