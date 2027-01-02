# Deviations

- [x] withdrawn  a goroutine on the body path of an observed WAF leg
  Asked: let a body that missed the read deadline through when it can be forwarded whole, else keep the 400.
  Instead: an observed leg waits for the body without cutting the read, which lifts the "no goroutine on this path" constraint for observed legs only.
  Owner: `pkg/wafhop/body.go`
  Why: a cut body cannot be resumed on HTTP/1.1 or HTTP/2, so forwarding it whole is only possible without the cut.
  By: explore
  Requester: declined on 2027-01-01. The cut and the HTTP 400 stay in every mode; `pkg/wafhop` does not change
