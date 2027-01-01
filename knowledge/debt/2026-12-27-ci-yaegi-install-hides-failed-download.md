# Fail the CI install step when the Yaegi download fails

IssueKey: 2026-12-27-failed-open-legs-header
Size: small
Action: note

## Why this follow-up
The step `Install Yaegi` of `.github/workflows/main.yml` runs `curl -sfL ... | bash` without `pipefail`. When curl fails, bash reads an empty script and the step passes. The job then fails minutes later in `make yaegi_test`, with exit code 2 and no cause, which looks like a failing plugin test.

## Why it was not taken
The workflow file is not part of the verdict header change.

## Risks
A failed download costs a full CI run and an investigation of code that is not at fault.

## Context
Run 52117440166, job 161154232326: the install step ended in the second it started, and the Yaegi step failed in the second it started, where a normal run takes about 41 seconds. The job log was not read, so the failed download is inferred from the timing. In a `golang:1.22` container, a download that answers 404 gives the same result: the install step exits 0 and `make yaegi_test` exits 2 with `yaegi: No such file or directory`.

Proposed: `set -o pipefail` in that step, and `yaegi version` after the install. The step `Install golangci-lint` has the same shape.
