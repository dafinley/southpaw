#!/bin/sh
set -eu
if [ -n "${ARGS_FILE:-}" ]; then
    printf '%s\n' "$*" > "$ARGS_FILE"
fi
status=${FAKE_SOUTHPAW_STATUS:-pass}
outcome=pass
findings='[]'
risk=0
case "$status" in
    pass) code=0 ;;
    warn|degraded|fail)
        code=1
        if [ "$status" = fail ]; then code=2; fi
        outcome=fail
        risk=10
        findings='[{"id":"identity.non_root","section":"identity","message":"root","severity":"fail","score":10}]'
        ;;
    invalid-json) printf 'not-json'; exit 0 ;;
    command-error) printf 'boom' >&2; exit 42 ;;
    empty) printf '{}'; exit 0 ;;
    null) printf 'null'; exit 0 ;;
    unknown) code=0 ;;
    mismatch) code=2; status=pass ;;
    bad-check) code=0; status=pass; outcome=unknown ;;
    bad-risk) code=0; status=pass; risk=10 ;;
    missing-score)
        code=1; status=warn; outcome=unknown
        findings='[{"id":"identity.non_root","section":"identity","message":"unknown","severity":"warn"}]'
        ;;
    bad-findings) code=0; status=pass; findings='[{}]' ;;
    incomplete) printf '{"status":"pass","findings":[]}'; exit 0 ;;
    *) exit 43 ;;
esac
printf '{"status":"%s","risk_total":%s,"warn_threshold":5,"fail_threshold":10,"checks":{"identity.non_root":"%s"},"identity":{},"filesystem":{},"sandbox":{},"network":{},"findings":%s}' "$status" "$risk" "$outcome" "$findings"
exit "$code"
