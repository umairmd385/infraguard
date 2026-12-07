#!/usr/bin/env bash
# status.sh NAME:OUTCOME:CODE...: one argument per mandatory step, OUTCOME as
# GitHub reports it and CODE the step's exit status where known (2 means it
# could not run). Writes PASS, FAIL or INCOMPLETE; only PASS exits 0.
set -euo pipefail
result=PASS
[ "$#" -gt 0 ] || result=INCOMPLETE
details=""
for step in "$@"; do
  IFS=: read -r name outcome code <<<"$step"
  case "$outcome:$code" in
  success:*) state=PASS ;;
  failure:2) state=INCOMPLETE ;;
  failure:*) state=FAIL ;;
  *) state=INCOMPLETE ;;
  esac
  details+="$name $state"$'\n'
  if [ "$state" = FAIL ]; then
    result=FAIL
  elif [ "$state" = INCOMPLETE ] && [ "$result" = PASS ]; then
    result=INCOMPLETE
  fi
done
out="${QUALIFICATION_STATUS_FILE:-evidence/STATUS.txt}"
mkdir -p "$(dirname "$out")"
printf '%s\n%s' "$result" "$details" | tee "$out"
case "$result" in
PASS) exit 0 ;;
FAIL) exit 1 ;;
*) exit 2 ;;
esac
