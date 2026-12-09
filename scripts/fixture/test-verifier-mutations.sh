#!/usr/bin/env bash
# Positive controls for the shell verifier (P2-I08): each deliberate weakening of
# verify-no-egress.sh must make the isolation tests FAIL. Works on a temporary
# copy; the real script is never changed.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/scripts/qualification"; cp -r "$here" "$tmp/scripts/fixture"; cp "$here/../qualification/classify_gotest.py" "$tmp/scripts/qualification/"
ln -s "$here/../../go.mod" "$tmp/go.mod"; ln -s "$here/../../internal" "$tmp/internal"; ln -s "$here/../../tools" "$tmp/tools"; ln -s "$here/../../cmd" "$tmp/cmd"; ln -s "$here/../../go.sum" "$tmp/go.sum"
v="$tmp/scripts/fixture/verify-no-egress.sh"; orig="$(cat "$v")"
fail=0
mutate() { # NAME python-replace-old python-replace-new
  printf '%s\n' "$orig" >"$v"
  python3 -I - "$v" "$2" "$3" <<'PY'
import sys
p, old, new = sys.argv[1:4]
s = open(p).read()
assert s.count(old) == 1, old
open(p, "w").write(s.replace(old, new))
PY
  if bash "$tmp/scripts/fixture/test-isolation.sh" >"$tmp/out.log" 2>&1; then echo "FAIL: mutation survived: $1"; fail=1; else echo "ok: mutation detected by the isolation tests: $1 ($(grep -c '^FAIL' "$tmp/out.log") failing control(s))"; fi
}
mutate "interface check removed" '[ "$n" = lo ] || say "interface $n exists"' ':'
mutate "IPv4 route check removed" 'say "IPv4 route via $d"' ':'
mutate "IPv6 route check removed" 'say "IPv6 route via $d"' ':'
mutate "IPv6 filter widened to everything" '$10 != "lo" {print $10}' '$10 == "never" {print $10}'
mutate "probes removed" 'if (exec 3<>"/dev/udp/$1/9") 2>/dev/null; then say "a datagram socket to $1 was accepted: a route exists"; fi' ':'
mutate "verdict always clean" 'exit "$bad"' 'exit 0'
[ "$fail" -eq 0 ] && echo "verifier mutation controls PASSED" || { echo "verifier mutation controls FAILED"; exit 1; }
