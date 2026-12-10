#!/usr/bin/env bash
# End-to-end regression test of run-mutations.sh (IG-Q-01) on a throwaway module:
# every status the runner can record, skipped tests and subtests, caching, and
# selection by id or milestone. It needs go, git, jq and python3, and touches
# nothing outside a temporary directory.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/ig-mutrunner-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
repo="$work/toy"
mkdir -p "$repo/scripts/qualification/mutations" "$repo/calc"
cp "$here/run-mutations.sh" "$repo/scripts/qualification/"
cp "$here/classify_gotest.py" "$here/pyunit_json.py" "$repo/scripts/qualification/"
cd "$repo"
cat >go.mod <<'GO'
module toy

go 1.21
GO
cat >calc/calc.go <<'GO'
package calc

import "time"

func Add(a, b int) int { return a + b }
func Mul(a, b int) int { return a * b }

var slow = false

func Wait() {
	if slow {
		time.Sleep(time.Minute)
	}
}

var ready = true
var late = 0
GO
cat >calc/main_test.go <<'GO'
package calc

import (
	"os"
	"testing"
)

// the package fails after every test has passed
func TestMain(m *testing.M) {
	code := m.Run()
	if late != 0 {
		code = 1
	}
	os.Exit(code)
}
GO
cat >calc/one.py <<'PY'
def one():
    return 1
PY
cat >calc/test_one.py <<'PY'
import unittest

import one


class T(unittest.TestCase):
    def test_one(self):
        self.assertEqual(one.one(), 1)

    def test_skip(self):
        self.skipTest("no")
PY
cat >calc/calc_test.go <<'GO'
package calc

import "testing"

func TestCaught(t *testing.T) {
	if Add(1, 2) != 3 {
		t.Fatal("add")
	}
}
func TestSurvives(t *testing.T) {
	if Mul(2, 3) != 6 {
		t.Fatal("mul")
	}
}
func TestSkips(t *testing.T) { t.Skip("no qualified filesystem here") }
func TestSkipsChild(t *testing.T) {
	t.Run("a", func(t *testing.T) {
		if Add(1, 1) != 2 {
			t.Fatal("add")
		}
	})
	t.Run("b", func(t *testing.T) { t.Skip("no qualified filesystem here") })
}
func TestWaits(t *testing.T) { Wait() }
func TestReady(t *testing.T) {
	if !ready {
		t.Fatal("ready")
	}
}
func TestAlwaysFails(t *testing.T) { t.Fatal("broken baseline") }
GO
m() { # id milestone file original mutated test
  jq -n --arg id "$1" --arg ms "$2" --arg f "$3" --arg o "$4" --arg mu "$5" --arg t "$6" \
    '{id:$id,milestone:$ms,invariant:"x",file:$f,original:$o,mutated:$mu,detecting_test:$t,detecting_package:"./calc/...",expected_failure_mode:"x"}'
}
py() { # id milestone original mutated test
  jq -n --arg id "$1" --arg ms "$2" --arg o "$3" --arg mu "$4" --arg t "$5" \
    '{id:$id,milestone:$ms,invariant:"x",file:"calc/one.py",original:$o,mutated:$mu,detecting_test:$t,detecting_package:"python:calc/test_one.py",expected_failure_mode:"x"}'
}
jq -s '{schema:1,candidate_description:"toy",mutations:.}' \
  <(m T-CAUGHT A calc/calc.go 'return a + b' 'return a - b' TestCaught) \
  <(m T-SURVIVED A calc/calc.go 'return a * b' 'return b * a' TestSurvives) \
  <(m T-SKIPPED B calc/calc.go 'return a + b' 'return a - b' TestSkips) \
  <(m T-SKIPPED-CHILD B calc/calc.go 'return a + b' 'return a - b' TestSkipsChild) \
  <(m T-MISSING B calc/calc.go 'return a + b' 'return a - b' TestDoesNotExist) \
  <(m T-COMPILE B calc/calc.go 'return a + b' 'return a +' TestCaught) \
  <(m T-TIMEOUT B calc/calc.go 'var slow = false' 'var slow = true' TestWaits) \
  <(m T-INFRA B calc/calc.go 'var ready = true' 'var ready = func() bool { panic("boom") }()' TestReady) \
  <(m T-BASELINE B calc/calc.go 'return a + b' 'return a - b' TestAlwaysFails) \
  <(m T-SOURCE B calc/calc.go 'return a / b' 'return a - b' TestCaught) \
  <(m T-CRASH B calc/calc.go 'return a * b' 'var p *int; return *p' TestSurvives) \
  <(m T-LATE-FAIL B calc/calc.go 'var late = 0' 'var late = 1' TestCaught) \
  <(py T-PY-CAUGHT C 'return 1' 'return 2' T.test_one) \
  <(py T-PY-SKIP C 'return 1' 'return 2' T.test_skip) \
  <(py T-PY-ERROR C 'return 1' 'return {}["k"]' T.test_one) \
  >scripts/qualification/mutations/manifest.json
git init -q . && git add -A && git -c user.email=t@t -c user.name=t commit -qm toy

fail=0
status_of() { jq -r --arg id "$1" '.[]|select(.id==$id).status' "$2"; }
expect() { # results id want
  got="$(status_of "$2" "$1")"
  if [ "$got" != "$3" ]; then echo "FAIL: $2 is '$got', want '$3'"; fail=1; else echo "ok: $2 = $3"; fi
}
export INFRAGUARD_MUTATION_TEST_TIMEOUT=20 INFRAGUARD_MUTATION_BUILD_TIMEOUT=60
rc=0
bash scripts/qualification/run-mutations.sh >"$work/all.log" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || { echo "FAIL: a run with unqualified results exited 0"; fail=1; }
res="$(ls -d evidence/qualification/mutations/*/ | tail -n 1)results.json"
expect "$res" T-CAUGHT CAUGHT
expect "$res" T-SURVIVED SURVIVED
expect "$res" T-SKIPPED TEST_SKIPPED
expect "$res" T-SKIPPED-CHILD TEST_SKIPPED
expect "$res" T-MISSING TEST_NOT_RUN
expect "$res" T-COMPILE COMPILE_ERROR
expect "$res" T-TIMEOUT TIMEOUT
expect "$res" T-INFRA INFRA_ERROR
expect "$res" T-BASELINE BASELINE_FAILED
expect "$res" T-SOURCE SOURCE_MISMATCH
expect "$res" T-CRASH INFRA_ERROR
expect "$res" T-LATE-FAIL INFRA_ERROR
expect "$res" T-PY-CAUGHT CAUGHT
expect "$res" T-PY-SKIP TEST_SKIPPED
expect "$res" T-PY-ERROR INFRA_ERROR   # an unexpected exception is never CAUGHT

# selection: by id and by milestone; an unknown selector is an error; the default runs everything
rc=0; bash scripts/qualification/run-mutations.sh --id T-CAUGHT >"$work/id.log" 2>&1 || rc=$?
[ "$rc" -eq 0 ] || { echo "FAIL: --id T-CAUGHT should qualify (rc=$rc)"; fail=1; }
res2="$(ls -d evidence/qualification/mutations/*/ | tail -n 1)results.json"
[ "$(jq length "$res2")" = 1 ] || { echo "FAIL: --id ran $(jq length "$res2") mutations"; fail=1; }
rc=0; bash scripts/qualification/run-mutations.sh --milestone A >"$work/ms.log" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || { echo "FAIL: milestone A holds a survivor, the run must fail"; fail=1; }
[ "$(jq length "$(ls -d evidence/qualification/mutations/*/ | tail -n 1)results.json")" = 2 ] || { echo "FAIL: --milestone A should select 2"; fail=1; }
rc=0; bash scripts/qualification/run-mutations.sh --id NOPE >"$work/no.log" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || { echo "FAIL: an unknown id must fail"; fail=1; }
[ "$(jq length "$res")" = 15 ] || { echo "FAIL: the default run did not cover the whole manifest"; fail=1; }

[ "$fail" -eq 0 ] && echo "run-mutations.sh regression test PASSED" || { echo "run-mutations.sh regression test FAILED"; exit 1; }
