#!/usr/bin/env python3
"""Explicit native Phase 18B automation. Never publishes or grants acceptance."""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
Q = "scripts/qualification/"
EXTERNAL = (
    "independent-confinement", "independent-security-review", "hardware-durability",
    "publisher-authenticity", "hosted-qualification", "controlled-sarif-ingestion",
    "bounded-filesystem-exhaustion", "performance-acceptance", "controlled-pilot", "release-authorization",
)


def capture(args, env=None):
    return subprocess.check_output(args, cwd=ROOT, env=env, text=True).strip()


def identity():
    return capture([sys.executable, Q + "source-identity.py"])


def clean():
    return not capture(["git", "status", "--porcelain", "--untracked-files=all"])


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--execute", action="store_true")
    p.add_argument("--native", action="store_true", help="authorize native qualification scripts")
    p.add_argument("--candidate", required=True, help="full committed Git SHA")
    p.add_argument("--fingerprint", required=True, help="source-identity.py SHA-256")
    p.add_argument("--evidence-dir", required=True, type=pathlib.Path, help="new directory outside the checkout")
    p.add_argument("--vuln-db", required=True, type=pathlib.Path, help="preprovisioned local vulnerability database")
    p.add_argument("--schema-python", required=True, type=pathlib.Path, help="preprovisioned SARIF schema interpreter")
    args = p.parse_args()
    if not args.execute or not args.native:
        p.error("execution requires both --execute and --native")
    if not re.fullmatch(r"[0-9a-f]{40}", args.candidate) or not re.fullmatch(r"[0-9a-f]{64}", args.fingerprint):
        p.error("full candidate SHA and fingerprint required")
    if capture(["git", "rev-parse", "HEAD"]) != args.candidate or not clean() or identity() != args.fingerprint:
        p.error("checkout must be clean and match both supplied identities")
    out = args.evidence_dir
    if not out.is_absolute() or out != out.resolve() or out.is_relative_to(ROOT) or out.exists():
        p.error("evidence directory must be a new absolute path outside the checkout")
    parent = out.parent
    st = parent.stat()
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        p.error("evidence parent must be owned by the operator and private")
    db = args.vuln_db
    schema = args.schema_python
    if not db.is_absolute() or not db.is_dir() or not schema.is_absolute() or not os.access(schema, os.X_OK):
        p.error("local vulnerability database and executable schema interpreter required")
    os.umask(0o077)
    out.mkdir(mode=0o700)
    # No ambient credentials, proxy settings or Go flags are inherited.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR", "USER", "LANG") if k in os.environ}
    env.update(GOTOOLCHAIN="local", GOENV="off", GOPROXY="off", GOSUMDB="off",
               GOFLAGS="-mod=readonly", FUZZTIME="3m", INFRAGUARD_SCHEMA_PYTHON=str(schema),
               INFRAGUARD_COLLECTOR_EVIDENCE=str(out / "pinned"),
               INFRAGUARD_PACKET_EVIDENCE=str(out / "packet"))
    platform = {"system": os.uname().sysname, "machine": os.uname().machine,
                "kernel": os.uname().release}
    results = []
    started = utc()

    def record(name, status, **extra):
        results.append(dict(name=name, status=status, **extra))
        save()

    def save():
        data = {"version": 1, "candidate": args.candidate, "fingerprint": args.fingerprint,
                "platform": platform, "started": started, "activities": results,
                "acceptance": "BLOCKED", "note": "Independent acceptance and release authorization remain required."}
        tmp = out / "summary.pending"
        tmp.write_text(json.dumps(data, indent=2) + "\n")
        tmp.replace(out / "summary.json")

    def run(name, command, extra=None, timeout=86400, blocked_codes=()):
        log = out / (name + ".log")
        start = time.monotonic()
        status, rc = "BLOCKED", None
        try:
            with log.open("xb") as f:
                f.write(("command: " + json.dumps(command) + "\n").encode())
                f.flush()
                proc = subprocess.Popen(command, cwd=ROOT, env={**env, **(extra or {})},
                                        stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
                try:
                    rc = proc.wait(timeout=timeout)
                except (subprocess.TimeoutExpired, KeyboardInterrupt):
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    raise
            status = "PASSED" if rc == 0 else ("BLOCKED" if rc in blocked_codes else "FAILED")
        except (OSError, subprocess.TimeoutExpired) as e:
            with log.open("ab") as f:
                f.write((type(e).__name__ + "\n").encode())
            status = "FAILED"
        record(name, status, command=command, exit_code=rc, seconds=round(time.monotonic()-start, 3),
               log=log.name, sha256=digest(log))
        return status == "PASSED"

    def skip(names, reason, status="NOT_RUN"):
        for name in names:
            record(name, status, reason=reason)

    # Preflight itself probes native namespaces and verifies locally cached modules.
    stages = [
        ("gating", ["bash", Q + "mandatory.sh", str(out / "gating-tests.log"), "",
                    "--", "bash", Q + "test-gating.sh"], {}),
        ("build", ["go", "build", "./..."], {}),
        ("vet", ["go", "vet", "./..."], {}),
        ("suite", ["bash", "scripts/test.sh"], {}),
        ("repeat-store", ["go", "test", "-race", "-count=20", "./internal/store/...", "./internal/authz/..."], {}),
        ("collection", ["bash", Q + "mandatory.sh", str(out / "collection-tests.log"),
                        "TestPinnedClusterBindingIsWatched TestNativeCollectionIdentityAndScope TestProtectedExport TestRedactPreservesSourceAndPointers TestRedactRejectsAmbiguousOrInvalidInput",
                        "--", "go", "test", "-race", "-count=1", "-v", "./internal/authz", "./internal/clusterbind", "./internal/kubecollect", "./internal/protection"], {}),
        ("cluster-transport", ["bash", "scripts/fixture/run-fixture-tests.sh", "--race", "--run", "Cluster|PinnedDial|Unapproved|AWS|Published",
                              "--require", "TestClusterReadsAreFixedAndRecorded", "--require", "TestRejectUnapprovedOperations",
                              "--require", "TestPinnedDial", "--require", "TestClusterStopsAtTheFirstUnwrittenRecord",
                              "--require", "TestSignMatchesThePublishedExample", "--require", "TestAWSReadsAreFixedSignedAndRecorded",
                              "--require", "TestAWSRefusesAnythingElse", "--require", "TestAWSRefusesAForbiddenAddress",
                              "--require", "TestAWSCollectionThroughTheGuard", "./internal/netguard"], {}),
        ("protect-cli", ["bash", Q + "mandatory.sh", str(out / "protect-tests.log"), "TestProtectCreatesPrivateNonOverwritingExports",
                         "--", "go", "test", "-race", "-count=1", "-v", "-run", "^TestProtectCreatesPrivateNonOverwritingExports$", "./internal/cli"], {}),
        ("pinned", ["bash", Q + "mandatory.sh", str(out / "pinned-tests.log"), "",
                    "--", "bash", Q + "pinned-collector.sh"], {}),
        ("sarif", ["bash", Q + "mandatory.sh", str(out / "sarif-tests.log"), "TestExportSARIFSchemaFixtures TestExportOfflineSARIF",
                   "--", "bash", Q + "sarif.sh"], {}),
        ("repeat-netguard", ["bash", Q + "mandatory.sh", str(out / "repeat-netguard-tests.log"), "",
                             "--", "bash", "scripts/fixture/run-fixture-tests.sh", "--race", "--count", "20", "--timeout", "40m", "./internal/netguard"], {}),
        ("ledger", ["bash", Q + "mandatory.sh", str(out / "ledger-tests.log"), "", "--",
                    "bash", "scripts/fixture/run-fixture-tests.sh", "--run", "^TestRealLedgerFailureNeverLetsAnythingLeaveUnrecorded$",
                    "--require", "TestRealLedgerFailureNeverLetsAnythingLeaveUnrecorded", "./internal/netguard"], {}),
        ("store", ["bash", Q + "mandatory.sh", str(out / "store-tests.log"),
                   "TestQualifyFullReportLifecycle TestQualifyResourceLimits TestConcurrentOSProcessesDoNotCorruptEachOthersRun TestEncryptedRotationAndHistoricalReads TestConfidentialSealFailureCannotFallBack TestConfidentialReportCannotFallBackToPlaintext TestEncryptedProcessCrashRecovery TestEncryptedConcurrentProcesses TestEncryptedDiskWriteFailures",
                   "--", "go", "test", "-race", "./internal/store/...", "-v", "-timeout", "90m"],
                  {"INFRAGUARD_REAL_FS": "1", "INFRAGUARD_QUALIFY": "1", "INFRAGUARD_CROSS_PROCESS": "1"}),
        ("cancellation", ["bash", Q + "mandatory.sh", str(out / "cancellation-tests.log"), "", "--",
                          "bash", "scripts/fixture/run-fixture-tests.sh", "--qualify", "--timeout", "20m",
                          "--run", "^TestQualifyCancellationRepeated$", "--require", "TestQualifyCancellationRepeated", "./internal/netguard"], {}),
        ("packet", ["bash", Q + "mandatory.sh", str(out / "packet-tests.log"), "TestQualifyPackets TestQualifyPacketsFailStop TestQualifyPacketsHandshake",
                    "--", "bash", Q + "packet-capture.sh"], {}),
        ("no-traffic", ["bash", Q + "mandatory.sh", str(out / "no-traffic-tests.log"), "TestShippedAuditSendsNoPacket",
                        "--", "go", "test", "-count=1", "-v", "-run", "^TestShippedAuditSendsNoPacket$", "./cmd/infraguard"], {}),
        ("release-boundary", ["bash", Q + "mandatory.sh", str(out / "boundary-tests.log"), "",
                              "--", "bash", "scripts/release/verify-boundary.sh", str(out / "boundary")], {}),
        ("shutdown", ["bash", Q + "mandatory.sh", str(out / "shutdown-tests.log"), "TestQualifyShutdownLatency",
                       "--", "go", "test", "-count=1", "-v", "-run", "^TestQualifyShutdownLatency$", "-timeout", "60m", "./cmd/infraguard"],
                      {"INFRAGUARD_QUALIFY": "1"}),
        ("vulnerability", ["go", "run", "golang.org/x/vuln/cmd/govulncheck@v1.10.0", "-db", db.as_uri(), "./..."], {}),
        ("dependencies", ["bash", Q + "dependencies.sh", str(out / "dependencies")], {}),
        ("mutations", ["bash", Q + "run-mutations.sh"], {}),
        ("fuzz", ["bash", Q + "fuzz.sh"], {}),
    ]
    if platform["system"] != "Linux" or platform["machine"] not in ("x86_64", "aarch64"):
        record("preflight", "BLOCKED", reason="native Linux amd64 or arm64 required")
        skip(["format"] + [s[0] for s in stages], "preflight blocked", "SKIPPED")
    elif not run("preflight", ["bash", Q + "preflight.sh", "--json"], timeout=900, blocked_codes=(1, 2)):
        skip(["format"] + [s[0] for s in stages], "preflight did not pass", "SKIPPED")
    else:
        files = capture(["git", "ls-files", "*.go"]).splitlines()
        log = out / "format.log"
        command = ["gofmt", "-l", *files]
        start = time.monotonic()
        with log.open("xb") as f:
            proc = subprocess.run(command, cwd=ROOT, env=env, stdout=f, stderr=subprocess.STDOUT)
        format_ok = proc.returncode == 0 and log.stat().st_size == 0
        record("format", "PASSED" if format_ok else "FAILED", command=command, exit_code=proc.returncode,
               seconds=round(time.monotonic()-start, 3), log=log.name, sha256=digest(log))
        if not format_ok:
            skip([s[0] for s in stages], "format failed")
        else:
            for name, command, extra in stages:
                if not clean() or identity() != args.fingerprint:
                    skip([s[0] for s in stages if s[0] not in {r["name"] for r in results}], "source identity changed")
                    break
                before = set((ROOT / "evidence/qualification/mutations").glob("*")) if name == "mutations" else set()
                blocked = (2, 3, 5) if name in {
                    "suite", "collection", "cluster-transport", "protect-cli", "pinned", "sarif",
                    "repeat-netguard", "ledger", "store", "cancellation", "packet",
                    "no-traffic", "release-boundary", "shutdown", "mutations"
                } else ()
                run(name, command, extra, blocked_codes=blocked)
                if name == "fuzz":
                    # A zero exit can also mean that a named fuzz target was absent.
                    sections = (out / "fuzz.log").read_text(errors="replace").split("\nFUZZ ")[1:]
                    inventory = json.loads((ROOT / "docs/project/PRODUCT-IMPLEMENTATION-INVENTORY.json").read_text())
                    expected = {(str(pathlib.PurePosixPath(p.split(":")[0]).parent).removeprefix("internal/"),
                                 p.split(":")[1]) for p in inventory["fuzz_declarations"]}
                    seen = set()
                    valid = True
                    for section in sections:
                        header, _, body = section.partition("\n")
                        parts = header.split()
                        if len(parts) != 2 or "fuzz: elapsed:" not in body or "\nPASS\n" not in body:
                            valid = False
                        else:
                            seen.add(tuple(parts))
                    record("fuzz-evidence", "PASSED" if valid and seen == expected and len(sections) == len(expected)
                           else "BLOCKED", reason="all declared targets require completed campaign output")
                if name == "mutations":
                    after = set((ROOT / "evidence/qualification/mutations").glob("*")) - before
                    if len(after) == 1:
                        shutil.copytree(after.pop(), out / "mutation-evidence")
                    else:
                        record("mutation-evidence", "BLOCKED", reason="unique campaign evidence unavailable")
    unchanged = clean() and capture(["git", "rev-parse", "HEAD"]) == args.candidate and identity() == args.fingerprint
    record("final-identity", "PASSED" if unchanged else "FAILED")
    for name in EXTERNAL:
        record(name, "BLOCKED", reason="separate independently reviewed evidence and owner acceptance required")
    # Inventory all evidence files, including outputs from the existing scripts.
    inventory = {str(f.relative_to(out)): digest(f) for f in sorted(out.rglob("*"))
                 if f.is_file() and f.name not in ("summary.pending", "sha256.json") and not f.is_symlink()}
    (out / "sha256.json").write_text(json.dumps(inventory, indent=2) + "\n")
    print("Acceptance BLOCKED. Review", out / "summary.json")
    return 1 if any(r["status"] == "FAILED" for r in results) else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print("BLOCKED:", type(exc).__name__, file=sys.stderr)
        sys.exit(2)
