//go:build linux

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/umairmd385/infraguard/internal/audit"
	"github.com/umairmd385/infraguard/internal/protection"
	"golang.org/x/sys/unix"
)

func testEncryptionKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func sealTestRun(t *testing.T, root, runID string, key []byte, confidential bool) {
	t.Helper()
	r, err := Create(context.Background(), root, runID, now)
	must(t, err)
	defer r.Close()
	if confidential {
		must(t, r.SealConfidential(key))
	} else {
		must(t, r.Seal(key))
	}
	must(t, r.AddInput([]byte("SYNTHETIC-INPUT-CANARY")))
	must(t, r.AddEvidence(evidence(t, "SYNTHETIC-EVIDENCE-CANARY")))
	must(t, r.Audit("authorization", map[string]string{"decision": "SYNTHETIC-AUDIT-CANARY"}))
	_, err = r.Publish(report(runID))
	must(t, err)
}

func TestEncryptedRotationAndHistoricalReads(t *testing.T) {
	root := rootDir(t)
	a, b := testEncryptionKey(0x41), testEncryptionKey(0x42)
	sealTestRun(t, root, id('a'), a, true)
	sealTestRun(t, root, id('b'), b, true)
	for _, tc := range []struct {
		id         string
		key, wrong []byte
	}{{id('a'), a, b}, {id('b'), b, a}} {
		good, err := InspectWithKey(root, tc.id, tc.key)
		must(t, err)
		if !good.Succeeded() {
			t.Fatalf("correct key: %s", good.Reason)
		}
		for _, bad := range [][]byte{nil, tc.wrong} {
			r, err := InspectWithKey(root, tc.id, bad)
			must(t, err)
			if r.Published {
				t.Fatal("wrong or missing key accepted")
			}
		}
		dir := filepath.Join(root, tc.id)
		ledger, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
		must(t, err)
		must(t, audit.VerifyConfidential(ledger, tc.key, tc.id))
		if audit.VerifyConfidential(ledger, tc.wrong, tc.id) == nil {
			t.Fatal("wrong audit key accepted")
		}
		entries, err := os.ReadDir(dir)
		must(t, err)
		for _, entry := range entries {
			body, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			must(t, err)
			if bytes.Contains(body, []byte("SYNTHETIC-")) {
				t.Fatalf("%s leaked plaintext", entry.Name())
			}
		}
	}
	from, err := os.ReadFile(filepath.Join(root, id('a'), "input-snapshot.json.enc"))
	must(t, err)
	if _, err := protection.OpenStored(a, id('b'), "input-snapshot.json", from); err == nil {
		t.Fatal("cross-run substitution accepted")
	}
	for _, bad := range [][]byte{from[:len(from)-1], append([]byte{}, from...)} {
		if len(bad) == len(from) {
			bad[8] ^= 1
		}
		if _, err := protection.OpenStored(a, id('a'), "input-snapshot.json", bad); err == nil {
			t.Fatal("damaged key metadata or ciphertext accepted")
		}
	}
}

// A failed request for confidential mode permanently stops the run.
func TestConfidentialSealFailureCannotFallBack(t *testing.T) {
	root := rootDir(t)
	r := create(t, root, id('a'))
	must(t, r.Audit("authorization", map[string]string{"decision": "allowed"}))
	if r.SealConfidential(testEncryptionKey(1)) == nil {
		t.Fatal("late confidential seal accepted")
	}
	if r.AddInput([]byte("SYNTHETIC-INPUT-CANARY")) == nil {
		t.Fatal("plaintext fallback accepted")
	}
	if _, err := r.Publish(report(id('a'))); err == nil {
		t.Fatal("complete publication after failed seal")
	}
}

func TestConfidentialReportCannotFallBackToPlaintext(t *testing.T) {
	root := rootDir(t)
	key := testEncryptionKey(1)
	runID := id('a')
	sealTestRun(t, root, runID, key, true)
	dir := filepath.Join(root, runID)
	sealedPath := filepath.Join(dir, "report.json.enc")
	sealed, err := os.ReadFile(sealedPath)
	must(t, err)
	plain, err := protection.OpenStored(key, runID, "report.json", sealed)
	must(t, err)
	defer clear(plain)
	plainPath := filepath.Join(dir, "report.json")
	must(t, os.WriteFile(plainPath, plain, 0o600))
	res, err := InspectWithKey(root, runID, key)
	must(t, err)
	if res.Published {
		t.Fatal("accepted conflicting report files")
	}
	must(t, os.Remove(sealedPath))
	res, err = InspectWithKey(root, runID, key)
	must(t, err)
	if res.Published {
		t.Fatal("accepted plaintext with a confidential ledger")
	}
	// Construct an internally consistent plaintext report with an encrypted
	// ledger. Even matching public hashes must not permit a downgrade.
	r := create(t, root, id('b'))
	must(t, r.ledger.Confidential(key))
	_, err = r.Publish(report(id('b')))
	must(t, err)
	res, err = InspectWithKey(root, id('b'), key)
	must(t, err)
	if res.Published || res.Reason != "confidential audit requires an encrypted report" {
		t.Fatalf("plaintext downgrade: %+v", res)
	}
}

func TestEncryptedCrashHelper(t *testing.T) {
	root, stage := os.Getenv("IG_ENCRYPTED_CRASH_ROOT"), os.Getenv("IG_ENCRYPTED_CRASH_STAGE")
	if root == "" {
		t.Skip("subprocess only")
	}
	fakeFS(t)
	kill := func() { _ = unix.Kill(os.Getpid(), unix.SIGKILL); select {} }
	oldWrite := writeFile
	writeFile = func(f *os.File, p []byte) (int, error) {
		name := filepath.Base(f.Name())
		match := stage == "input-half" && name == "input-snapshot.json.enc" ||
			stage == "evidence-half" && name == "evidence-000001.json.enc" ||
			stage == "ledger-half" && name == "audit.jsonl" && bytes.Contains(p, []byte(`"type":"report-publishing"`))
		if match {
			_, _ = oldWrite(f, p[:len(p)/2])
			_ = f.Sync()
			kill()
		}
		return oldWrite(f, p)
	}
	crash = func(at string) {
		if at == stage {
			kill()
		}
	}
	r, err := Create(context.Background(), root, id('a'), now)
	must(t, err)
	must(t, r.SealConfidential(testEncryptionKey(1)))
	must(t, r.AddInput([]byte("SYNTHETIC-INPUT-CANARY")))
	must(t, r.AddEvidence(evidence(t, "SYNTHETIC-EVIDENCE-CANARY")))
	_, err = r.Publish(report(id('a')))
	must(t, err)
	if stage == "before-close" {
		kill()
	}
	must(t, r.Close())
}

func TestEncryptedProcessCrashRecovery(t *testing.T) {
	for _, stage := range []string{"created", "input-half", "evidence-half", "partial-half", "partial-synced", "written-charged", "cutoff", "ledger-half", "announced", "renamed", "directory-synced", "ended", "before-close"} {
		t.Run(stage, func(t *testing.T) {
			root := rootDir(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestEncryptedCrashHelper$")
			cmd.Env = append(os.Environ(), "IG_ENCRYPTED_CRASH_ROOT="+root, "IG_ENCRYPTED_CRASH_STAGE="+stage)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("not killed: %v %s", err, out)
			}
			res, err := InspectWithKey(root, id('a'), testEncryptionKey(1))
			if err != nil {
				t.Fatal(err)
			}
			complete := stage == "ended" || stage == "before-close"
			if res.Succeeded() != complete {
				t.Fatalf("stage %s: published=%v reason=%s", stage, res.Published, res.Reason)
			}
			dir := filepath.Join(root, id('a'))
			entries, err := os.ReadDir(dir)
			must(t, err)
			for _, e := range entries {
				body, err := os.ReadFile(filepath.Join(dir, e.Name()))
				must(t, err)
				if bytes.Contains(body, []byte("SYNTHETIC-")) {
					t.Errorf("%s contains plaintext", e.Name())
				}
			}
		})
	}
}

func TestEncryptedWriterHelper(t *testing.T) {
	root := os.Getenv("IG_ENCRYPTED_WRITER_ROOT")
	if root == "" {
		t.Skip("subprocess only")
	}
	fakeFS(t)
	runID := os.Getenv("IG_ENCRYPTED_WRITER_ID")
	var r *Run
	var err error
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		r, err = Create(context.Background(), root, runID, now)
		if !errors.Is(err, ErrLocked) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if errors.Is(err, ErrExists) {
		os.Exit(3)
	}
	must(t, err)
	defer r.Close()
	must(t, r.SealConfidential(testEncryptionKey(1)))
	must(t, r.AddInput([]byte("SYNTHETIC-INPUT-CANARY")))
	must(t, r.AddEvidence(evidence(t, "SYNTHETIC-EVIDENCE-CANARY")))
	_, err = r.Publish(report(runID))
	must(t, err)
}

func TestEncryptedConcurrentProcesses(t *testing.T) {
	root := rootDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	ids := []string{id('a'), id('b'), id('c'), id('d'), id('e'), id('e'), id('e'), id('e')}
	type result struct {
		id  string
		err error
	}
	results := make(chan result, len(ids))
	for _, runID := range ids {
		go func(runID string) {
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestEncryptedWriterHelper$")
			cmd.Env = append(os.Environ(), "IG_ENCRYPTED_WRITER_ROOT="+root, "IG_ENCRYPTED_WRITER_ID="+runID)
			results <- result{runID, cmd.Run()}
		}(runID)
	}
	done := map[string]int{}
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for received := 0; received < len(ids); {
		select {
		case r := <-results:
			received++
			if r.err == nil {
				done[r.id]++
			} else {
				var e *exec.ExitError
				if !errors.As(r.err, &e) || e.ExitCode() != 3 {
					t.Fatalf("writer %s: %v", r.id, r.err)
				}
			}
		case <-ticker.C:
			for _, runID := range ids {
				res, err := InspectWithKey(root, runID, testEncryptionKey(1))
				if err == nil && res.Published && (res.Report == nil || res.Report.RunID != runID) {
					t.Fatal("partial or cross-run report accepted")
				}
				wrong, _ := InspectWithKey(root, runID, testEncryptionKey(2))
				if wrong.Published {
					t.Fatal("wrong key accepted during publication")
				}
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	for _, c := range "abcde" {
		runID := id(byte(c))
		if done[runID] != 1 {
			t.Fatalf("%s: %d successful writers", runID, done[runID])
		}
		res, err := InspectWithKey(root, runID, testEncryptionKey(1))
		must(t, err)
		if !res.Succeeded() {
			t.Fatalf("%s: %s", runID, res.Reason)
		}
	}
}

// ENOSPC is injected at the write boundary. This does not exercise a full filesystem.
func TestEncryptedDiskWriteFailures(t *testing.T) {
	for _, mode := range []string{"sealed", "confidential"} {
		for _, stage := range []string{"input-snapshot.json.enc", "evidence-000001.json.enc", "report.json.partial", "audit.jsonl", "report-publishing", "run-end", "sync-input", "sync-evidence", "sync-report", "rename"} {
			t.Run(fmt.Sprintf("%s/%s", mode, stage), func(t *testing.T) {
				root := rootDir(t)
				sealTestRun(t, root, id('b'), testEncryptionKey(2), true)
				previous, err := os.ReadFile(filepath.Join(root, id('b'), "report.json.enc"))
				must(t, err)
				r := create(t, root, id('a'))
				if mode == "confidential" {
					must(t, r.SealConfidential(testEncryptionKey(1)))
				} else {
					must(t, r.Seal(testEncryptionKey(1)))
				}
				switch stage {
				case "rename":
					inject(t, "rename", "", false)
				case "report-publishing", "run-end":
					old := writeFile
					t.Cleanup(func() { writeFile = old })
					writeFile = func(f *os.File, p []byte) (int, error) {
						if filepath.Base(f.Name()) == "audit.jsonl" && bytes.Contains(p, []byte(`"type":"`+stage+`"`)) {
							return 0, unix.ENOSPC
						}
						return old(f, p)
					}
				case "sync-input", "sync-evidence", "sync-report":
					name := map[string]string{"sync-input": "input-snapshot.json.enc", "sync-evidence": "evidence-000001.json.enc", "sync-report": "report.json.partial"}[stage]
					inject(t, "sync", name, false)
				default:
					inject(t, "write", stage, false)
				}
				err = r.AddInput([]byte("SYNTHETIC-INPUT-CANARY"))
				if err == nil {
					err = r.AddEvidence(evidence(t, "SYNTHETIC-EVIDENCE-CANARY"))
				}
				if err == nil {
					_, err = r.Publish(report(id('a')))
				}
				if err == nil {
					t.Fatal("injected failure accepted")
				}
				if _, err = r.Publish(report(id('a'))); err == nil {
					t.Fatal("published after failure")
				}
				must(t, r.Close())
				res, err := InspectWithKey(root, id('a'), testEncryptionKey(1))
				if err == nil && res.Published {
					t.Fatal("failed run published")
				}
				current, err := os.ReadFile(filepath.Join(root, id('b'), "report.json.enc"))
				must(t, err)
				if !bytes.Equal(previous, current) {
					t.Fatal("historical evidence changed")
				}
				entries, err := os.ReadDir(filepath.Join(root, id('a')))
				must(t, err)
				for _, entry := range entries {
					body, err := os.ReadFile(filepath.Join(root, id('a'), entry.Name()))
					must(t, err)
					if strings.Contains(string(body), "SYNTHETIC-INPUT-CANARY") || strings.Contains(string(body), "SYNTHETIC-EVIDENCE-CANARY") {
						t.Fatal("plaintext fallback")
					}
				}
			})
		}
	}
}
