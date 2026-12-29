// Command release-sign signs or verifies a named release artifact.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/umairmd385/infraguard/internal/supplychain"
)

const maxArtifact = 128 << 20

func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected regular file")
	}
	if info.Size() > limit {
		return nil, errors.New("file exceeds size limit")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("file exceeds size limit")
	}
	return data, nil
}

func run(args []string) error {
	if len(args) != 3 || (args[0] != "sign" && args[0] != "verify") {
		return errors.New("usage: release-sign sign|verify ARTIFACT SIGNATURE_FILE")
	}
	mode, path, sigPath := args[0], args[1], args[2]
	data, err := readFile(path, maxArtifact)
	if err != nil {
		return err
	}
	if len(data) > maxArtifact {
		return errors.New("artifact exceeds size limit")
	}
	name := filepath.Base(path)
	if strings.ContainsAny(name, "\r\n") || name == "." {
		return errors.New("invalid artifact name")
	}
	trusted := strings.TrimSpace(os.Getenv("INFRAGUARD_RELEASE_PUBLIC_KEY"))
	if mode == "sign" {
		private := strings.TrimSpace(os.Getenv("INFRAGUARD_RELEASE_SIGNING_KEY"))
		bundle, err := supplychain.SignBytes(name, data, private, time.Now())
		if err != nil {
			return err
		}
		// Refuse to write a signature if the configured private key is not
		// the one corresponding to the independently configured public key.
		if err := supplychain.VerifyBytesWithKey(name, data, bundle, trusted); err != nil {
			return err
		}
		out, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			return err
		}
		f, err := os.OpenFile(sigPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = f.Write(append(out, '\n'))
		return errors.Join(err, f.Close())
	}
	sig, err := readFile(sigPath, 64<<10)
	if err != nil {
		return err
	}
	if len(sig) > 64<<10 {
		return errors.New("signature exceeds size limit")
	}
	bundle, err := supplychain.ParseSignature(sig)
	if err != nil {
		return err
	}
	return supplychain.VerifyBytesWithKey(name, data, bundle, trusted)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "release-sign:", err)
		os.Exit(1)
	}
}
