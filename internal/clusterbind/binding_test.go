package clusterbind

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestBindingValidation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	token := []byte("test-token\n")
	doc := document{Version: 1, Endpoint: "192.0.2.1:443", ServerName: "cluster.example", CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), ClusterUID: "uid", Username: "auditor", TokenFile: "token", TokenSHA256: hash(token)}
	encode := func(d document) []byte {
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	readSecret := func(path string, _ int64) ([]byte, error) {
		if path != "/private/token" {
			t.Errorf("path %q", path)
		}
		return token, nil
	}
	raw := encode(doc)
	read := func(string, int64) ([]byte, error) { return raw, nil }
	b, path, digest, err := load("/private/binding", hash(raw), read, readSecret)
	if err != nil || b.Token != "test-token" || path != "/private/token" || digest != hash(token) {
		t.Fatalf("binding=%+v path=%s err=%v", b, path, err)
	}
	if _, _, _, err = load("/private/binding", hash([]byte("wrong")), read, readSecret); err == nil {
		t.Fatal("accepted wrong grant digest")
	}
	for _, change := range []func(*document){
		func(d *document) { d.Endpoint = "cluster.example:443" }, func(d *document) { d.Endpoint = "0.0.0.0:443" },
		func(d *document) { d.TokenFile = "../token" }, func(d *document) { d.TokenSHA256 = hash([]byte("other")) },
		func(d *document) { d.CAPEM = "bad" }, func(d *document) { d.Version = 2 },
	} {
		d := doc
		change(&d)
		raw = encode(d)
		if _, _, _, err = load("/private/binding", hash(raw), read, readSecret); err == nil {
			t.Fatalf("accepted invalid binding %+v", d)
		}
	}
	raw = []byte(`{"version":1,"version":1}`)
	if _, _, _, err = load("/private/binding", hash(raw), read, readSecret); err == nil {
		t.Fatal("accepted duplicate fields")
	}
}
