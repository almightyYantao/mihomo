package deviceproof

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// makeCert builds a certificate with the given claims. The device signature
// is a placeholder: the kernel does not verify it, the node does.
func makeCert(t *testing.T, epk string, exp time.Time) string {
	t.Helper()
	body, err := json.Marshal(certClaims{SID: "s", DKID: "d", EPK: epk, IAT: time.Now().Unix(), EXP: exp.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return certPrefix + "." + b64.EncodeToString(body) + "." + b64.EncodeToString([]byte("sig"))
}

func reset() {
	mu.Lock()
	ephemPub, ephemPriv, cert, certExp = nil, nil, "", 0
	mu.Unlock()
}

func TestPreambleNeedsCertificate(t *testing.T) {
	reset()
	if _, err := Preamble("n", make([]byte, ExporterLen)); !errors.Is(err, ErrNoCert) {
		t.Fatalf("want ErrNoCert with no certificate installed, got %v", err)
	}
}

func TestSetCertRejectsCertificateForAnotherKey(t *testing.T) {
	reset()
	if _, err := PublicKey(); err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	err := SetCert(makeCert(t, b64.EncodeToString(otherPub), time.Now().Add(time.Minute)))
	if err == nil {
		t.Fatal("accepted a certificate issued for another process's key")
	}
}

func TestSetCertRejectsExpired(t *testing.T) {
	reset()
	epk, _ := PublicKey()
	if err := SetCert(makeCert(t, epk, time.Now().Add(-time.Second))); err == nil {
		t.Fatal("accepted an expired certificate")
	}
}

func TestPreambleSignsWithEphemeralKeyAndStopsAtExpiry(t *testing.T) {
	reset()
	defer func() { now = time.Now }()
	epk, _ := PublicKey()
	c := makeCert(t, epk, time.Now().Add(time.Minute))
	if err := SetCert(c); err != nil {
		t.Fatal(err)
	}
	exporter := make([]byte, ExporterLen)
	p, err := Preamble("node-1", exporter)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(p), magic) {
		t.Fatal("preamble does not start with the magic")
	}
	wantLen := len(magic) + 2 + len(c) + 8 + nonceLen + ed25519.SignatureSize
	if len(p) != wantLen {
		t.Fatalf("preamble length = %d, want %d", len(p), wantLen)
	}
	// The signature must verify under the key the certificate names.
	tail := p[len(magic)+2+len(c):]
	ts, nonce, sig := tail[:8], tail[8:8+nonceLen], tail[8+nonceLen:]
	msg := "lbdp-v1\nnode-1\n" + itoa(ts) + "\n" + hexs(nonce) + "\n" + hexs(exporter)
	mu.RLock()
	pub := ephemPub
	mu.RUnlock()
	if !ed25519.Verify(pub, []byte(msg), sig) {
		t.Fatal("preamble signature does not verify under the ephemeral key")
	}

	now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, err := Preamble("node-1", exporter); !errors.Is(err, ErrNoCert) {
		t.Fatalf("want ErrNoCert after the certificate expired, got %v", err)
	}
}

func itoa(be []byte) string {
	var v uint64
	for _, b := range be {
		v = v<<8 | uint64(b)
	}
	const digits = "0123456789"
	if v == 0 {
		return "0"
	}
	var out []byte
	for v > 0 {
		out = append([]byte{digits[v%10]}, out...)
		v /= 10
	}
	return string(out)
}

func hexs(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, h[c>>4], h[c&15])
	}
	return string(out)
}
