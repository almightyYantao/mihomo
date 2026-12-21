package vmess

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
)

func testTLSServer(t *testing.T) net.Listener {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node.test"},
		DNSNames: []string{"node.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	return l
}

func dialFingerprinted(t *testing.T, addr string, noRenegotiation bool) *utls.UConn {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	u := utls.UClient(raw, &utls.Config{ServerName: "node.test", InsecureSkipVerify: true}, utls.HelloChrome_Auto)
	if noRenegotiation {
		if err := disableRenegotiation(u); err != nil {
			t.Fatal(err)
		}
	}
	if err := u.Handshake(); err != nil {
		t.Fatal(err)
	}
	return u
}

// A node with the device proof and a client-fingerprint (uTLS) together: the
// browser presets allow renegotiation, and such a connection refuses to export
// keying material, which failed every dial to the node.
func TestDeviceProofExporterWithClientFingerprint(t *testing.T) {
	l := testTLSServer(t)
	defer l.Close()

	plain := dialFingerprinted(t, l.Addr().String(), false)
	ps := plain.ConnectionState()
	if _, err := ps.ExportKeyingMaterial("x", nil, 32); err == nil {
		t.Fatal("expected the preset to refuse ExportKeyingMaterial (the bug this guards)")
	}

	fixed := dialFingerprinted(t, l.Addr().String(), true)
	fs := fixed.ConnectionState()
	ekm, err := fs.ExportKeyingMaterial("x", nil, 32)
	if err != nil || len(ekm) != 32 {
		t.Fatalf("ExportKeyingMaterial after disableRenegotiation: %v (len %d)", err, len(ekm))
	}
}

// The fingerprint on the wire stays the browser's: the same extensions in the
// same order, the renegotiation_info extension byte for byte.
func TestDisableRenegotiationKeepsTheClientHello(t *testing.T) {
	build := func(fix bool) *utls.UConn {
		c1, c2 := net.Pipe()
		t.Cleanup(func() { c1.Close(); c2.Close() })
		u := utls.UClient(c1, &utls.Config{ServerName: "node.test"}, utls.HelloChrome_120)
		if fix {
			if err := disableRenegotiation(u); err != nil {
				t.Fatal(err)
			}
		} else if err := u.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		return u
	}
	a, b := build(false), build(true)
	// Chrome shuffles the extension order per connection: compare the sets.
	kinds := func(u *utls.UConn) map[string]int {
		m := map[string]int{}
		for _, e := range u.Extensions {
			m[fmt.Sprintf("%T", e)]++
		}
		return m
	}
	if !reflect.DeepEqual(kinds(a), kinds(b)) {
		t.Fatalf("extensions differ: %v vs %v", kinds(a), kinds(b))
	}
	reneg := func(u *utls.UConn) []byte {
		for _, e := range u.Extensions {
			if r, ok := e.(*utls.RenegotiationInfoExtension); ok {
				buf := make([]byte, r.Len())
				_, _ = r.Read(buf)
				return buf
			}
		}
		t.Fatal("no renegotiation_info extension in the preset")
		return nil
	}
	if ra, rb := reneg(a), reneg(b); !bytes.Equal(ra, rb) {
		t.Fatalf("renegotiation_info differs: %x vs %x", ra, rb)
	}
	if !a.HandshakeState.Hello.SecureRenegotiationSupported || !b.HandshakeState.Hello.SecureRenegotiationSupported {
		t.Fatal("SecureRenegotiationSupported changed")
	}
}
