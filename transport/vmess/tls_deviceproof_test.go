package vmess

import (
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/deviceproof"
)

// A client that has not enrolled a device key must still be able to dial a
// node that asks for the proof: it connects without one and the node decides.
// Failing here would cut off every such client as soon as a node leaves "off".
func TestSendDeviceProofWithoutCertificateDoesNotFailTheDial(t *testing.T) {
	if has, _ := deviceproof.Status(); has {
		t.Skip("a certificate is installed in this process")
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	exporter := func(string, []byte, int) ([]byte, error) {
		return make([]byte, deviceproof.ExporterLen), nil
	}
	if err := sendDeviceProof(client, "1", exporter); err != nil {
		t.Fatalf("dial failed without a certificate: %v", err)
	}

	// Nothing was written: the proxy protocol's own bytes go first.
	_ = server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _ := server.Read(make([]byte, 1)); n != 0 {
		t.Fatal("something was written to the connection without a certificate")
	}
	// And the connection is still usable.
	go func() { _, _ = client.Write([]byte("x")) }()
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := server.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatalf("connection was closed: n=%d err=%v", n, err)
	}
}
