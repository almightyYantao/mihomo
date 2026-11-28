// Package deviceproof is the client half of LB Connect's handshake device
// proof (握手设备证明).
//
// A node that enforces it only accepts a TLS connection whose first bytes
// prove the client holds the device key registered for its session. The
// device key lives in hardware and is driven by the host app, so the kernel
// never sees it. Instead:
//
//   - the kernel creates an Ed25519 key pair in memory at startup and hands
//     the public half to the host app (GET /lb/device-proof);
//   - the app has the device key sign a short-lived connection certificate
//     for that public key and gives it back (PUT /lb/device-proof);
//   - on every TLS connection to a proxy with device-proof enabled, the
//     kernel signs a preamble with the in-memory key, bound to that TLS
//     session through the TLS exporter, and sends it before the proxy
//     protocol.
//
// Neither private key is ever written to disk, so a copied config file or
// profile directory cannot produce a valid proof.
//
// Wire format (must match lb-node internal/deviceproof):
//
//	"LBDP1" | u16 certLen | cert | u64 ts | nonce[16] | sig[64]
//	cert = "LBDC1." + b64url(JSON{sid,dkid,epk,iat,exp}) + "." + b64url(sigDevice)
//	sig  = Ed25519( "lbdp-v1\n" + nodeID + "\n" + ts + "\n" +
//	                hex(nonce) + "\n" + hex(tlsExporter) )
package deviceproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	magic      = "LBDP1"
	certPrefix = "LBDC1"
	// ExporterLabel is the RFC 9266 channel-binding exporter label.
	ExporterLabel = "EXPORTER-Channel-Binding"
	// ExporterLen is how many exporter bytes are bound into the signature.
	ExporterLen = 32

	nonceLen   = 16
	maxCertLen = 2048
)

var b64 = base64.RawURLEncoding

type certClaims struct {
	SID  string `json:"sid"`
	DKID string `json:"dkid"`
	EPK  string `json:"epk"`
	IAT  int64  `json:"iat"`
	EXP  int64  `json:"exp"`
}

var (
	mu        sync.RWMutex
	ephemPub  ed25519.PublicKey
	ephemPriv ed25519.PrivateKey
	cert      string
	certExp   int64

	now = time.Now
)

func ensureKeyLocked() error {
	if ephemPriv != nil {
		return nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ephemPub, ephemPriv = pub, priv
	return nil
}

// PublicKey returns this process's ephemeral public key, base64url encoded.
// The key is created on first use and lives only in memory.
func PublicKey() (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if err := ensureKeyLocked(); err != nil {
		return "", err
	}
	return b64.EncodeToString(ephemPub), nil
}

// ErrNoCert means this process has no usable connection certificate.
//
// It is not a reason to refuse the dial. Whether a connection without a proof
// is acceptable is the node's call: a node in report mode only records it,
// and a node in enforce mode lets through the users the panel exempted
// (third-party-client allowlist). Refusing here would cut off every client
// that has not enrolled a device key yet (platforms without the enrollment
// code, or a build with it switched off) the moment a node leaves "off".
var ErrNoCert = errors.New("device proof: no connection certificate")

// Status reports whether a certificate is installed and when it expires
// (unix seconds, 0 when none).
func Status() (hasCert bool, exp int64) {
	mu.RLock()
	defer mu.RUnlock()
	return cert != "" && now().Unix() < certExp, certExp
}

// SetCert installs a connection certificate issued by the device key. It is
// rejected unless it was issued for this process's ephemeral key and is
// still valid, so a certificate lifted from another machine is useless here.
// The device signature itself is checked by the node, which knows the
// registered device key.
func SetCert(c string) error {
	if len(c) > maxCertLen {
		return errors.New("certificate too long")
	}
	parts := strings.Split(c, ".")
	if len(parts) != 3 || parts[0] != certPrefix {
		return errors.New("malformed certificate")
	}
	body, err := b64.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("certificate body: %w", err)
	}
	var claims certClaims
	if err := json.Unmarshal(body, &claims); err != nil {
		return fmt.Errorf("certificate claims: %w", err)
	}
	epk, err := b64.DecodeString(claims.EPK)
	if err != nil {
		return errors.New("certificate ephemeral key")
	}

	mu.Lock()
	defer mu.Unlock()
	if err := ensureKeyLocked(); err != nil {
		return err
	}
	if !bytes.Equal(epk, ephemPub) {
		return errors.New("certificate was issued for a different key")
	}
	if now().Unix() >= claims.EXP {
		return errors.New("certificate already expired")
	}
	cert, certExp = c, claims.EXP
	return nil
}

// Preamble builds the bytes to send right after the TLS handshake on a
// connection whose TLS exporter value is exporter. It returns ErrNoCert when
// no valid certificate is installed; the caller then connects without a
// proof and leaves the decision to the node (see ErrNoCert).
func Preamble(nodeID string, exporter []byte) ([]byte, error) {
	mu.RLock()
	c, exp, priv := cert, certExp, ephemPriv
	mu.RUnlock()
	if c == "" {
		return nil, fmt.Errorf("%w: none installed", ErrNoCert)
	}
	t := now()
	if t.Unix() >= exp {
		return nil, fmt.Errorf("%w: expired", ErrNoCert)
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ts := uint64(t.Unix())
	msg := "lbdp-v1\n" + nodeID + "\n" + strconv.FormatUint(ts, 10) + "\n" +
		hex.EncodeToString(nonce) + "\n" + hex.EncodeToString(exporter)
	sig := ed25519.Sign(priv, []byte(msg))

	out := make([]byte, 0, len(magic)+2+len(c)+8+nonceLen+len(sig))
	out = append(out, magic...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(c)))
	out = append(out, c...)
	out = binary.BigEndian.AppendUint64(out, ts)
	out = append(out, nonce...)
	out = append(out, sig...)
	return out, nil
}
