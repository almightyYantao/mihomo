package vmess

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/deviceproof"
	"github.com/metacubex/mihomo/component/ech"
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/jls"
	"github.com/metacubex/mihomo/transport/restls"
	"github.com/metacubex/mihomo/transport/shadowtls"
	"github.com/metacubex/mihomo/transport/tlsmirror"

	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
)

type TLSConfig struct {
	Host              string
	SkipCertVerify    bool
	NameCertVerify    string
	FingerPrint       string
	Certificate       string
	PrivateKey        string
	ClientFingerprint string
	NextProtos        []string
	ECH               *ech.Config
	ShadowTLS         *shadowtls.Config
	Restls            *restls.Config
	JLS               *jls.Config
	Reality           *tlsC.RealityConfig
	TLSMirror         *tlsmirror.Config
	TLSMirrorDialer   tlsmirror.EnrollmentDialer

	// DeviceProof sends LB Connect's handshake device proof right after the
	// TLS handshake. DeviceProofNodeID is the node identifier signed into it.
	DeviceProof       bool
	DeviceProofNodeID string
}

func (cfg *TLSConfig) ToStdConfig() (*tls.Config, error) {
	return ca.GetTLSConfig(ca.Option{
		TLSConfig: &tls.Config{
			ServerName:         cfg.Host,
			InsecureSkipVerify: cfg.SkipCertVerify,
			NextProtos:         cfg.NextProtos,
		},
		Fingerprint:    cfg.FingerPrint,
		NameCertVerify: cfg.NameCertVerify,
		Certificate:    cfg.Certificate,
		PrivateKey:     cfg.PrivateKey,
	})
}

func StreamTLSConn(ctx context.Context, conn net.Conn, cfg *TLSConfig) (net.Conn, error) {
	if cfg.DeviceProof && (cfg.ShadowTLS != nil || cfg.Restls != nil || cfg.JLS != nil || cfg.TLSMirror != nil || cfg.Reality != nil) {
		// These transports do not expose a TLS exporter to bind the proof to.
		// Refuse rather than connect without one.
		return nil, errors.New("device-proof is only supported over plain TLS")
	}
	if cfg.ShadowTLS != nil {
		alpn := cfg.NextProtos
		if alpn == nil {
			alpn = shadowtls.DefaultALPN
		}
		return shadowtls.NewShadowTLS(ctx, conn, &shadowtls.ShadowTLSOption{
			Password:          cfg.ShadowTLS.Password,
			Host:              cfg.Host,
			Fingerprint:       cfg.FingerPrint,
			Certificate:       cfg.Certificate,
			PrivateKey:        cfg.PrivateKey,
			ClientFingerprint: cfg.ClientFingerprint,
			SkipCertVerify:    cfg.SkipCertVerify,
			NameCertVerify:    cfg.NameCertVerify,
			Version:           cfg.ShadowTLS.Version,
			ALPN:              alpn,
		})
	}
	if cfg.Restls != nil {
		restlsConfig := cfg.Restls.Clone()
		restlsConfig.ServerName = cfg.Host
		restlsConfig.NextProtos = cfg.NextProtos
		restlsConfig.InsecureSkipVerify = cfg.SkipCertVerify
		if cfg.FingerPrint != "" {
			if err := restls.SetFingerprint(restlsConfig, cfg.FingerPrint, cfg.NameCertVerify); err != nil {
				return nil, err
			}
		} else if cfg.NameCertVerify != "" {
			restls.SetNameCertVerify(restlsConfig, cfg.NameCertVerify)
		}
		return restls.NewRestls(ctx, conn, restlsConfig)
	}
	if cfg.JLS != nil {
		return jls.NewClient(ctx, conn, &jls.ClientConfig{
			Config:            *cfg.JLS,
			ServerName:        cfg.Host,
			ALPN:              cfg.NextProtos,
			ClientFingerprint: cfg.ClientFingerprint,
		})
	}
	if cfg.TLSMirror != nil {
		return tlsmirror.Dial(ctx, conn, tlsmirror.ClientConfig{
			Config:             *cfg.TLSMirror,
			ServerName:         cfg.Host,
			SkipCertVerify:     cfg.SkipCertVerify,
			NameCertVerify:     cfg.NameCertVerify,
			ALPN:               cfg.NextProtos,
			Fingerprint:        cfg.FingerPrint,
			Certificate:        cfg.Certificate,
			PrivateKey:         cfg.PrivateKey,
			ClientFingerprint:  cfg.ClientFingerprint,
			ForwardAddressHint: cfg.Host,
			ECH:                cfg.ECH,
			EnrollmentDialer:   cfg.TLSMirrorDialer,
		})
	}

	tlsConfig, err := cfg.ToStdConfig()
	if err != nil {
		return nil, err
	}

	if clientFingerprint, ok := tlsC.GetFingerprint(cfg.ClientFingerprint); ok {
		if cfg.Reality != nil {
			return tlsC.GetRealityConn(ctx, conn, clientFingerprint, tlsConfig.ServerName, cfg.Reality)
		}
		tlsConfig := tlsC.UConfig(tlsConfig)
		err = cfg.ECH.ClientHandleUTLS(ctx, tlsConfig)
		if err != nil {
			return nil, err
		}
		tlsConn := tlsC.UClient(conn, tlsConfig, clientFingerprint)
		if cfg.DeviceProof {
			// The browser presets allow one renegotiation, and a TLS connection that may
			// renegotiate refuses ExportKeyingMaterial, which the proof is bound to.
			if err = disableRenegotiation(tlsConn); err != nil {
				return nil, err
			}
		}
		err = tlsConn.HandshakeContext(ctx)
		if err != nil {
			return nil, err
		}
		if cfg.DeviceProof {
			state := tlsConn.ConnectionState()
			if err = sendDeviceProof(tlsConn, cfg.DeviceProofNodeID, state.ExportKeyingMaterial); err != nil {
				return nil, err
			}
		}
		return tlsConn, nil
	}
	if cfg.Reality != nil {
		return nil, errors.New("REALITY is based on uTLS, please set a client-fingerprint")
	}

	err = cfg.ECH.ClientHandle(ctx, tlsConfig)
	if err != nil {
		return nil, err
	}

	tlsConn := tls.Client(conn, tlsConfig)

	err = tlsConn.HandshakeContext(ctx)
	if err != nil {
		return nil, err
	}
	if cfg.DeviceProof {
		state := tlsConn.ConnectionState()
		if err = sendDeviceProof(tlsConn, cfg.DeviceProofNodeID, state.ExportKeyingMaterial); err != nil {
			return nil, err
		}
	}
	return tlsConn, nil
}

// disableRenegotiation builds the fingerprint's ClientHello and turns its
// renegotiation_info extension to RenegotiateNever. uTLS still sends the extension
// (and SecureRenegotiationSupported stays as the preset set it), so the ClientHello
// on the wire is unchanged; only the client's own willingness to renegotiate goes,
// which is what lets ExportKeyingMaterial answer. The handshake keeps the built
// ClientHello and applies the extensions again.
func disableRenegotiation(uconn *utls.UConn) error {
	if err := uconn.BuildHandshakeState(); err != nil {
		return err
	}
	for _, ext := range uconn.Extensions {
		if r, ok := ext.(*utls.RenegotiationInfoExtension); ok {
			r.Renegotiation = utls.RenegotiateNever
		}
	}
	return uconn.ApplyConfig()
}

// sendDeviceProof writes the handshake device proof as the first application
// data on a freshly established TLS connection. Any failure closes the
// connection: a proxy marked device-proof must never be used without one.
func sendDeviceProof(conn net.Conn, nodeID string, exportKeyingMaterial func(label string, context []byte, length int) ([]byte, error)) error {
	exporter, err := exportKeyingMaterial(deviceproof.ExporterLabel, nil, deviceproof.ExporterLen)
	if err == nil {
		var preamble []byte
		if preamble, err = deviceproof.Preamble(nodeID, exporter); err == nil {
			_, err = conn.Write(preamble)
		}
	}
	if errors.Is(err, deviceproof.ErrNoCert) {
		// Connect without a proof and let the node decide; see ErrNoCert.
		warnNoDeviceCert(err)
		return nil
	}
	if err != nil {
		_ = conn.Close()
		return err
	}
	return nil
}

var lastNoDeviceCertWarn atomic.Int64

// warnNoDeviceCert logs at most once a minute: this fires on every new TLS
// session, and a client that never enrolls would otherwise flood the log.
func warnNoDeviceCert(err error) {
	now := time.Now().Unix()
	last := lastNoDeviceCertWarn.Load()
	if now-last < 60 || !lastNoDeviceCertWarn.CompareAndSwap(last, now) {
		return
	}
	log.Warnln("[DeviceProof] connecting without a proof: %v", err)
}
