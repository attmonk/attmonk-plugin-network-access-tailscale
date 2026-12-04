package tailscale

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

func loadSuppliedCertificate(chain, key string) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(chain), []byte(key))
	if err != nil {
		return nil, fmt.Errorf("certificate chain or private key is invalid or they do not match")
	}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("certificate chain is invalid")
	}
	if err := validateCertificate(&pair, ""); err != nil {
		return nil, err
	}
	return &pair, nil
}

func validateCertificate(pair *tls.Certificate, hostname string) error {
	if pair == nil || pair.Leaf == nil {
		return &PublicError{"supply a certificate chain and matching private key"}
	}
	leaf := pair.Leaf
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return &PublicError{"the supplied certificate is not currently valid; replace it and reconnect"}
	}
	if len(leaf.ExtKeyUsage) != 0 {
		usable := false
		for _, usage := range leaf.ExtKeyUsage {
			usable = usable || usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny
		}
		if !usable {
			return &PublicError{"the supplied certificate does not permit HTTPS server authentication"}
		}
	}
	if hostname != "" && leaf.VerifyHostname(hostname) != nil {
		return &PublicError{"the supplied certificate must cover this node's assigned MagicDNS hostname"}
	}
	return nil
}

func (c Config) suppliedCertificate() bool {
	return c.ControlServerType == ControlHeadscale && c.CertificateMode == CertificateSupplied
}

func (c Config) prepareCertificate(ctx context.Context, node overlay, hostname string) error {
	if c.suppliedCertificate() {
		return validateCertificate(c.certificate, hostname)
	}
	_, _, err := node.CertPair(ctx, hostname)
	return err
}

func (c Config) certificateFor(ctx context.Context, node overlay, hostname string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !c.suppliedCertificate() {
		return certificateFor(ctx, node, hostname)
	}
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello == nil || !strings.EqualFold(strings.TrimSuffix(hello.ServerName, "."), hostname) {
			return nil, &PublicError{"unexpected TLS server name"}
		}
		if err := validateCertificate(c.certificate, hostname); err != nil {
			return nil, err
		}
		return c.certificate, nil
	}
}
