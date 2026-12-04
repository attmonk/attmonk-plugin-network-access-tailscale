package tailscale

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"tailscale.com/ipn"
)

const (
	ControlTailscale     = "tailscale"
	ControlHeadscale     = "headscale"
	EnrollBrowser        = "browser"
	EnrollAuthKey        = "auth_key"
	CertificateAutomatic = "automatic"
	CertificateSupplied  = "supplied"
)

func validateControlConfig(c Config) (Config, error) {
	if c.ControlServerType == "" {
		c.ControlServerType = ControlTailscale
	}
	switch c.ControlServerType {
	case ControlTailscale:
		c.ControlURL = ipn.DefaultControlURL
		c.CertificateMode = CertificateAutomatic
		c.CertificatePEM, c.PrivateKeyPEM = "", ""
	case ControlHeadscale:
		var err error
		c.ControlURL, err = canonicalControlURL(c.ControlURL)
		if err != nil {
			return c, err
		}
		if c.CertificateMode == "" {
			c.CertificateMode = CertificateSupplied
		}
		switch c.CertificateMode {
		case CertificateAutomatic:
			c.CertificatePEM, c.PrivateKeyPEM = "", ""
		case CertificateSupplied:
			if c.CertificatePEM == "" || c.PrivateKeyPEM == "" {
				return c, fmt.Errorf("Headscale requires a certificate chain and private key, or automatic certificate mode")
			}
			c.certificate, err = loadSuppliedCertificate(c.CertificatePEM, c.PrivateKeyPEM)
			if err != nil {
				return c, err
			}
			c.CertificatePEM, c.PrivateKeyPEM = "", ""
		default:
			return c, fmt.Errorf("certificate mode must be supplied or automatic")
		}
	default:
		return c, fmt.Errorf("control server type must be Tailscale or Headscale")
	}
	if c.EnrollmentMethod == "" {
		c.EnrollmentMethod = EnrollBrowser
		if c.AuthKey != "" {
			c.EnrollmentMethod = EnrollAuthKey
		}
	}
	switch c.EnrollmentMethod {
	case EnrollBrowser:
		c.AuthKey = ""
	case EnrollAuthKey:
		if c.AuthKey == "" || len(c.AuthKey) > 4096 || strings.ContainsAny(c.AuthKey, " \r\n\t") {
			return c, fmt.Errorf("enter an auth key without whitespace")
		}
		if c.ControlServerType == ControlTailscale && !strings.HasPrefix(c.AuthKey, "tskey-auth-") {
			return c, fmt.Errorf("auth key must be a Tailscale auth key")
		}
	default:
		return c, fmt.Errorf("enrollment method must be browser or auth key")
	}
	return c, nil
}

func canonicalControlURL(raw string) (string, error) {
	invalid := fmt.Errorf("Headscale URL must be an HTTPS origin without credentials, a path, query or fragment; HTTP is allowed only for loopback addresses")
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", invalid
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	loopback := host == "localhost"
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", invalid
		}
		host, loopback = addr.String(), addr.IsLoopback()
	} else {
		if len(host) > 253 {
			return "", invalid
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) > 63 || !prefixPattern.MatchString(label) && len(label) <= 32 {
				return "", invalid
			}
			if len(label) > 32 {
				for _, ch := range label {
					if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
						return "", invalid
					}
				}
				if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
					return "", invalid
				}
			}
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (scheme != "http" || !loopback) {
		return "", invalid
	}
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return "", invalid
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", invalid
		}
		port = strconv.Itoa(n)
		if scheme == "https" && n == 443 || scheme == "http" && n == 80 {
			port = ""
		}
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host, nil
}

func (c Config) coordinatorURL() string {
	if c.ControlURL == "" {
		return ipn.DefaultControlURL
	}
	return c.ControlURL
}
