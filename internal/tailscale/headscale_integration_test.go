package tailscale

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

func certificateFixture(t *testing.T, hostname string, notAfter time.Time) (string, string, *x509.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{hostname}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), leaf
}

func TestHeadscaleSuppliedTLSAndPeerIdentity(t *testing.T) {
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	control := &testcontrol.Server{DERPMap: integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"), MagicDNSDomain: "example.test", DNSConfig: &tailcfg.DNSConfig{Proxied: true}}
	control.SetGlobalAppCaps(tailcfg.PeerCapMap{CapSilo: {`{"role":"user"}`}})
	control.HTTPTestServer = httptest.NewServer(control)
	defer control.HTTPTestServer.Close()
	testHeadscaleConnection(t, control.HTTPTestServer.URL, "local-headscale-fixture", "example.test")
}

func TestHeadscaleStableControlServer(t *testing.T) {
	controlURL, key := os.Getenv("HEADSCALE_TEST_URL"), os.Getenv("HEADSCALE_TEST_AUTH_KEY")
	if controlURL == "" || key == "" {
		t.Skip("run scripts/check-headscale.py for a disposable stable Headscale fixture")
	}
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	testHeadscaleConnection(t, controlURL, key, "headscale.example.test")
}

func testHeadscaleConnection(t *testing.T, controlURL, authKey, domain string) {
	t.Helper()
	hostname := "silo." + domain
	unwanted := make(chan struct{}, 1)
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case unwanted <- struct{}{}:
		default:
		}
		http.Error(w, "wrong control server", 503)
	}))
	defer trap.Close()
	t.Setenv("TS_CONTROL_URL", trap.URL)
	certPEM, keyPEM, leaf := certificateFixture(t, hostname, time.Now().Add(time.Hour))
	c, err := ParseConfig(configEntries(t, map[string]any{"control_server_type": "headscale", "control_server_url": controlURL, "enrollment_method": "auth_key", "auth_key": authKey, "certificate_mode": "supplied", "sign_in_access": "policy", "tls_certificate": certPEM, "tls_private_key": keyPEM}))
	if err != nil {
		t.Fatal(err)
	}
	peerHeaders := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Silo-Ingress-Token") != "test-token" {
			http.Error(w, "missing ingress authorization", 403)
			return
		}
		select {
		case peerHeaders <- r.Header.Get("X-Silo-Ingress-Peer"):
		default:
		}
		_, _ = io.WriteString(w, "silo-over-private-network")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	h := newHost()
	info, _ := h.GetHostInfo(t.Context())
	info.Listeners[0].Address = u.Host
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	statuses := make(chan *pluginv1.NetworkAccessStatus, 32)
	identities := make(chan identitySource, 4)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, listenerHost{h, info}, c, func(s *pluginv1.NetworkAccessStatus) {
			select {
			case statuses <- s:
			case <-ctx.Done():
			}
		}, func(source identitySource) {
			if source != nil {
				select {
				case identities <- source:
				default:
				}
			}
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("overlay did not stop")
		}
	})
	var connected *pluginv1.NetworkAccessStatus
	for connected == nil {
		select {
		case <-unwanted:
			t.Fatal("node ignored its configured coordinator and used an environment override")
		case s := <-statuses:
			if s.State == "error" {
				t.Fatal(s.Error)
			}
			if s.State == "connected" {
				connected = s
			}
		case err := <-done:
			done <- err
			t.Fatalf("overlay stopped: %v", err)
		case <-ctx.Done():
			t.Fatal("overlay never connected")
		}
	}
	if connected.Origin != "https://"+hostname || len(connected.Addresses) == 0 {
		t.Fatalf("unexpected origin: %s", connected.Origin)
	}
	viewer := &tsnet.Server{Hostname: "viewer", ControlURL: controlURL, AuthKey: authKey, Dir: t.TempDir(), Logf: logger.Discard, UserLogf: logger.Discard}
	defer viewer.Close()
	if _, err := viewer.Up(ctx); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return viewer.Dial(ctx, "tcp", net.JoinHostPort(connected.Addresses[0], "443"))
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	response, err := client.Get(connected.Origin + "/api/v2/health")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != 200 || string(body) != "silo-over-private-network" {
		t.Fatalf("proxy status=%d, error=%v", response.StatusCode, err)
	}
	peer := <-peerHeaders
	var source identitySource
	select {
	case source = <-identities:
	case <-ctx.Done():
		t.Fatal("sign-in identity not published")
	}
	p := &Provider{config: c}
	p.setIdentity(source)
	signedIn, err := p.AuthenticatePeer(ctx, &pluginv1.AuthenticatePeerRequest{PeerAddress: peer})
	if err != nil || signedIn.GetDenial() != pluginv1.AuthDenial_AUTH_DENIAL_UNSPECIFIED || signedIn.GetIssuer() != controlURL || signedIn.GetManagedRole() != pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_USER || !strings.HasPrefix(signedIn.GetExternalSubject(), controlURL+"|") {
		t.Fatalf("Headscale peer identity was not scoped to its coordinator: %v", err)
	}
}
