package tailscale

import (
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtimehost"
	"google.golang.org/protobuf/types/known/structpb"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
)

func configEntries(t *testing.T, fields map[string]any) []*pluginv1.ConfigEntry {
	t.Helper()
	v, err := structpb.NewStruct(fields)
	if err != nil {
		t.Fatal(err)
	}
	return []*pluginv1.ConfigEntry{{Key: "tailscale", Value: v}}
}

func TestSuppliedCertificateConfiguration(t *testing.T) {
	chain, key, _ := certificateFixture(t, "*.example.test", time.Now().Add(time.Hour))
	_, otherKey, _ := certificateFixture(t, "*.example.test", time.Now().Add(time.Hour))
	expiredChain, expiredKey, _ := certificateFixture(t, "*.example.test", time.Now().Add(-time.Minute))
	for _, tt := range []struct {
		name, chain, key string
		valid            bool
	}{
		{"valid wildcard", chain, key, true},
		{"missing chain", "", key, false},
		{"missing key", chain, "", false},
		{"malformed chain", "not a certificate", key, false},
		{"mismatched key", chain, otherKey, false},
		{"expired certificate", expiredChain, expiredKey, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig(configEntries(t, map[string]any{"control_server_type": "headscale", "control_server_url": "https://headscale.example.test", "tls_certificate": tt.chain, "tls_private_key": tt.key}))
			if (err == nil) != tt.valid {
				t.Fatalf("certificate accepted=%v, want %v", err == nil, tt.valid)
			}
			if err != nil && strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatal("configuration error exposed private key material")
			}
		})
	}
}

func TestControlServerAndEnrollment(t *testing.T) {
	for _, tt := range []struct {
		name     string
		fields   map[string]any
		url, key string
		invalid  bool
	}{
		{name: "Tailscale defaults", url: ipn.DefaultControlURL},
		{name: "Headscale canonical URL", fields: map[string]any{"control_server_type": "headscale", "control_server_url": "https://HEADSCALE.example.test:443/", "certificate_mode": "automatic"}, url: "https://headscale.example.test"},
		{name: "Headscale loopback fixture", fields: map[string]any{"control_server_type": "headscale", "control_server_url": "http://127.0.0.1:8080", "certificate_mode": "automatic"}, url: "http://127.0.0.1:8080"},
		{name: "Headscale key", fields: map[string]any{"control_server_type": "headscale", "control_server_url": "https://headscale.example.test", "certificate_mode": "automatic", "enrollment_method": "auth_key", "auth_key": "headscale-preauth-fixture"}, url: "https://headscale.example.test", key: "headscale-preauth-fixture"},
		{name: "browser ignores hidden key", fields: map[string]any{"enrollment_method": "browser", "auth_key": "ignored-secret"}, url: ipn.DefaultControlURL},
		{name: "Tailscale ignores hidden Headscale settings", fields: map[string]any{"control_server_type": "tailscale", "control_server_url": "invalid", "certificate_mode": "supplied", "tls_certificate": "invalid", "tls_private_key": "ignored-secret"}, url: ipn.DefaultControlURL},
		{name: "missing URL", fields: map[string]any{"control_server_type": "headscale", "certificate_mode": "automatic"}, invalid: true},
		{name: "unknown type", fields: map[string]any{"control_server_type": "custom"}, invalid: true},
		{name: "missing key", fields: map[string]any{"enrollment_method": "auth_key"}, invalid: true},
		{name: "unknown enrollment", fields: map[string]any{"enrollment_method": "password"}, invalid: true},
		{name: "key whitespace", fields: map[string]any{"enrollment_method": "auth_key", "auth_key": "tskey-auth-private secret"}, invalid: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := ParseConfig(configEntries(t, tt.fields))
			if tt.invalid {
				if err == nil {
					t.Fatal("accepted invalid configuration")
				}
				if strings.Contains(err.Error(), "secret") {
					t.Fatal("error exposed configuration value")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.ControlURL != tt.url || c.AuthKey != tt.key {
				t.Fatalf("URL=%q, enrollment key matched=%v", c.ControlURL, c.AuthKey == tt.key)
			}
		})
	}
	for _, raw := range []string{"headscale.example.test", "ftp://headscale.example.test", "http://192.168.1.2", "https://user:private-secret@headscale.example.test", "https://headscale.example.test/path", "https://headscale.example.test?token=private-secret", "https://headscale.example.test/#fragment", "https://headscale.example.test:0", "https://headscale.example.test:65536"} {
		_, err := ParseConfig(configEntries(t, map[string]any{"control_server_type": "headscale", "control_server_url": raw, "certificate_mode": "automatic"}))
		if err == nil {
			t.Fatalf("accepted invalid control URL %q", raw)
		}
		if strings.Contains(err.Error(), "private-secret") {
			t.Fatal("error exposed URL credentials")
		}
	}
}

func TestConfigAndHostnames(t *testing.T) {
	c, err := ParseConfig(nil)
	if err != nil || c.HostnamePrefix != "silo" {
		t.Fatal(c, err)
	}
	for _, value := range []any{"UPPER", "bad.name", "-bad", "bad-", 42, ""} {
		v, _ := structpb.NewStruct(map[string]any{"hostname_prefix": value})
		if _, err := ParseConfig([]*pluginv1.ConfigEntry{{Key: "tailscale", Value: v}}); err == nil {
			t.Fatalf("accepted prefix %v", value)
		}
	}
	a := &runtimehost.HostInfo{HostRole: "api"}
	c.HostnamePrefix = "my-silo"
	if got := Hostname(c, a); got != "my-silo" {
		t.Fatalf("hostname must match the configured value exactly: %q", got)
	}
	b := &runtimehost.HostInfo{HostRole: "proxy", NodeID: 1}
	d := &runtimehost.HostInfo{HostRole: "proxy", NodeID: 2}
	if Hostname(c, a) == Hostname(c, b) || Hostname(c, b) == Hostname(c, d) {
		t.Fatal("hosts share hostname")
	}
}

func TestAllListenersAndValidation(t *testing.T) {
	info, _ := newHost().GetHostInfo(t.Context())
	info.Listeners = append(info.Listeners, runtimehost.HostListener{Name: "jellyfin", Address: "127.0.0.1:8096"}, runtimehost.HostListener{Name: "abs", Address: "[::1]:13378"})
	if err := validateHost(info); err != nil {
		t.Fatal(err)
	}
	st := &ipnstate.Status{Self: &ipnstate.PeerStatus{DNSName: "silo.example.test."}, CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSEnabled: true}, CertDomains: []string{"silo.example.test"}}
	s, err := connectedStatus(Config{}, info, st)
	if err != nil || len(s.Listeners) != 3 || s.Origin != "https://silo.example.test" || s.Listeners[1].Origin != "https://silo.example.test:8096" || s.Listeners[2].Origin != "https://silo.example.test:13378" {
		t.Fatalf("%v %v", s, err)
	}
	st.CertDomains = nil
	if _, err := connectedStatus(Config{}, info, st); err == nil {
		t.Fatal("HTTPS missing but ready")
	}
	for _, address := range []string{"192.0.2.1:8080", "example.test:8080", "127.0.0.1:0", "127.0.0.1"} {
		info.Listeners[0].Address = address
		if err := validateHost(info); err == nil {
			t.Fatalf("accepted %s", address)
		}
	}
	info.Listeners[0].Address = "127.0.0.1:8080"
	info.Listeners[1].DefaultPort = 443
	if err := validateHost(info); err == nil {
		t.Fatal("accepted colliding ports")
	}
}

func TestTags(t *testing.T) {
	for _, test := range []struct {
		raw   string
		valid bool
		count int
	}{
		{"", true, 0}, {" tag:silo,tag:media,tag:silo ", true, 2}, {"silo", false, 0}, {"tag:", false, 0}, {"tag:silo,", false, 0},
	} {
		v, _ := structpb.NewStruct(map[string]any{"tags": test.raw})
		got, err := ParseConfig([]*pluginv1.ConfigEntry{{Key: "tailscale", Value: v}})
		if (err == nil) != test.valid || err == nil && len(got.Tags) != test.count {
			t.Fatalf("tags %q: count=%d err=%v", test.raw, len(got.Tags), err)
		}
	}
}

// Funnel was removed: a saved switch still configures and changes nothing,
// but a malformed value is still refused.
func TestLegacyFunnelSettingIsIgnored(t *testing.T) {
	for value, valid := range map[any]bool{true: true, false: true, "true": false} {
		v, _ := structpb.NewStruct(map[string]any{"funnel": value})
		c, err := ParseConfig([]*pluginv1.ConfigEntry{{Key: "tailscale", Value: v}})
		if (err == nil) != valid {
			t.Fatalf("funnel %v: %v", value, err)
		}
		if valid && c.HostnamePrefix != "silo" {
			t.Fatalf("funnel %v changed the config: %+v", value, c)
		}
	}
}

func TestSignInAccess(t *testing.T) {
	defaults, err := ParseConfig(nil)
	if err != nil || defaults.SignInAccess != SignInAnyone {
		t.Fatalf("default access = %q, %v", defaults.SignInAccess, err)
	}
	for value, want := range map[string]string{"": SignInAnyone, "anyone": SignInAnyone, "policy": SignInPolicy, "everyone": ""} {
		v, _ := structpb.NewStruct(map[string]any{"sign_in_access": value})
		c, err := ParseConfig([]*pluginv1.ConfigEntry{{Key: "tailscale", Value: v}})
		if want == "" {
			if err == nil {
				t.Fatalf("access %q accepted", value)
			}
			continue
		}
		if err != nil || c.SignInAccess != want {
			t.Fatalf("access %q = %q, %v", value, c.SignInAccess, err)
		}
	}
}

func TestSubnetRouters(t *testing.T) {
	defaults, err := ParseConfig(nil)
	if err != nil || defaults.RefuseSubnetRouters {
		t.Fatalf("default refuse = %v, %v", defaults.RefuseSubnetRouters, err)
	}
	for value, want := range map[string]*bool{"": new(false), "allow": new(false), "refuse": new(true), "deny": nil} {
		v, _ := structpb.NewStruct(map[string]any{"subnet_routers": value})
		c, err := ParseConfig([]*pluginv1.ConfigEntry{{Key: "tailscale", Value: v}})
		if want == nil {
			if err == nil {
				t.Fatalf("subnet routers %q accepted", value)
			}
			continue
		}
		if err != nil || c.RefuseSubnetRouters != *want {
			t.Fatalf("subnet routers %q = %v, %v", value, c.RefuseSubnetRouters, err)
		}
	}
}

func TestDiscovery(t *testing.T) {
	defaults, err := ParseConfig(nil)
	if err != nil || !defaults.Discovery {
		t.Fatalf("default discovery = %v, %v", defaults.Discovery, err)
	}
	for value, want := range map[string]*bool{"": new(true), "on": new(true), "off": new(false), "yes": nil} {
		v, _ := structpb.NewStruct(map[string]any{"discovery": value})
		c, err := ParseConfig([]*pluginv1.ConfigEntry{{Key: "tailscale", Value: v}})
		if want == nil {
			if err == nil {
				t.Fatalf("discovery %q accepted", value)
			}
			continue
		}
		if err != nil || c.Discovery != *want {
			t.Fatalf("discovery %q = %v, %v", value, c.Discovery, err)
		}
	}
}
