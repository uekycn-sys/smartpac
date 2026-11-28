package hysteria2

import (
	"testing"
	"time"

	"github.com/apernet/hysteria/extras/v2/transport/udphop"
)

func TestParseURI_WithMPort(t *testing.T) {
	uri := "hysteria2://TestPassword123@hy2.example.com:443?mport=20000-50000&sni=hy2.example.com#Hy2-Test"
	cfg, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if cfg.Name != "Hy2-Test" {
		t.Errorf("Name = %q, want Hy2-Test", cfg.Name)
	}
	if cfg.Auth != "TestPassword123" {
		t.Errorf("Auth = %q, want TestPassword123", cfg.Auth)
	}
	if cfg.ServerHost != "hy2.example.com" || cfg.ServerPort != "443" {
		t.Errorf("Server = %s:%s, want hy2.example.com:443", cfg.ServerHost, cfg.ServerPort)
	}
	if cfg.MPort != "20000-50000" {
		t.Errorf("MPort = %q, want 20000-50000", cfg.MPort)
	}
	if cfg.SNI != "hy2.example.com" {
		t.Errorf("SNI = %q, want hy2.example.com", cfg.SNI)
	}
	if cfg.HopInterval != 30*time.Second {
		t.Errorf("HopInterval = %v, want 30s", cfg.HopInterval)
	}
}

func TestParseURI_Hy2SchemeUserPassObfsPin(t *testing.T) {
	pinHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	uri := "hy2://alice:s3cr3t@198.51.100.20:8443?sni=edge.example.com&insecure=1&obfs=salamander&obfs-password=my-obfs-key&pinSHA256=" + pinHex + "&hopInterval=15s#MyHy2"
	cfg, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if cfg.Auth != "alice:s3cr3t" {
		t.Errorf("Auth = %q, want alice:s3cr3t", cfg.Auth)
	}
	if !cfg.Insecure {
		t.Errorf("Insecure = false, want true")
	}
	if cfg.Obfs != "salamander" || cfg.ObfsPassword != "my-obfs-key" {
		t.Errorf("Obfs = %s / %s", cfg.Obfs, cfg.ObfsPassword)
	}
	if len(cfg.PinSHA256) != 32 {
		t.Errorf("PinSHA256 len = %d, want 32", len(cfg.PinSHA256))
	}
	if cfg.HopInterval != 15*time.Second {
		t.Errorf("HopInterval = %v, want 15s", cfg.HopInterval)
	}

	// Verify udphop address resolution and lazy New() construction work cleanly
	if _, err := udphop.ResolveUDPHopAddr("127.0.0.1:20000-50000"); err != nil {
		t.Fatalf("ResolveUDPHopAddr failed: %v", err)
	}
	ob, err := New("hysteria2://TestPassword123@127.0.0.1:443?mport=20000-50000&sni=hy2.example.com#LocalTest")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer ob.Close()
	if ob.Protocol() != "hysteria2" {
		t.Errorf("Protocol = %q, want hysteria2", ob.Protocol())
	}
}
