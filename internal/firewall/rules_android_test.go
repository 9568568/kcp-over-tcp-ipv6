package firewall

import (
	"strings"
	"testing"
)

func TestAndroidTreatedAsLinux(t *testing.T) {
	if got := DefaultBackend("android"); got != "iptables" {
		t.Errorf("DefaultBackend(android)=%s want iptables", got)
	}
	rules, err := RenderRules("android", "client", "203.0.113.10", 40443, "")
	if err != nil {
		t.Fatalf("android client rules: %v", err)
	}
	joined := strings.Join(rules, "\n")
	if !strings.Contains(joined, "iptables") || strings.Contains(joined, "nft ") {
		t.Errorf("android rules should use iptables only:\n%s", joined)
	}
	rules6, err := RenderRules("android", "client", "2a02:180:6:1::348c", 40444, "")
	if err != nil {
		t.Fatalf("android v6 rules: %v", err)
	}
	if !strings.Contains(strings.Join(rules6, "\n"), "ip6tables") {
		t.Errorf("android v6 rules should use ip6tables: %v", rules6)
	}
	if _, err := NewMultiClientManager("android", []Target{{IP: "203.0.113.10", Port: 40443}}, "", func(string) error { return nil }); err != nil {
		t.Errorf("android manager: %v", err)
	}
	if _, err := RenderCleanupRules("android", "client", "203.0.113.10", 40443, ""); err != nil {
		t.Errorf("android cleanup: %v", err)
	}
}
