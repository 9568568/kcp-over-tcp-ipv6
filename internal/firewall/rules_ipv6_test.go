package firewall

import (
	"strings"
	"testing"
)

func TestRenderRulesLinuxIPv6Client(t *testing.T) {
	rules, err := RenderRules("linux", "client", "2a02:180:6:1::348c", 40443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules ip6tables: %v", err)
	}
	for _, r := range rules {
		if !strings.HasPrefix(r, "ip6tables ") {
			t.Errorf("rule %q does not use ip6tables", r)
		}
		if !strings.Contains(r, "2a02:180:6:1::348c") {
			t.Errorf("rule %q missing server IPv6", r)
		}
	}
	cleanup, err := RenderCleanupRules("linux", "client", "2a02:180:6:1::348c", 40443, "iptables")
	if err != nil {
		t.Fatalf("RenderCleanupRules ip6tables: %v", err)
	}
	for _, r := range cleanup {
		if !strings.HasPrefix(r, "ip6tables ") || !strings.Contains(r, " -D ") {
			t.Errorf("cleanup rule %q malformed", r)
		}
	}

	rules, err = RenderRules("linux", "client", "2a02:180:6:1::348c", 40443, "nftables")
	if err != nil {
		t.Fatalf("RenderRules nft ip6: %v", err)
	}
	joined := strings.Join(rules, "\n")
	if !strings.Contains(joined, "ip6 saddr 2a02:180:6:1::348c") || !strings.Contains(joined, "ip6 daddr 2a02:180:6:1::348c") {
		t.Errorf("nft rules missing ip6 saddr/daddr:\n%s", joined)
	}
	if strings.Contains(joined, " ip saddr") || strings.Contains(joined, " ip daddr") {
		t.Errorf("nft rules still use IPv4 ip keyword:\n%s", joined)
	}
}

func TestRenderRulesLinuxIPv6Server(t *testing.T) {
	// Server mode gets the listen IP so the family can be selected.
	rules, err := RenderRules("linux", "server", "2a02:180:6:1::348c", 40443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules server ip6tables: %v", err)
	}
	for _, r := range rules {
		if !strings.HasPrefix(r, "ip6tables ") {
			t.Errorf("server rule %q does not use ip6tables", r)
		}
	}
	// nft inet port-only server rules already cover IPv6.
	rules, err = RenderRules("linux", "server", "2a02:180:6:1::348c", 40443, "nftables")
	if err != nil {
		t.Fatalf("RenderRules server nft: %v", err)
	}
	if !strings.Contains(strings.Join(rules, "\n"), "tcp dport 40443 drop") {
		t.Errorf("server nft rules unexpected: %v", rules)
	}
	// IPv4 server unchanged.
	rules, err = RenderRules("linux", "server", "203.0.113.10", 443, "iptables")
	if err != nil {
		t.Fatalf("RenderRules server iptables: %v", err)
	}
	for _, r := range rules {
		if !strings.HasPrefix(r, "iptables ") {
			t.Errorf("IPv4 server rule %q changed: %q", r, r)
		}
	}
}

func TestRenderMultiClientRulesMixedFamilyNFT(t *testing.T) {
	rules, err := RenderMultiClientRules("linux", []Target{
		{IP: "203.0.113.10", Port: 443},
		{IP: "2a02:180:6:1::348c", Port: 40443},
	}, "nftables")
	if err != nil {
		t.Fatalf("RenderMultiClientRules mixed: %v", err)
	}
	joined := strings.Join(rules, "\n")
	if !strings.Contains(joined, "ip saddr 203.0.113.10") {
		t.Errorf("missing IPv4 ip saddr rule:\n%s", joined)
	}
	if !strings.Contains(joined, "ip6 saddr 2a02:180:6:1::348c") {
		t.Errorf("missing IPv6 ip6 saddr rule:\n%s", joined)
	}
}
