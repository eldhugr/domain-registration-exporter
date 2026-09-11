package prober

import "testing"

func TestNormalizeStatus(t *testing.T) {
	cases := []struct{ in, want string }{
		{"client transfer prohibited", "clientTransferProhibited"},
		{"client hold", "clientHold"},
		{"server hold", "serverHold"},
		{"pending delete", "pendingDelete"},
		{"redemption period", "redemptionPeriod"},
		{"auto renew period", "autoRenewPeriod"},
		{"active", "active"},
		{"OK", "ok"},
		{"ok", "ok"},
		{"clientTransferProhibited", "clientTransferProhibited"},
		{"clientTransferProhibited https://icann.org/epp#clientTransferProhibited", "clientTransferProhibited"},
		{"serverHold https://icann.org/epp#serverHold", "serverHold"},
		{"  active  ", "active"},
		{"", "unknown"},
	}
	for _, c := range cases {
		if got := NormalizeStatus(c.in); got != c.want {
			t.Errorf("NormalizeStatus(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDedupeSorted(t *testing.T) {
	got := dedupeSorted([]string{"b", "a", "b", "c", "a"})
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("dedupeSorted returned %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("dedupeSorted returned %v, want %v", got, want)
		}
	}
}
