package domain

import "testing"

func TestSupportedDomains(t *testing.T) {
	tests := []struct {
		domain Domain
		want   string
	}{
		{Transaction, "PQCHAIN-TX-V1"},
		{Contract, "PQCHAIN-CONTRACT-V1"},
		{Consensus, "PQCHAIN-CONSENSUS-V1"},
		{KeyRotate, "PQCHAIN-KEYROTATE-V1"},
	}

	for _, tt := range tests {
		got, ok := tt.domain.Context()
		if !ok {
			t.Fatalf("domain rejected: %q", tt.domain)
		}
		if got != tt.want {
			t.Fatalf("got %q, want %q", got, tt.want)
		}
	}
}

func TestRejectUnknownDomain(t *testing.T) {
	invalid := Domain("CUSTOM-CONTEXT")

	if invalid.Valid() {
		t.Fatal("unknown domain was accepted")
	}

	if _, ok := invalid.Context(); ok {
		t.Fatal("unknown domain produced a context")
	}
}
