package domain

// Domain identifies the intended purpose of an ML-DSA signature.
type Domain string

const (
	Transaction Domain = "PQCHAIN-TX-V1"
	Contract    Domain = "PQCHAIN-CONTRACT-V1"
	Consensus   Domain = "PQCHAIN-CONSENSUS-V1"
	KeyRotate   Domain = "PQCHAIN-KEYROTATE-V1"
)

// Valid reports whether d is an officially supported PQChain domain.
func (d Domain) Valid() bool {
	switch d {
	case Transaction, Contract, Consensus, KeyRotate:
		return true
	default:
		return false
	}
}

// Context returns the exact ML-DSA context string.
func (d Domain) Context() (string, bool) {
	if !d.Valid() {
		return "", false
	}
	return string(d), true
}
