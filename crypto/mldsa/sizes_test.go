package mldsa_test

import (
	stdmldsa "crypto/mldsa"
	"testing"

	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
)

// This file cross-checks the PQChain ML-DSA-65 size constants against the
// Go standard library parameter set and against the sizes that the
// transaction layer uses.
//
// Every check compares live values. A constant is never compared with a
// copy of the same number, and the standard library parameter set is
// always read through its own accessors.
//
// The checks only read constants and the public parameter set. They need
// no working ML-DSA implementation, so they run in every build.

// TestMLDSA65SizeConstantsMatchTheStandardLibraryParameterSet compares the
// PQChain size constants with the sizes that the standard library reports
// for the ML-DSA-65 parameter set.
func TestMLDSA65SizeConstantsMatchTheStandardLibraryParameterSet(t *testing.T) {
	params := stdmldsa.MLDSA65()

	if got, want := mldsa.PublicKeySize, params.PublicKeySize(); got != want {
		t.Errorf(
			"the ML-DSA-65 public key size constant is %d bytes, "+
				"the standard library parameter set reports %d bytes",
			got,
			want,
		)
	}

	if got, want := mldsa.SignatureSize, params.SignatureSize(); got != want {
		t.Errorf(
			"the ML-DSA-65 signature size constant is %d bytes, "+
				"the standard library parameter set reports %d bytes",
			got,
			want,
		)
	}

	if got, want := mldsa.SeedSize, stdmldsa.PrivateKeySize; got != want {
		t.Errorf(
			"the ML-DSA-65 private key seed size constant is %d bytes, "+
				"the standard library reports %d bytes",
			got,
			want,
		)
	}
}

// TestTransactionSizeConstantsMatchTheMLDSA65Constants compares the size
// constants of the transaction layer with the authoritative constants of
// the PQChain ML-DSA package and with the standard library parameter set.
func TestTransactionSizeConstantsMatchTheMLDSA65Constants(t *testing.T) {
	if got, want := transaction.PublicKeySize, mldsa.PublicKeySize; got != want {
		t.Errorf(
			"the transaction public key size constant is %d bytes, "+
				"the ML-DSA-65 constant is %d bytes",
			got,
			want,
		)
	}

	if got, want := transaction.SignatureSize, mldsa.SignatureSize; got != want {
		t.Errorf(
			"the transaction signature size constant is %d bytes, "+
				"the ML-DSA-65 constant is %d bytes",
			got,
			want,
		)
	}

	params := stdmldsa.MLDSA65()

	if got, want := transaction.PublicKeySize, params.PublicKeySize(); got != want {
		t.Errorf(
			"the transaction public key size constant is %d bytes, "+
				"the standard library parameter set reports %d bytes",
			got,
			want,
		)
	}

	if got, want := transaction.SignatureSize, params.SignatureSize(); got != want {
		t.Errorf(
			"the transaction signature size constant is %d bytes, "+
				"the standard library parameter set reports %d bytes",
			got,
			want,
		)
	}
}
