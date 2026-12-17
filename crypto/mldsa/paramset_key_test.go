package mldsa

import (
	stdmldsa "crypto/mldsa"
	"testing"
)

// paramSetKeyTestSeed returns the fixed seed of the test keys.
//
// The seed makes every test deterministic. The test never draws from a
// random source.
func paramSetKeyTestSeed() []byte {
	seed := make([]byte, SeedSize)

	for i := range seed {
		seed[i] = byte(i)
	}

	return seed
}

// paramSetKeyTestPublicKeyParameterSet reads the parameter set of a public
// key and turns a panic into a test failure.
func paramSetKeyTestPublicKeyParameterSet(
	t *testing.T,
	publicKey *PublicKey,
) (got ParameterSet) {
	t.Helper()

	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("ParameterSet panicked: %v", recovered)
		}
	}()

	return publicKey.ParameterSet()
}

// paramSetKeyTestPrivateKeyParameterSet reads the parameter set of a private
// key and turns a panic into a test failure.
func paramSetKeyTestPrivateKeyParameterSet(
	t *testing.T,
	privateKey *PrivateKey,
) (got ParameterSet) {
	t.Helper()

	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("ParameterSet panicked: %v", recovered)
		}
	}()

	return privateKey.ParameterSet()
}

// TestPublicKeyParameterSetReportsMLDSA65 checks that a valid ML-DSA-65
// public key reports the identity of its parameter set.
func TestPublicKeyParameterSetReportsMLDSA65(t *testing.T) {
	privateKey, err := NewPrivateKeyFromSeed(paramSetKeyTestSeed())
	if err != nil {
		t.Fatalf("creating the private key failed: %v", err)
	}

	publicKey := privateKey.PublicKey()
	if publicKey == nil {
		t.Fatal("the public key of the private key is nil")
	}

	got := paramSetKeyTestPublicKeyParameterSet(t, publicKey)
	if got != ParameterSetMLDSA65 {
		t.Fatalf(
			"the parameter set is 0x%02x, want 0x%02x",
			uint8(got),
			uint8(ParameterSetMLDSA65),
		)
	}

	if !got.Valid() {
		t.Fatal("the reported parameter set is not valid")
	}

	// The identity must be the one that the standard library reports for
	// the parameter set of the key. The encoding length of the key plays
	// no part in the decision.
	if got != parameterSetOf(stdmldsa.MLDSA65()) {
		t.Fatal(
			"the reported parameter set does not match the standard library parameter set",
		)
	}
}

// TestPublicKeyParameterSetRejectsInvalidKeys checks that a public key that
// holds no usable key material reports no parameter set and that reading
// the identity never panics.
func TestPublicKeyParameterSetRejectsInvalidKeys(t *testing.T) {
	tests := []struct {
		name      string
		publicKey *PublicKey
	}{
		{
			name:      "a nil public key",
			publicKey: nil,
		},
		{
			name:      "the zero value of the wrapper",
			publicKey: &PublicKey{},
		},
		{
			name:      "a wrapper around an invalid standard library key",
			publicKey: &PublicKey{key: &stdmldsa.PublicKey{}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := paramSetKeyTestPublicKeyParameterSet(t, test.publicKey)
			if got != ParameterSetUnknown {
				t.Fatalf(
					"the parameter set is 0x%02x, want 0x%02x",
					uint8(got),
					uint8(ParameterSetUnknown),
				)
			}

			if got.Valid() {
				t.Fatal("the reported parameter set is valid")
			}
		})
	}
}

// TestPrivateKeyParameterSetReportsMLDSA65 checks that a valid ML-DSA-65
// private key reports the identity of its parameter set.
func TestPrivateKeyParameterSetReportsMLDSA65(t *testing.T) {
	privateKey, err := NewPrivateKeyFromSeed(paramSetKeyTestSeed())
	if err != nil {
		t.Fatalf("creating the private key failed: %v", err)
	}

	got := paramSetKeyTestPrivateKeyParameterSet(t, privateKey)
	if got != ParameterSetMLDSA65 {
		t.Fatalf(
			"the parameter set is 0x%02x, want 0x%02x",
			uint8(got),
			uint8(ParameterSetMLDSA65),
		)
	}

	if !got.Valid() {
		t.Fatal("the reported parameter set is not valid")
	}

	// The identity must be the one that the standard library reports for
	// the parameter set of the key. The seed length plays no part in the
	// decision.
	if got != parameterSetOf(stdmldsa.MLDSA65()) {
		t.Fatal(
			"the reported parameter set does not match the standard library parameter set",
		)
	}
}

// TestPrivateKeyParameterSetRejectsInvalidKeys checks that a private key
// that holds no usable key material reports no parameter set and that
// reading the identity never panics.
func TestPrivateKeyParameterSetRejectsInvalidKeys(t *testing.T) {
	tests := []struct {
		name       string
		privateKey *PrivateKey
	}{
		{
			name:       "a nil private key",
			privateKey: nil,
		},
		{
			name:       "the zero value of the wrapper",
			privateKey: &PrivateKey{},
		},
		{
			name:       "a wrapper around an invalid standard library key",
			privateKey: &PrivateKey{key: &stdmldsa.PrivateKey{}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := paramSetKeyTestPrivateKeyParameterSet(t, test.privateKey)
			if got != ParameterSetUnknown {
				t.Fatalf(
					"the parameter set is 0x%02x, want 0x%02x",
					uint8(got),
					uint8(ParameterSetUnknown),
				)
			}

			if got.Valid() {
				t.Fatal("the reported parameter set is valid")
			}
		})
	}
}

// TestParameterSetIsConsistentForTheSameKey checks that the private key and
// the public key of one key report the same parameter set and that an
// imported public key reports the same parameter set as the key it came
// from.
func TestParameterSetIsConsistentForTheSameKey(t *testing.T) {
	privateKey, err := NewPrivateKeyFromSeed(paramSetKeyTestSeed())
	if err != nil {
		t.Fatalf("creating the private key failed: %v", err)
	}

	publicKey := privateKey.PublicKey()
	if publicKey == nil {
		t.Fatal("the public key of the private key is nil")
	}

	privateSet := paramSetKeyTestPrivateKeyParameterSet(t, privateKey)
	publicSet := paramSetKeyTestPublicKeyParameterSet(t, publicKey)

	if privateSet != publicSet {
		t.Fatalf(
			"the private key reports 0x%02x and the public key reports 0x%02x",
			uint8(privateSet),
			uint8(publicSet),
		)
	}

	imported, err := NewPublicKey(publicKey.Bytes())
	if err != nil {
		t.Fatalf("importing the public key failed: %v", err)
	}

	importedSet := paramSetKeyTestPublicKeyParameterSet(t, imported)
	if importedSet != publicSet {
		t.Fatalf(
			"the imported public key reports 0x%02x and the key it came from reports 0x%02x",
			uint8(importedSet),
			uint8(publicSet),
		)
	}

	if !privateSet.Valid() {
		t.Fatal("the reported parameter set is not valid")
	}
}
