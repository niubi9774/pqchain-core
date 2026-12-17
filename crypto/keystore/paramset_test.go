package keystore

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
)

// makeParamSetTestFile returns a keystore with a deterministic seed and a
// deterministic random source.
func makeParamSetTestFile(t *testing.T) (*File, []byte, []byte) {
	t.Helper()

	seed := bytes.Repeat([]byte{0x42}, SeedSize)
	passphrase := []byte("PQChain parameter set test passphrase")

	randomBytes := bytes.Repeat([]byte{0xB4}, SaltSize+NonceSize+IDSize)

	file, err := Create(
		PurposeTransaction,
		seed,
		passphrase,
		bytes.NewReader(randomBytes),
	)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	return file, seed, passphrase
}

// resealWithPublicKey re-encrypts the seed of a keystore under the
// additional authenticated data of a file whose stored public key differs
// from the public key of the seed.
//
// The helper builds a file that the AEAD authenticates, but whose public key
// does not belong to the encrypted seed. The public key is part of the
// authenticated data, so the mismatch cannot be produced by editing the
// file alone.
func resealWithPublicKey(
	t *testing.T,
	file *File,
	passphrase, seed, publicKey []byte,
) *File {
	t.Helper()

	modified := snapshotFile(file)
	modified.Key.PublicKey = cloneBytes(publicKey)

	aad, err := modified.AAD()
	if err != nil {
		t.Fatalf("building the AAD failed: %v", err)
	}

	derivedKey := argon2.IDKey(
		passphrase,
		modified.KDF.Salt,
		KDFIterations,
		KDFMemoryKiB,
		KDFParallelism,
		KDFKeyLength,
	)

	aead, err := chacha20poly1305.NewX(derivedKey)
	if err != nil {
		t.Fatalf("creating the AEAD failed: %v", err)
	}

	modified.Key.EncryptedSeed = aead.Seal(
		nil,
		modified.Cipher.Nonce,
		seed,
		aad,
	)

	if len(modified.Key.EncryptedSeed) != CiphertextSize {
		t.Fatalf(
			"the resealed ciphertext is %d bytes long, want %d bytes",
			len(modified.Key.EncryptedSeed),
			CiphertextSize,
		)
	}

	return modified
}

// TestKeyParameterSetParsesTheDeclaredAlgorithm checks that the algorithm
// identifier of a keystore file is read through the parameter set registry
// and that an identifier that the registry does not hold is rejected.
func TestKeyParameterSetParsesTheDeclaredAlgorithm(t *testing.T) {
	got, err := keyParameterSet("ml-dsa-65")
	if err != nil {
		t.Fatalf("parsing the canonical algorithm failed: %v", err)
	}

	if got != mldsa.ParameterSetMLDSA65 {
		t.Fatalf(
			"the parsed parameter set is 0x%02x, want 0x%02x",
			uint8(got),
			uint8(mldsa.ParameterSetMLDSA65),
		)
	}

	if !got.Valid() {
		t.Fatal("the parsed parameter set is not valid")
	}

	rejected := []struct {
		name      string
		algorithm string
	}{
		{
			name:      "the empty string",
			algorithm: "",
		},
		{
			name:      "an unknown algorithm",
			algorithm: "sha3-256",
		},
		{
			name:      "an unsupported parameter set",
			algorithm: "ml-dsa-44",
		},
		{
			name:      "another unsupported parameter set",
			algorithm: "ml-dsa-87",
		},
		{
			name:      "the uppercase spelling of the name",
			algorithm: "ML-DSA-65",
		},
		{
			name:      "the name with a leading space",
			algorithm: " ml-dsa-65",
		},
		{
			name:      "the name with a trailing space",
			algorithm: "ml-dsa-65 ",
		},
		{
			name:      "the invalid name of an unregistered parameter set",
			algorithm: "unknown",
		},
	}

	for _, test := range rejected {
		t.Run(test.name, func(t *testing.T) {
			got, err := keyParameterSet(test.algorithm)
			if err == nil {
				t.Fatalf("parsing %q succeeded, want an error", test.algorithm)
			}

			if got != mldsa.ParameterSetUnknown {
				t.Fatalf(
					"the parsed parameter set is 0x%02x, want 0x%02x",
					uint8(got),
					uint8(mldsa.ParameterSetUnknown),
				)
			}

			if !errors.Is(err, ErrUnsupportedAlgorithm) {
				t.Fatalf(
					"the error %q does not report ErrUnsupportedAlgorithm",
					err,
				)
			}
		})
	}
}

// TestRecoveredPrivateKeyReportsItsParameterSet checks the identity of a
// private key that the keystore recovery reconstructs and that a key
// without key material reports no identity.
func TestRecoveredPrivateKeyReportsItsParameterSet(t *testing.T) {
	_, seed, _ := makeParamSetTestFile(t)

	privateKey, err := mldsa.NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("reconstructing the private key failed: %v", err)
	}

	got := privateKey.ParameterSet()
	if got != mldsa.ParameterSetMLDSA65 {
		t.Fatalf(
			"the parameter set is 0x%02x, want 0x%02x",
			uint8(got),
			uint8(mldsa.ParameterSetMLDSA65),
		)
	}

	if !got.Valid() {
		t.Fatal("the reported parameter set is not valid")
	}

	var nilKey *mldsa.PrivateKey
	if nilKey.ParameterSet().Valid() {
		t.Fatal("a nil private key reports a valid parameter set")
	}

	if (&mldsa.PrivateKey{}).ParameterSet().Valid() {
		t.Fatal("a private key without key material reports a valid parameter set")
	}

	if mldsa.ParameterSetUnknown.Valid() {
		t.Fatal("the unknown parameter set is valid")
	}
}

// TestSameKeyParameterSet checks the comparison of a declared parameter set
// with a recovered one.
func TestSameKeyParameterSet(t *testing.T) {
	tests := []struct {
		name      string
		declared  mldsa.ParameterSet
		recovered mldsa.ParameterSet
		want      bool
	}{
		{
			name:      "the same registered parameter set",
			declared:  mldsa.ParameterSetMLDSA65,
			recovered: mldsa.ParameterSetMLDSA65,
			want:      true,
		},
		{
			name:      "a recovered key without an identity",
			declared:  mldsa.ParameterSetMLDSA65,
			recovered: mldsa.ParameterSetUnknown,
			want:      false,
		},
		{
			name:      "a declaration without an identity",
			declared:  mldsa.ParameterSetUnknown,
			recovered: mldsa.ParameterSetMLDSA65,
			want:      false,
		},
		{
			name:      "two identities without an identity",
			declared:  mldsa.ParameterSetUnknown,
			recovered: mldsa.ParameterSetUnknown,
			want:      false,
		},
		{
			name:      "a different unregistered identity",
			declared:  mldsa.ParameterSetMLDSA65,
			recovered: mldsa.ParameterSet(0x02),
			want:      false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := sameKeyParameterSet(test.declared, test.recovered)
			if got != test.want {
				t.Fatalf(
					"the parameter sets match = %t, want %t",
					got,
					test.want,
				)
			}
		})
	}
}

// TestCheckKeyParameterSet checks the cross check between the algorithm
// identifier of the keystore file and the parameter set of the recovered
// private key.
func TestCheckKeyParameterSet(t *testing.T) {
	_, seed, _ := makeParamSetTestFile(t)

	privateKey, err := mldsa.NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("reconstructing the private key failed: %v", err)
	}

	if err := checkKeyParameterSet("ml-dsa-65", privateKey); err != nil {
		t.Fatalf("the cross check rejected a matching key: %v", err)
	}

	mismatched := []struct {
		name       string
		algorithm  string
		privateKey *mldsa.PrivateKey
	}{
		{
			name:       "a private key without an identity",
			algorithm:  "ml-dsa-65",
			privateKey: nil,
		},
		{
			name:       "a private key without key material",
			algorithm:  "ml-dsa-65",
			privateKey: &mldsa.PrivateKey{},
		},
	}

	for _, test := range mismatched {
		t.Run(test.name, func(t *testing.T) {
			err := checkKeyParameterSet(test.algorithm, test.privateKey)
			if err == nil {
				t.Fatal("the cross check accepted a mismatched key")
			}

			if !errors.Is(err, ErrKeyParameterSetMismatch) {
				t.Fatalf(
					"the error %q does not report ErrKeyParameterSetMismatch",
					err,
				)
			}
		})
	}

	err = checkKeyParameterSet("ml-dsa-44", privateKey)
	if err == nil {
		t.Fatal("the cross check accepted an unsupported algorithm")
	}

	if !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf(
			"the error %q does not report ErrUnsupportedAlgorithm",
			err,
		)
	}
}

// TestOpenRecoversAKeyWithTheDeclaredParameterSet checks that a normal
// keystore is still recovered and that the recovered key carries the
// parameter set that the file declares.
func TestOpenRecoversAKeyWithTheDeclaredParameterSet(t *testing.T) {
	file, _, passphrase := makeParamSetTestFile(t)

	declared, err := keyParameterSet(file.Key.Algorithm)
	if err != nil {
		t.Fatalf("parsing the declared algorithm failed: %v", err)
	}

	key, err := Open(file, passphrase)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer key.Destroy()

	publicKey, err := mldsa.NewPublicKey(key.PublicKey())
	if err != nil {
		t.Fatalf("the recovered public key is invalid: %v", err)
	}

	got := publicKey.ParameterSet()
	if got != declared {
		t.Fatalf(
			"the recovered key reports 0x%02x, the file declares 0x%02x",
			uint8(got),
			uint8(declared),
		)
	}

	if got != mldsa.ParameterSetMLDSA65 {
		t.Fatalf(
			"the recovered key reports 0x%02x, want 0x%02x",
			uint8(got),
			uint8(mldsa.ParameterSetMLDSA65),
		)
	}

	if !got.Valid() {
		t.Fatal("the recovered parameter set is not valid")
	}
}

// TestOpenRejectsTamperedAlgorithmDeclaration checks that a modified
// algorithm declaration is still rejected before any expensive operation.
func TestOpenRejectsTamperedAlgorithmDeclaration(t *testing.T) {
	tests := []struct {
		name      string
		algorithm string
	}{
		{
			name:      "an unsupported parameter set",
			algorithm: "ml-dsa-87",
		},
		{
			name:      "another unsupported parameter set",
			algorithm: "ml-dsa-44",
		},
		{
			name:      "the empty string",
			algorithm: "",
		},
		{
			name:      "an arbitrary algorithm",
			algorithm: "sha3-256",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			file, _, passphrase := makeParamSetTestFile(t)

			file.Key.Algorithm = test.algorithm

			key, err := Open(file, passphrase)
			if key != nil {
				key.Destroy()
				t.Fatal("Open returned a Key for a tampered algorithm declaration")
			}

			if !errors.Is(err, ErrUnsupportedAlgorithm) {
				t.Fatalf(
					"the error %q does not report ErrUnsupportedAlgorithm",
					err,
				)
			}
		})
	}
}

// TestOpenRejectsTamperedCiphertext checks that the AEAD authentication of
// the encrypted seed still rejects a modified ciphertext.
func TestOpenRejectsTamperedCiphertext(t *testing.T) {
	file, _, passphrase := makeParamSetTestFile(t)

	file.Key.EncryptedSeed[0] ^= 0x01

	key, err := Open(file, passphrase)
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for a tampered ciphertext")
	}

	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("the error %q does not report ErrDecryptFailed", err)
	}
}

// TestOpenRejectsMismatchedPublicKey checks that a keystore whose stored
// public key does not belong to the encrypted seed is still rejected.
func TestOpenRejectsMismatchedPublicKey(t *testing.T) {
	file, seed, passphrase := makeParamSetTestFile(t)

	otherSeed := bytes.Repeat([]byte{0x11}, SeedSize)

	otherKey, err := mldsa.NewPrivateKeyFromSeed(otherSeed)
	if err != nil {
		t.Fatalf("reconstructing the other private key failed: %v", err)
	}

	modified := resealWithPublicKey(
		t,
		file,
		passphrase,
		seed,
		otherKey.PublicKey().Bytes(),
	)

	key, err := Open(modified, passphrase)
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for a mismatched public key")
	}

	if !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("the error %q does not report ErrKeyMismatch", err)
	}
}

// TestKeyAlgorithmMatchesTheParameterSetRegistry checks that the algorithm
// identifier that the keystore writes into its files is the canonical name
// of the registered parameter set.
func TestKeyAlgorithmMatchesTheParameterSetRegistry(t *testing.T) {
	if KeyAlgorithm != mldsa.ParameterSetMLDSA65.String() {
		t.Fatalf(
			"the keystore algorithm is %q, want %q",
			KeyAlgorithm,
			mldsa.ParameterSetMLDSA65.String(),
		)
	}
}

// TestAADKeepsTheFixedAlgorithmDomain checks that the additional
// authenticated data still carries the fixed algorithm domain of the
// package and not the algorithm field of the file.
func TestAADKeepsTheFixedAlgorithmDomain(t *testing.T) {
	file, _, _ := makeParamSetTestFile(t)

	aad, err := file.AAD()
	if err != nil {
		t.Fatalf("building the AAD failed: %v", err)
	}

	domain := []byte(KeyAlgorithm)
	encoded := append([]byte{0x00, byte(len(domain))}, domain...)

	if !bytes.Contains(aad, encoded) {
		t.Fatal("the AAD does not carry the fixed key algorithm domain")
	}

	if len(aad) != aadFixedSize+len(file.Key.Purpose) {
		t.Fatalf(
			"the AAD is %d bytes long, want %d bytes",
			len(aad),
			aadFixedSize+len(file.Key.Purpose),
		)
	}
}

// TestMarshalKeepsTheAlgorithmDeclaration checks that the serialized
// keystore still carries the algorithm declaration of the file.
func TestMarshalKeepsTheAlgorithmDeclaration(t *testing.T) {
	file, _, _ := makeParamSetTestFile(t)

	encoded, err := Marshal(file)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	if !bytes.Contains(encoded, []byte(`"algorithm":"ml-dsa-65"`)) {
		t.Fatal("the serialized keystore does not carry the algorithm declaration")
	}

	parsed, err := Parse(encoded)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if parsed.Key.Algorithm != KeyAlgorithm {
		t.Fatalf(
			"the parsed algorithm is %q, want %q",
			parsed.Key.Algorithm,
			KeyAlgorithm,
		)
	}
}

// TestKeyParameterSetReportsTheHeldKeyMaterial checks that an in-memory key
// reports the parameter set of the private key material that it holds.
//
// The identity is read from the key material. It is never derived from the
// length of a key or from an algorithm string.
func TestKeyParameterSetReportsTheHeldKeyMaterial(t *testing.T) {
	file, seed, passphrase := makeParamSetTestFile(t)

	key, err := Open(file, passphrase)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer key.Destroy()

	recovered, err := mldsa.NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("reconstructing the private key failed: %v", err)
	}

	got := key.ParameterSet()
	if got != mldsa.ParameterSetMLDSA65 {
		t.Fatalf(
			"the parameter set is 0x%02x, want 0x%02x",
			uint8(got),
			uint8(mldsa.ParameterSetMLDSA65),
		)
	}

	if !got.Valid() {
		t.Fatal("the reported parameter set is not valid")
	}

	// The identity of the key must be the identity of the key material that
	// the key holds.
	if got != key.sk.ParameterSet() {
		t.Fatalf(
			"the key reports 0x%02x and its key material reports 0x%02x",
			uint8(got),
			uint8(key.sk.ParameterSet()),
		)
	}

	// The identity of the key must be the identity of the key material that
	// the keystore file holds.
	if got != recovered.ParameterSet() {
		t.Fatalf(
			"the key reports 0x%02x and the recovered seed reports 0x%02x",
			uint8(got),
			uint8(recovered.ParameterSet()),
		)
	}
}

// TestKeyParameterSetRejectsKeysWithoutKeyMaterial checks that a key that
// holds no usable key material reports no parameter set.
func TestKeyParameterSetRejectsKeysWithoutKeyMaterial(t *testing.T) {
	t.Run("a nil key", func(t *testing.T) {
		var nilKey *Key

		if got := nilKey.ParameterSet(); got != mldsa.ParameterSetUnknown {
			t.Fatalf(
				"the parameter set is 0x%02x, want 0x%02x",
				uint8(got),
				uint8(mldsa.ParameterSetUnknown),
			)
		}
	})

	t.Run("a key without key material", func(t *testing.T) {
		empty := &Key{}

		if got := empty.ParameterSet(); got != mldsa.ParameterSetUnknown {
			t.Fatalf(
				"the parameter set is 0x%02x, want 0x%02x",
				uint8(got),
				uint8(mldsa.ParameterSetUnknown),
			)
		}
	})

	t.Run("a destroyed key", func(t *testing.T) {
		file, _, passphrase := makeParamSetTestFile(t)

		key, err := Open(file, passphrase)
		if err != nil {
			t.Fatalf("Open failed: %v", err)
		}

		key.Destroy()

		if got := key.ParameterSet(); got != mldsa.ParameterSetUnknown {
			t.Fatalf(
				"the parameter set is 0x%02x, want 0x%02x",
				uint8(got),
				uint8(mldsa.ParameterSetUnknown),
			)
		}
	})
}

// TestKeyParameterSetDoesNotChangeTheKey checks that reading the identity of
// a key neither releases its key material nor changes its state.
func TestKeyParameterSetDoesNotChangeTheKey(t *testing.T) {
	file, _, passphrase := makeParamSetTestFile(t)

	key, err := Open(file, passphrase)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer key.Destroy()

	publicKeyBefore := key.PublicKey()
	purposeBefore := key.Purpose()

	got := key.ParameterSet()

	publicKeyAfter := key.PublicKey()
	purposeAfter := key.Purpose()

	if !bytes.Equal(publicKeyBefore, publicKeyAfter) {
		t.Fatal("reading the parameter set changed the public key of the key")
	}

	if purposeBefore != purposeAfter {
		t.Fatal("reading the parameter set changed the purpose of the key")
	}

	if key.sk == nil {
		t.Fatal("reading the parameter set released the private key")
	}

	if key.sk.ParameterSet() != got {
		t.Fatal(
			"reading the parameter set changed the identity of the key material",
		)
	}

	// The key must still be usable. A key that the query released or
	// damaged fails here.
	signature, err := key.Sign(
		[]byte("PQChain parameter set test message"),
		domain.Transaction,
	)
	if err != nil {
		t.Fatalf("signing after reading the parameter set failed: %v", err)
	}

	if len(signature) != mldsa.SignatureSize {
		t.Fatalf(
			"the signature is %d bytes long, want %d bytes",
			len(signature),
			mldsa.SignatureSize,
		)
	}
}
