//go:build !fips140v1.0

// This file proves that the ML-DSA-65 production path of PQChain rejects key
// and signature material that belongs to another ML-DSA parameter set.
//
// The material is real. Every public key and every signature that a test
// submits comes from an actual ML-DSA-44 or ML-DSA-87 key of the Go standard
// library or of the independent implementation of Trail of Bits. No test
// fabricates a foreign key or a foreign signature out of random bytes.
//
// The tests keep three layers of rejection apart:
//
//   - the length gate of the wrapper, which rejects a key or a signature of
//     the wrong size before any cryptographic work happens;
//   - the public key decoder of the standard library, which rejects an
//     encoding that is not a valid ML-DSA-65 public key;
//   - the cryptographic verification itself, which rejects material that
//     passes both gates.
//
// The tests of this round exercise the first and the third layer. The second
// layer has no test of its own. No test submits a public key encoding that is
// invalid but of the correct length, so these tests do not prove that the
// standard library rejects such an encoding.
//
// One result needs a careful reading. The encoding of an ML-DSA public key
// holds a 32 byte seed of the key generation and one block of 320 bytes per
// polynomial of the vector t1 of the secret key, because every coefficient
// of that vector is packed with 10 bits. The public key of ML-DSA-44 holds
// four such blocks, the public key of ML-DSA-65 holds six of them, and the
// public key of ML-DSA-87 holds eight of them. An ML-DSA-87 public key that
// is cut to 1952 bytes therefore is a well formed ML-DSA-65 public key
// encoding, and the standard library accepts it. The encoding carries no
// explicit parameter set identity, so a public key of the correct length but
// of the wrong parameter set is not rejected by a length check. The test
// below shows that such a key is rejected by the cryptographic verification.
//
// The seed, the message and the signature context are fixed. Every test is
// repeatable, and no test reads a clock, a random source or environment data.

package mldsa_test

import (
	"bytes"
	stdmldsa "crypto/mldsa"
	"errors"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
	"github.com/pqchain/pqchain/crypto/txvalidation"
	tob44 "github.com/trailofbits/ml-dsa/mldsa44"
	tob87 "github.com/trailofbits/ml-dsa/mldsa87"
	toboptions "github.com/trailofbits/ml-dsa/options"
)

// paramSetSeedBytes is the fixed seed that the key material of every
// parameter set derives from.
var paramSetSeedBytes = []byte{
	0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
	0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
	0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
	0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
}

// paramSetMessageText is the fixed message that the signatures are made
// over.
const paramSetMessageText = "PQCHAIN CROSS PARAMETER SET REJECTION MESSAGE"

// paramSetMaterial holds the public key of one ML-DSA parameter set.
type paramSetMaterial struct {
	name          string
	publicKeySize int
	publicKey     []byte
}

// paramSetSeed returns a fresh copy of the fixed seed.
func paramSetSeed() []byte {
	return append([]byte(nil), paramSetSeedBytes...)
}

// paramSetMessage returns a fresh copy of the fixed message.
func paramSetMessage() []byte {
	return []byte(paramSetMessageText)
}

// paramSetMaterialFromStandardLibrary derives the public key of one
// parameter set of the Go standard library from the fixed seed.
//
// The private key stays inside the standard library. The helper returns the
// public key encoding only.
func paramSetMaterialFromStandardLibrary(
	t *testing.T,
	name string,
	params stdmldsa.Parameters,
) paramSetMaterial {
	t.Helper()

	privateKey, err := stdmldsa.NewPrivateKey(params, paramSetSeed())
	if err != nil {
		t.Fatalf(
			"deriving the %s private key of the standard library failed: %v",
			name,
			err,
		)
	}

	publicKey := privateKey.PublicKey().Bytes()

	if got, want := len(publicKey), params.PublicKeySize(); got != want {
		t.Fatalf(
			"the %s public key is %d bytes long, want %d bytes",
			name,
			got,
			want,
		)
	}

	return paramSetMaterial{
		name:          name,
		publicKeySize: len(publicKey),
		publicKey:     publicKey,
	}
}

// paramSetSignWithStandardLibrary signs a message with the private key of
// one parameter set of the Go standard library.
//
// The signature is deterministic. The context is the transaction domain of
// PQChain, the same context that the wrapper of this package uses.
func paramSetSignWithStandardLibrary(
	t *testing.T,
	name string,
	params stdmldsa.Parameters,
	message []byte,
) []byte {
	t.Helper()

	privateKey, err := stdmldsa.NewPrivateKey(params, paramSetSeed())
	if err != nil {
		t.Fatalf(
			"deriving the %s private key of the standard library failed: %v",
			name,
			err,
		)
	}

	signature, err := privateKey.SignDeterministic(
		message,
		&stdmldsa.Options{Context: string(domain.Transaction)},
	)
	if err != nil {
		t.Fatalf(
			"signing the message with the %s key of the standard library failed: %v",
			name,
			err,
		)
	}

	if got, want := len(signature), params.SignatureSize(); got != want {
		t.Fatalf(
			"the %s signature is %d bytes long, want %d bytes",
			name,
			got,
			want,
		)
	}

	return signature
}

// paramSetMaterialFromTrailOfBits derives the public key of a parameter set
// of the independent implementation of Trail of Bits from the fixed seed.
//
// The helper proves that the rejection does not depend on the implementation
// that produced the material.
func paramSetMaterialFromTrailOfBits(
	t *testing.T,
	name string,
) paramSetMaterial {
	t.Helper()

	seed := paramSetSeed()

	var publicKey []byte

	switch name {
	case "ML-DSA-44":
		privateKey, err := tob44.PrivateKeyFromSeed(seed)
		if err != nil {
			t.Fatalf("deriving the %s private key of Trail of Bits failed: %v", name, err)
		}

		provider, ok := privateKey.Public().(interface{ Bytes() []byte })
		if !ok {
			t.Fatalf(
				"the public key of Trail of Bits has the type %T",
				privateKey.Public(),
			)
		}

		publicKey = provider.Bytes()
	case "ML-DSA-87":
		privateKey, err := tob87.PrivateKeyFromSeed(seed)
		if err != nil {
			t.Fatalf("deriving the %s private key of Trail of Bits failed: %v", name, err)
		}

		provider, ok := privateKey.Public().(interface{ Bytes() []byte })
		if !ok {
			t.Fatalf(
				"the public key of Trail of Bits has the type %T",
				privateKey.Public(),
			)
		}

		publicKey = provider.Bytes()
	default:
		t.Fatalf("the parameter set %q is not known to this test", name)
	}

	return paramSetMaterial{
		name:          name,
		publicKeySize: len(publicKey),
		publicKey:     publicKey,
	}
}

// paramSetSignWithTrailOfBits signs a message with the private key of a
// parameter set of the independent implementation of Trail of Bits.
//
// The reader of the randomness returns zeros, so that the signature is
// deterministic.
func paramSetSignWithTrailOfBits(
	t *testing.T,
	name string,
	message []byte,
) []byte {
	t.Helper()

	seed := paramSetSeed()

	var signature []byte

	switch name {
	case "ML-DSA-44":
		privateKey, err := tob44.PrivateKeyFromSeed(seed)
		if err != nil {
			t.Fatalf("deriving the %s private key of Trail of Bits failed: %v", name, err)
		}

		signature, err = privateKey.Sign(
			&paramSetZeroReader{},
			message,
			&toboptions.Options{Context: string(domain.Transaction)},
		)
		if err != nil {
			t.Fatalf("signing the message with the %s key of Trail of Bits failed: %v", name, err)
		}
	case "ML-DSA-87":
		privateKey, err := tob87.PrivateKeyFromSeed(seed)
		if err != nil {
			t.Fatalf("deriving the %s private key of Trail of Bits failed: %v", name, err)
		}

		signature, err = privateKey.Sign(
			&paramSetZeroReader{},
			message,
			&toboptions.Options{Context: string(domain.Transaction)},
		)
		if err != nil {
			t.Fatalf("signing the message with the %s key of Trail of Bits failed: %v", name, err)
		}
	default:
		t.Fatalf("the parameter set %q is not known to this test", name)
	}

	return signature
}

// paramSetZeroReader is the randomness source of the deterministic signature
// of the independent implementation of Trail of Bits.
//
// The implementation reads the random bytes of a signature with a single call
// of Read and rejects a short read. The reader therefore fills the whole
// buffer with zeros and reports the whole buffer as read.
type paramSetZeroReader struct{}

// Read fills the buffer with zeros and reports the whole buffer as read.
func (r *paramSetZeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}

	return len(p), nil
}

// paramSetTransaction returns a valid transaction of the test chain.
func paramSetTransaction(
	t *testing.T,
	sender transaction.Address,
) transaction.Transaction {
	t.Helper()

	var recipient transaction.Address
	for i := range recipient {
		recipient[i] = byte(0x40 + i)
	}

	tx := transaction.Transaction{
		Version:          transaction.TxFormatVersion,
		ChainID:          "pqchain-mainnet",
		Sender:           sender,
		Recipient:        recipient,
		Nonce:            11,
		Amount:           1000,
		Fee:              1,
		ExpirationHeight: 500,
	}

	if err := tx.Validate(); err != nil {
		t.Fatalf("the test transaction is not valid: %v", err)
	}

	return tx
}

// paramSetSignTransaction signs the signing preimage of a transaction with the
// private key of the fixed seed.
func paramSetSignTransaction(
	t *testing.T,
	privateKey *mldsa.PrivateKey,
	tx transaction.Transaction,
) []byte {
	t.Helper()

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("building the signing preimage failed: %v", err)
	}

	signature, err := privateKey.Sign(preimage, domain.Transaction)
	if err != nil {
		t.Fatalf("signing the signing preimage failed: %v", err)
	}

	return signature
}

// TestCrossParameterSetPublicKeyImportRejected proves that the public key
// import of the wrapper accepts the ML-DSA-65 public key and rejects the
// public key of another parameter set and every encoding of the wrong
// length.
//
// The rejection happens in the length gate of the wrapper, before the
// standard library ever sees the encoding.
func TestCrossParameterSetPublicKeyImportRejected(t *testing.T) {
	mlDSA44 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-44", stdmldsa.MLDSA44())
	mlDSA65 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-65", stdmldsa.MLDSA65())
	mlDSA87 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-87", stdmldsa.MLDSA87())

	if mlDSA65.publicKeySize != mldsa.PublicKeySize {
		t.Fatalf(
			"the ML-DSA-65 public key is %d bytes long, the constant of the wrapper is %d bytes",
			mlDSA65.publicKeySize,
			mldsa.PublicKeySize,
		)
	}

	if mlDSA44.publicKeySize == mldsa.PublicKeySize {
		t.Fatal("the ML-DSA-44 public key has the length of the ML-DSA-65 public key")
	}

	if mlDSA87.publicKeySize == mldsa.PublicKeySize {
		t.Fatal("the ML-DSA-87 public key has the length of the ML-DSA-65 public key")
	}

	t.Run("the ML-DSA-65 public key is accepted", func(t *testing.T) {
		key, err := mldsa.NewPublicKey(mlDSA65.publicKey)
		if err != nil {
			t.Fatalf("importing the ML-DSA-65 public key failed: %v", err)
		}

		if key == nil {
			t.Fatal("the imported public key is nil")
		}

		if got := len(key.Bytes()); got != mldsa.PublicKeySize {
			t.Fatalf(
				"the imported public key is %d bytes long, want %d bytes",
				got,
				mldsa.PublicKeySize,
			)
		}
	})

	rejected := []struct {
		name string
		key  []byte
	}{
		{"the ML-DSA-44 public key", mlDSA44.publicKey},
		{"the ML-DSA-87 public key", mlDSA87.publicKey},
		{"a truncated ML-DSA-65 public key", mlDSA65.publicKey[:mldsa.PublicKeySize-1]},
		{
			"an ML-DSA-65 public key with an appended byte",
			append(append([]byte(nil), mlDSA65.publicKey...), 0x00),
		},
	}

	for _, tc := range rejected {
		t.Run(tc.name+" is rejected", func(t *testing.T) {
			key, err := mldsa.NewPublicKey(tc.key)
			if err == nil {
				t.Fatal("the public key was accepted")
			}

			if key != nil {
				t.Fatal("a public key was returned for the rejected encoding")
			}

			if !errors.Is(err, mldsa.ErrInvalidKey) {
				t.Fatalf(
					"the public key failed with %v, want %v",
					err,
					mldsa.ErrInvalidKey,
				)
			}
		})
	}
}

// TestCrossParameterSetAddressDerivationRejected proves that the address
// derivation of the transaction layer rejects the public key of another
// parameter set.
//
// The derivation calls the public key import of the wrapper, so the rejection
// happens in the same length gate.
func TestCrossParameterSetAddressDerivationRejected(t *testing.T) {
	mlDSA44 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-44", stdmldsa.MLDSA44())
	mlDSA65 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-65", stdmldsa.MLDSA65())
	mlDSA87 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-87", stdmldsa.MLDSA87())

	t.Run("the ML-DSA-65 public key is accepted", func(t *testing.T) {
		address, err := transaction.AddressFromPublicKey(mlDSA65.publicKey)
		if err != nil {
			t.Fatalf("deriving the address of the ML-DSA-65 public key failed: %v", err)
		}

		if got := len(address); got != transaction.AddressSize {
			t.Fatalf(
				"the derived address is %d bytes long, want %d bytes",
				got,
				transaction.AddressSize,
			)
		}
	})

	rejected := []struct {
		name string
		key  []byte
	}{
		{"the ML-DSA-44 public key", mlDSA44.publicKey},
		{"the ML-DSA-87 public key", mlDSA87.publicKey},
		{"a truncated ML-DSA-65 public key", mlDSA65.publicKey[:mldsa.PublicKeySize-1]},
		{
			"an ML-DSA-65 public key with an appended byte",
			append(append([]byte(nil), mlDSA65.publicKey...), 0x00),
		},
	}

	for _, tc := range rejected {
		t.Run(tc.name+" is rejected", func(t *testing.T) {
			address, err := transaction.AddressFromPublicKey(tc.key)
			if err == nil {
				t.Fatal("the address was derived")
			}

			if address != (transaction.Address{}) {
				t.Fatal("an address was returned for the rejected public key")
			}

			if !errors.Is(err, transaction.ErrInvalidPublicKey) {
				t.Fatalf(
					"the public key failed with %v, want %v",
					err,
					transaction.ErrInvalidPublicKey,
				)
			}
		})
	}
}

// TestCrossParameterSetSignatureLengthRejected proves that the signature
// verification of the wrapper accepts the ML-DSA-65 signature and rejects the
// signature of another parameter set and every signature of the wrong length.
//
// The rejection happens in the length gate of the wrapper, before the
// standard library ever sees the signature.
func TestCrossParameterSetSignatureLengthRejected(t *testing.T) {
	mlDSA65 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-65", stdmldsa.MLDSA65())

	message := paramSetMessage()

	signature := paramSetSignWithStandardLibrary(
		t,
		"ML-DSA-65",
		stdmldsa.MLDSA65(),
		message,
	)

	publicKey, err := mldsa.NewPublicKey(mlDSA65.publicKey)
	if err != nil {
		t.Fatalf("importing the ML-DSA-65 public key failed: %v", err)
	}

	t.Run("the ML-DSA-65 signature is accepted", func(t *testing.T) {
		if err := publicKey.Verify(message, signature, domain.Transaction); err != nil {
			t.Fatalf("verifying the ML-DSA-65 signature failed: %v", err)
		}
	})

	rejected := []struct {
		name      string
		signature []byte
	}{
		{
			"the ML-DSA-44 signature",
			paramSetSignWithStandardLibrary(
				t,
				"ML-DSA-44",
				stdmldsa.MLDSA44(),
				message,
			),
		},
		{
			"the ML-DSA-87 signature",
			paramSetSignWithStandardLibrary(
				t,
				"ML-DSA-87",
				stdmldsa.MLDSA87(),
				message,
			),
		},
		{"a truncated ML-DSA-65 signature", signature[:mldsa.SignatureSize-1]},
		{
			"an ML-DSA-65 signature with an appended byte",
			append(append([]byte(nil), signature...), 0x00),
		},
	}

	for _, tc := range rejected {
		t.Run(tc.name+" is rejected", func(t *testing.T) {
			err := publicKey.Verify(message, tc.signature, domain.Transaction)
			if err == nil {
				t.Fatal("the signature was accepted")
			}

			if !errors.Is(err, mldsa.ErrInvalidSignatureLength) {
				t.Fatalf(
					"the signature failed with %v, want %v",
					err,
					mldsa.ErrInvalidSignatureLength,
				)
			}
		})
	}
}

// TestCrossParameterSetSignatureCryptographicRejection proves that a
// signature of the right length but of the wrong parameter set is rejected by
// the cryptographic verification and not by a length check.
//
// The signature of ML-DSA-87 is cut to the length of an ML-DSA-65
// signature. The cut keeps the message and the context of the signature, so
// only the parameter set of the signature differs from the one of the
// verifier.
func TestCrossParameterSetSignatureCryptographicRejection(t *testing.T) {
	mlDSA65 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-65", stdmldsa.MLDSA65())

	message := paramSetMessage()

	publicKey, err := mldsa.NewPublicKey(mlDSA65.publicKey)
	if err != nil {
		t.Fatalf("importing the ML-DSA-65 public key failed: %v", err)
	}

	foreignSignature := paramSetSignWithStandardLibrary(
		t,
		"ML-DSA-87",
		stdmldsa.MLDSA87(),
		message,
	)

	if len(foreignSignature) <= mldsa.SignatureSize {
		t.Fatalf(
			"the ML-DSA-87 signature is %d bytes long, it cannot be cut to %d bytes",
			len(foreignSignature),
			mldsa.SignatureSize,
		)
	}

	t.Run("a cut ML-DSA-87 signature is rejected", func(t *testing.T) {
		cut := foreignSignature[:mldsa.SignatureSize]

		err := publicKey.Verify(message, cut, domain.Transaction)
		if err == nil {
			t.Fatal("the cut ML-DSA-87 signature was accepted")
		}

		if errors.Is(err, mldsa.ErrInvalidSignatureLength) {
			t.Fatalf(
				"the signature failed with %v, want a rejection by the cryptographic verification",
				err,
			)
		}
	})

	t.Run("a signature over another message is rejected", func(t *testing.T) {
		other := paramSetSignWithStandardLibrary(
			t,
			"ML-DSA-65",
			stdmldsa.MLDSA65(),
			[]byte("PQCHAIN CROSS PARAMETER SET OTHER MESSAGE"),
		)

		err := publicKey.Verify(message, other, domain.Transaction)
		if err == nil {
			t.Fatal("the signature over another message was accepted")
		}

		if errors.Is(err, mldsa.ErrInvalidSignatureLength) {
			t.Fatalf(
				"the signature failed with %v, want a rejection by the cryptographic verification",
				err,
			)
		}
	})
}

// TestCrossParameterSetPublicKeyEncodingIsNotSelfIdentifying shows that the
// encoding of an ML-DSA public key carries no explicit parameter set
// identity.
//
// The public key of ML-DSA-87 holds the seed of the key generation and one
// 320 byte block per polynomial. An ML-DSA-87 public key that is cut to
// 1952 bytes therefore is a well formed ML-DSA-65 public key encoding, and
// the standard library accepts it. The wrapper cannot tell the two apart by
// the encoding alone, and the rejection has to come from the cryptographic
// verification.
//
// The test covers this one sample of a cut key. It does not prove that every
// encoding of another parameter set is accepted, and it does not prove that
// every encoding of the correct length fails the cryptographic verification.
func TestCrossParameterSetPublicKeyEncodingIsNotSelfIdentifying(t *testing.T) {
	mlDSA65 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-65", stdmldsa.MLDSA65())
	mlDSA87 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-87", stdmldsa.MLDSA87())

	cut := mlDSA87.publicKey[:mldsa.PublicKeySize]

	key, err := mldsa.NewPublicKey(cut)
	if err != nil {
		t.Fatalf(
			"importing the cut ML-DSA-87 public key failed: %v, the encoding is expected to be accepted",
			err,
		)
	}

	if key == nil {
		t.Fatal("the imported public key is nil")
	}

	address65, err := transaction.AddressFromPublicKey(mlDSA65.publicKey)
	if err != nil {
		t.Fatalf("deriving the address of the ML-DSA-65 public key failed: %v", err)
	}

	foreignAddress, err := transaction.AddressFromPublicKey(cut)
	if err != nil {
		t.Fatalf("deriving the address of the cut ML-DSA-87 public key failed: %v", err)
	}

	if foreignAddress == address65 {
		t.Fatal(
			"the cut ML-DSA-87 public key derives the address of the ML-DSA-65 public key",
		)
	}

	signature := paramSetSignWithStandardLibrary(
		t,
		"ML-DSA-65",
		stdmldsa.MLDSA65(),
		paramSetMessage(),
	)

	if err := key.Verify(paramSetMessage(), signature, domain.Transaction); err == nil {
		t.Fatal("the cut ML-DSA-87 public key verified an ML-DSA-65 signature")
	}
}

// TestCrossParameterSetTransactionVerificationRejected proves that the
// verification of a signed transaction rejects material of another parameter
// set.
//
// The signed transaction holds the public key and the signature in fields of
// a fixed size, so a public key or a signature of another parameter set can
// only enter the structure in cut form. The test builds the cases with the
// public API of the transaction layer.
func TestCrossParameterSetTransactionVerificationRejected(t *testing.T) {
	privateKey, err := mldsa.NewPrivateKeyFromSeed(paramSetSeed())
	if err != nil {
		t.Fatalf("deriving the private key from the fixed seed failed: %v", err)
	}

	publicKey := privateKey.PublicKey().Bytes()

	sender, err := transaction.AddressFromPublicKey(publicKey)
	if err != nil {
		t.Fatalf("deriving the sender address failed: %v", err)
	}

	tx := paramSetTransaction(t, sender)

	signature := paramSetSignTransaction(t, privateKey, tx)

	valid := transaction.SignedTransaction{Transaction: tx}
	copy(valid.PublicKey[:], publicKey)
	copy(valid.Signature[:], signature)

	if err := valid.Verify(); err != nil {
		t.Fatalf("the valid signed transaction was rejected: %v", err)
	}

	t.Run("a cut ML-DSA-87 signature is rejected", func(t *testing.T) {
		foreignSignature := paramSetSignWithStandardLibrary(
			t,
			"ML-DSA-87",
			stdmldsa.MLDSA87(),
			mustSigningPreimage(t, tx),
		)

		if len(foreignSignature) <= mldsa.SignatureSize {
			t.Fatalf(
				"the ML-DSA-87 signature is %d bytes long, it cannot be cut to %d bytes",
				len(foreignSignature),
				mldsa.SignatureSize,
			)
		}

		signed := transaction.SignedTransaction{Transaction: tx}
		copy(signed.PublicKey[:], publicKey)
		copy(signed.Signature[:], foreignSignature[:mldsa.SignatureSize])

		err := signed.Verify()
		if err == nil {
			t.Fatal("the signed transaction was accepted")
		}

		if !errors.Is(err, transaction.ErrInvalidSignature) {
			t.Fatalf(
				"the signed transaction failed with %v, want %v",
				err,
				transaction.ErrInvalidSignature,
			)
		}
	})

	t.Run("a cut ML-DSA-87 public key is rejected", func(t *testing.T) {
		mlDSA87 := paramSetMaterialFromStandardLibrary(
			t,
			"ML-DSA-87",
			stdmldsa.MLDSA87(),
		)

		cut := mlDSA87.publicKey[:mldsa.PublicKeySize]

		foreignSender, err := transaction.AddressFromPublicKey(cut)
		if err != nil {
			t.Fatalf("deriving the sender address failed: %v", err)
		}

		foreignTransaction := paramSetTransaction(t, foreignSender)

		foreignSignature := paramSetSignTransaction(t, privateKey, foreignTransaction)

		signed := transaction.SignedTransaction{Transaction: foreignTransaction}
		copy(signed.PublicKey[:], cut)
		copy(signed.Signature[:], foreignSignature)

		err = signed.Verify()
		if err == nil {
			t.Fatal("the signed transaction was accepted")
		}

		if !errors.Is(err, transaction.ErrInvalidSignature) {
			t.Fatalf(
				"the signed transaction failed with %v, want %v",
				err,
				transaction.ErrInvalidSignature,
			)
		}
	})

	t.Run("the validation of a node rejects the transaction", func(t *testing.T) {
		foreignSignature := paramSetSignWithStandardLibrary(
			t,
			"ML-DSA-87",
			stdmldsa.MLDSA87(),
			mustSigningPreimage(t, tx),
		)

		signed := transaction.SignedTransaction{Transaction: tx}
		copy(signed.PublicKey[:], publicKey)
		copy(signed.Signature[:], foreignSignature[:mldsa.SignatureSize])

		validator, err := txvalidation.NewValidator(
			txvalidation.Config{ChainID: tx.ChainID},
		)
		if err != nil {
			t.Fatalf("creating the validator failed: %v", err)
		}

		result, err := validator.Validate(&signed)
		if err == nil {
			t.Fatal("the validator accepted the transaction")
		}

		if result != nil {
			t.Fatal("the validator returned a result for the rejected transaction")
		}

		if !errors.Is(err, transaction.ErrInvalidSignature) {
			t.Fatalf(
				"the validator failed with %v, want %v",
				err,
				transaction.ErrInvalidSignature,
			)
		}
	})
}

// TestCrossParameterSetTransactionEncodingRejected proves that the decoding
// of a signed transaction rejects an encoding that holds the public key of
// another parameter set.
//
// The length of the encoding holds the length of the public key and the
// length of the signature of ML-DSA-65, so a public key of another parameter
// set makes the encoding too long or too short.
func TestCrossParameterSetTransactionEncodingRejected(t *testing.T) {
	privateKey, err := mldsa.NewPrivateKeyFromSeed(paramSetSeed())
	if err != nil {
		t.Fatalf("deriving the private key from the fixed seed failed: %v", err)
	}

	publicKey := privateKey.PublicKey().Bytes()

	sender, err := transaction.AddressFromPublicKey(publicKey)
	if err != nil {
		t.Fatalf("deriving the sender address failed: %v", err)
	}

	tx := paramSetTransaction(t, sender)

	encodedTransaction, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("encoding the transaction failed: %v", err)
	}

	signature := paramSetSignTransaction(t, privateKey, tx)

	rejected := []struct {
		name      string
		publicKey []byte
	}{
		{
			"the ML-DSA-44 public key",
			paramSetMaterialFromStandardLibrary(
				t,
				"ML-DSA-44",
				stdmldsa.MLDSA44(),
			).publicKey,
		},
		{
			"the ML-DSA-87 public key",
			paramSetMaterialFromStandardLibrary(
				t,
				"ML-DSA-87",
				stdmldsa.MLDSA87(),
			).publicKey,
		},
	}

	for _, tc := range rejected {
		t.Run(tc.name+" is rejected", func(t *testing.T) {
			encoded := make([]byte, 0, len(encodedTransaction)+len(tc.publicKey)+len(signature))
			encoded = append(encoded, encodedTransaction...)
			encoded = append(encoded, tc.publicKey...)
			encoded = append(encoded, signature...)

			var decoded transaction.SignedTransaction

			err := decoded.UnmarshalBinary(encoded)
			if err == nil {
				t.Fatal("the encoding was accepted")
			}

			if !errors.Is(err, transaction.ErrInvalidEncodingLength) {
				t.Fatalf(
					"the encoding failed with %v, want %v",
					err,
					transaction.ErrInvalidEncodingLength,
				)
			}
		})
	}
}

// TestCrossParameterSetMaterialFromIndependentImplementationRejected proves
// that the rejection of the wrapper does not depend on the implementation
// that produced the material.
//
// The public keys and the signatures of this test come from the independent
// implementation of Trail of Bits.
func TestCrossParameterSetMaterialFromIndependentImplementationRejected(t *testing.T) {
	mlDSA65 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-65", stdmldsa.MLDSA65())

	message := paramSetMessage()

	publicKey, err := mldsa.NewPublicKey(mlDSA65.publicKey)
	if err != nil {
		t.Fatalf("importing the ML-DSA-65 public key failed: %v", err)
	}

	for _, name := range []string{"ML-DSA-44", "ML-DSA-87"} {
		t.Run(name+" is rejected", func(t *testing.T) {
			material := paramSetMaterialFromTrailOfBits(t, name)

			key, err := mldsa.NewPublicKey(material.publicKey)
			if err == nil {
				t.Fatal("the public key was accepted")
			}

			if key != nil {
				t.Fatal("a public key was returned for the rejected encoding")
			}

			if !errors.Is(err, mldsa.ErrInvalidKey) {
				t.Fatalf(
					"the public key failed with %v, want %v",
					err,
					mldsa.ErrInvalidKey,
				)
			}

			signature := paramSetSignWithTrailOfBits(t, name, message)

			err = publicKey.Verify(message, signature, domain.Transaction)
			if err == nil {
				t.Fatal("the signature was accepted")
			}

			if !errors.Is(err, mldsa.ErrInvalidSignatureLength) {
				t.Fatalf(
					"the signature failed with %v, want %v",
					err,
					mldsa.ErrInvalidSignatureLength,
				)
			}
		})
	}
}

// TestCrossParameterSetSeedDerivationIsParameterSetSpecific proves that the
// seed of the private key does not carry the parameter set.
//
// The seed has the same length for every parameter set. The public key that
// the seed derives depends on the parameter set, so the same seed never
// yields the same key in two parameter sets.
func TestCrossParameterSetSeedDerivationIsParameterSetSpecific(t *testing.T) {
	mlDSA44 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-44", stdmldsa.MLDSA44())
	mlDSA65 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-65", stdmldsa.MLDSA65())
	mlDSA87 := paramSetMaterialFromStandardLibrary(t, "ML-DSA-87", stdmldsa.MLDSA87())

	privateKey, err := mldsa.NewPrivateKeyFromSeed(paramSetSeed())
	if err != nil {
		t.Fatalf("deriving the private key from the fixed seed failed: %v", err)
	}

	derived := privateKey.PublicKey().Bytes()

	if !bytes.Equal(derived, mlDSA65.publicKey) {
		t.Error("the wrapper does not derive the ML-DSA-65 public key of the standard library")
	}

	if bytes.Equal(derived, mlDSA44.publicKey) {
		t.Error("the wrapper derives the public key of ML-DSA-44")
	}

	if bytes.Equal(derived, mlDSA87.publicKey) {
		t.Error("the wrapper derives the public key of ML-DSA-87")
	}

	if bytes.Equal(mlDSA44.publicKey, mlDSA87.publicKey) {
		t.Error("ML-DSA-44 and ML-DSA-87 derive the same public key from the same seed")
	}
}

// mustSigningPreimage returns the signing preimage of a transaction.
func mustSigningPreimage(
	t *testing.T,
	tx transaction.Transaction,
) []byte {
	t.Helper()

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("building the signing preimage failed: %v", err)
	}

	return preimage
}
