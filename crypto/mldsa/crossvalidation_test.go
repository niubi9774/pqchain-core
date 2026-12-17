//go:build !fips140v1.0

// This file cross-validates the ML-DSA-65 implementation of the Go standard
// library against the independent implementation of Trail of Bits.
//
// Both implementations are exercised directly and separately. The signing
// calls are never routed through a shared helper, so that a test can never
// prove its own consistency by signing and verifying with the same code.
//
// Each direction of the cross validation also crosses the public key
// decoder. A public key of one implementation is imported into the public
// key type of the other implementation, so that the test proves that the
// two implementations accept the same public key encoding.
//
// The test is a read-only audit of the two implementations. It does not
// exercise the wrapper of this package, because the wrapper hides the
// randomness source and offers no way to export a private key seed.
//
// The key seed, the message and the signature context are fixed. Every test
// that signs deterministically has a fixed input and a repeatable result.
//
// The randomised signature test is the single exception. It calls the
// randomised signing interface of each implementation and lets the
// implementation supply its own randomness. That test checks that a
// randomised signature of one implementation verifies with the other
// implementation. It never compares the bytes of the two randomised
// signatures, because the two implementations draw their randomness from
// different sources. The signatures are not expected to be byte-identical,
// and this test does not compare their bytes.
//
// The build constraint excludes this file from the FIPS 140-3 v1.0.0 build
// of the standard library. In that build the standard library replaces the
// ML-DSA-65 implementation with a stub whose signing methods panic, so the
// deterministic signing tests of this file cannot run there.
package mldsa_test

import (
	"bytes"
	stdmldsa "crypto/mldsa"
	"encoding/hex"
	"testing"

	"github.com/trailofbits/ml-dsa/mldsa65"
	tobopts "github.com/trailofbits/ml-dsa/options"

	"github.com/pqchain/pqchain/crypto/transaction"
)

// The fixed parameters of the cross validation.
const (
	// crossSeedHex is the fixed 32 byte ML-DSA-65 seed. It holds the bytes
	// 0x01 through 0x20.
	crossSeedHex = "0102030405060708090a0b0c0d0e0f" +
		"101112131415161718191a1b1c1d1e1f20"

	// crossSeedSize is the size of the ML-DSA-65 private key seed.
	crossSeedSize = 32

	// crossPublicKeySize is the size of an ML-DSA-65 public key.
	crossPublicKeySize = 1952

	// crossSignatureSize is the size of an ML-DSA-65 signature.
	crossSignatureSize = 3309

	// crossRandomSize is the size of the random value of a signature.
	crossRandomSize = 32

	// crossContext is the PQChain signature context of a transaction.
	crossContext = "PQCHAIN-TX-V1"

	// crossWrongContext is a context of another PQChain purpose. A
	// signature made under crossContext must not verify under it.
	crossWrongContext = "PQCHAIN-CONTRACT-V1"

	// crossMessageText is the fixed message of the cross validation.
	crossMessageText = "PQChain S5-K-3A ML-DSA-65 cross validation message"

	// crossPreimagePrefix is the domain separation prefix of the PQChain
	// V1 transaction signing preimage.
	crossPreimagePrefix = "PQCHAIN-TX-SIGN-V1\x00"

	// crossPreimagePrefixSize is the size of the domain separation prefix
	// of the PQChain V1 transaction signing preimage.
	crossPreimagePrefixSize = 19

	// crossChainID is the chain identifier of the transaction of the cross
	// validation. Its length makes the canonical encoding of the
	// transaction 113 bytes long.
	crossChainID = "pqchain-mainnet"

	// crossTransactionSize is the size of the canonical encoding of the
	// transaction of the cross validation.
	crossTransactionSize = 113

	// crossPreimageSize is the size of the signing preimage of the
	// transaction of the cross validation.
	crossPreimageSize = 132
)

// crossPublicKeyBytes is the interface of the public key encoding of the
// Trail of Bits implementation.
//
// The implementation of Trail of Bits returns a type of its own internal
// package from Public. The internal package cannot be imported, so the
// encoding is read through this interface instead.
type crossPublicKeyBytes interface {
	Bytes() []byte
}

// crossZeroReader is the randomness source of the deterministic signature of
// the Trail of Bits implementation.
//
// The implementation of Trail of Bits reads the 32 random bytes of a
// signature with a single call of Read and rejects a short read. The reader
// therefore records its calls, so that a test can prove that the
// implementation received the whole randomness in one call.
type crossZeroReader struct {
	calls int
	sizes []int
}

// Read fills the buffer with zeros and reports the whole buffer as read.
func (r *crossZeroReader) Read(p []byte) (int, error) {
	r.calls++
	r.sizes = append(r.sizes, len(p))

	for i := range p {
		p[i] = 0
	}

	return len(p), nil
}

// crossSeed returns the fixed seed of the cross validation.
func crossSeed(t *testing.T) []byte {
	t.Helper()

	seed, err := hex.DecodeString(crossSeedHex)
	if err != nil {
		t.Fatalf("decode the fixed seed: %v", err)
	}

	if len(seed) != crossSeedSize {
		t.Fatalf(
			"the fixed seed holds %d bytes, want %d bytes",
			len(seed),
			crossSeedSize,
		)
	}

	return seed
}

// crossGoPrivateKey returns the private key of the Go standard library for
// the fixed seed.
func crossGoPrivateKey(t *testing.T, seed []byte) *stdmldsa.PrivateKey {
	t.Helper()

	key, err := stdmldsa.NewPrivateKey(stdmldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatalf("derive the private key of the standard library: %v", err)
	}

	return key
}

// crossTobPrivateKey returns the private key of the Trail of Bits
// implementation for the fixed seed.
func crossTobPrivateKey(t *testing.T, seed []byte) *mldsa65.PrivateKey {
	t.Helper()

	key, err := mldsa65.PrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("derive the private key of Trail of Bits: %v", err)
	}

	return key
}

// crossTobPublicKeyBytes returns the public key encoding that the Trail of
// Bits implementation derives from its own private key.
func crossTobPublicKeyBytes(t *testing.T, key *mldsa65.PrivateKey) []byte {
	t.Helper()

	provider, ok := key.Public().(crossPublicKeyBytes)
	if !ok {
		t.Fatalf(
			"the public key of Trail of Bits has the type %T",
			key.Public(),
		)
	}

	return provider.Bytes()
}

// crossTobPublicKey imports a public key encoding into the public key type
// of the Trail of Bits implementation.
func crossTobPublicKey(t *testing.T, encoded []byte) *mldsa65.PublicKey {
	t.Helper()

	key, err := mldsa65.PublicKeyFromBytes(encoded)
	if err != nil {
		t.Fatalf("import the public key into Trail of Bits: %v", err)
	}

	return key
}

// crossGoPublicKey imports a public key encoding into the public key type of
// the Go standard library.
func crossGoPublicKey(t *testing.T, encoded []byte) *stdmldsa.PublicKey {
	t.Helper()

	key, err := stdmldsa.NewPublicKey(stdmldsa.MLDSA65(), encoded)
	if err != nil {
		t.Fatalf("import the public key into the standard library: %v", err)
	}

	return key
}

// crossMessage returns a fresh copy of the fixed message.
func crossMessage() []byte {
	return []byte(crossMessageText)
}

// TestCrossValidationPublicKeyFromFixedSeed proves that both
// implementations derive the same public key from the same seed.
func TestCrossValidationPublicKeyFromFixedSeed(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobKey := crossTobPrivateKey(t, seed)

	goPublic := goKey.PublicKey().Bytes()
	tobPublic := crossTobPublicKeyBytes(t, tobKey)

	if len(goPublic) != crossPublicKeySize {
		t.Fatalf(
			"the public key of the standard library holds %d bytes, want %d bytes",
			len(goPublic),
			crossPublicKeySize,
		)
	}

	if len(tobPublic) != crossPublicKeySize {
		t.Fatalf(
			"the public key of Trail of Bits holds %d bytes, want %d bytes",
			len(tobPublic),
			crossPublicKeySize,
		)
	}

	if !bytes.Equal(goPublic, tobPublic) {
		t.Fatal(
			"the public keys of the standard library and of Trail of Bits differ",
		)
	}

	if isAllZero(goPublic) {
		t.Fatal("the public key of the standard library is all zero")
	}

	if isAllZero(tobPublic) {
		t.Fatal("the public key of Trail of Bits is all zero")
	}
}

// TestCrossValidationSeedReadBack proves that both implementations keep the
// seed of a private key and return it unchanged.
//
// The 32 byte value is the private key seed of FIPS 204. It is not the
// expanded private key.
func TestCrossValidationSeedReadBack(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobKey := crossTobPrivateKey(t, seed)

	goSeed := goKey.Bytes()

	if len(goSeed) != crossSeedSize {
		t.Fatalf(
			"the seed of the standard library holds %d bytes, want %d bytes",
			len(goSeed),
			crossSeedSize,
		)
	}

	tobSeed, err := tobKey.Seed()
	if err != nil {
		t.Fatalf("read the seed of Trail of Bits: %v", err)
	}

	if len(tobSeed) != crossSeedSize {
		t.Fatalf(
			"the seed of Trail of Bits holds %d bytes, want %d bytes",
			len(tobSeed),
			crossSeedSize,
		)
	}

	if !bytes.Equal(goSeed, seed) {
		t.Fatal("the seed of the standard library differs from the input seed")
	}

	if !bytes.Equal(tobSeed, seed) {
		t.Fatal("the seed of Trail of Bits differs from the input seed")
	}

	if !bytes.Equal(goSeed, tobSeed) {
		t.Fatal(
			"the seeds of the standard library and of Trail of Bits differ",
		)
	}
}

// TestCrossValidationStandardLibrarySignatureVerifiesWithTrailOfBits proves
// that the Trail of Bits implementation accepts a signature of the standard
// library.
//
// The public key of the standard library is imported into the public key
// type of Trail of Bits, so the test crosses the public key decoder too.
func TestCrossValidationStandardLibrarySignatureVerifiesWithTrailOfBits(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobPublic := crossTobPublicKey(t, goKey.PublicKey().Bytes())

	signature, err := goKey.SignDeterministic(
		crossMessage(),
		&stdmldsa.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with the standard library: %v", err)
	}

	if len(signature) != crossSignatureSize {
		t.Fatalf(
			"the signature holds %d bytes, want %d bytes",
			len(signature),
			crossSignatureSize,
		)
	}

	if !tobPublic.VerifyWithOptions(
		crossMessage(),
		signature,
		&tobopts.Options{Context: crossContext},
	) {
		t.Fatal(
			"Trail of Bits rejected the signature of the standard library",
		)
	}
}

// TestCrossValidationTrailOfBitsSignatureVerifiesWithStandardLibrary proves
// that the standard library accepts a signature of the Trail of Bits
// implementation.
//
// The public key of Trail of Bits is imported into the public key type of
// the standard library, so the test crosses the public key decoder too.
func TestCrossValidationTrailOfBitsSignatureVerifiesWithStandardLibrary(t *testing.T) {
	seed := crossSeed(t)

	goPublic := crossGoPublicKey(t, crossTobPublicKeyBytes(t, crossTobPrivateKey(t, seed)))

	tobKey := crossTobPrivateKey(t, seed)

	reader := &crossZeroReader{}

	signature, err := tobKey.Sign(
		reader,
		crossMessage(),
		&tobopts.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with Trail of Bits: %v", err)
	}

	if len(signature) != crossSignatureSize {
		t.Fatalf(
			"the signature holds %d bytes, want %d bytes",
			len(signature),
			crossSignatureSize,
		)
	}

	if reader.calls != 1 {
		t.Fatalf(
			"Trail of Bits read the randomness %d times, want exactly one read",
			reader.calls,
		)
	}

	if reader.sizes[0] != crossRandomSize {
		t.Fatalf(
			"Trail of Bits read %d random bytes, want %d random bytes",
			reader.sizes[0],
			crossRandomSize,
		)
	}

	if err := stdmldsa.Verify(
		goPublic,
		crossMessage(),
		signature,
		&stdmldsa.Options{Context: crossContext},
	); err != nil {
		t.Fatalf(
			"the standard library rejected the signature of Trail of Bits: %v",
			err,
		)
	}
}

// TestCrossValidationDeterministicSignaturesAreIdentical proves that both
// implementations produce the same signature for the same seed, message and
// context.
//
// The random value of a deterministic signature of the standard library is
// 32 zero bytes. The random value of a deterministic signature of Trail of
// Bits is read from the caller. The reader of the test returns 32 zero
// bytes, so both implementations sign with the same random value.
func TestCrossValidationDeterministicSignaturesAreIdentical(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobKey := crossTobPrivateKey(t, seed)

	goSignature, err := goKey.SignDeterministic(
		crossMessage(),
		&stdmldsa.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with the standard library: %v", err)
	}

	tobSignature, err := tobKey.Sign(
		&crossZeroReader{},
		crossMessage(),
		&tobopts.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with Trail of Bits: %v", err)
	}

	if len(goSignature) != crossSignatureSize {
		t.Fatalf(
			"the signature of the standard library holds %d bytes, want %d bytes",
			len(goSignature),
			crossSignatureSize,
		)
	}

	if len(tobSignature) != crossSignatureSize {
		t.Fatalf(
			"the signature of Trail of Bits holds %d bytes, want %d bytes",
			len(tobSignature),
			crossSignatureSize,
		)
	}

	if !bytes.Equal(goSignature, tobSignature) {
		t.Fatal(
			"the deterministic signatures of the standard library and of " +
				"Trail of Bits differ",
		)
	}
}

// TestCrossValidationRejectsWrongContext proves that both implementations
// refuse a signature made under another context.
func TestCrossValidationRejectsWrongContext(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobKey := crossTobPrivateKey(t, seed)
	tobPublicBytes := crossTobPublicKeyBytes(t, tobKey)

	goSignature, err := goKey.SignDeterministic(
		crossMessage(),
		&stdmldsa.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with the standard library: %v", err)
	}

	tobSignature, err := tobKey.Sign(
		&crossZeroReader{},
		crossMessage(),
		&tobopts.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with Trail of Bits: %v", err)
	}

	if crossTobPublicKey(t, goKey.PublicKey().Bytes()).VerifyWithOptions(
		crossMessage(),
		goSignature,
		&tobopts.Options{Context: crossWrongContext},
	) {
		t.Fatal(
			"Trail of Bits accepted the signature of the standard library " +
				"under the wrong context",
		)
	}

	if err := stdmldsa.Verify(
		crossGoPublicKey(t, tobPublicBytes),
		crossMessage(),
		tobSignature,
		&stdmldsa.Options{Context: crossWrongContext},
	); err == nil {
		t.Fatal(
			"the standard library accepted the signature of Trail of Bits " +
				"under the wrong context",
		)
	}
}

// TestCrossValidationRejectsWrongMessage proves that both implementations
// refuse a signature made over another message.
func TestCrossValidationRejectsWrongMessage(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobKey := crossTobPrivateKey(t, seed)
	tobPublicBytes := crossTobPublicKeyBytes(t, tobKey)

	goSignature, err := goKey.SignDeterministic(
		crossMessage(),
		&stdmldsa.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with the standard library: %v", err)
	}

	tobSignature, err := tobKey.Sign(
		&crossZeroReader{},
		crossMessage(),
		&tobopts.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with Trail of Bits: %v", err)
	}

	wrongMessage := crossMessage()
	wrongMessage[0] ^= 0x01

	if crossTobPublicKey(t, goKey.PublicKey().Bytes()).VerifyWithOptions(
		wrongMessage,
		goSignature,
		&tobopts.Options{Context: crossContext},
	) {
		t.Fatal(
			"Trail of Bits accepted the signature of the standard library " +
				"over the wrong message",
		)
	}

	if err := stdmldsa.Verify(
		crossGoPublicKey(t, tobPublicBytes),
		wrongMessage,
		tobSignature,
		&stdmldsa.Options{Context: crossContext},
	); err == nil {
		t.Fatal(
			"the standard library accepted the signature of Trail of Bits " +
				"over the wrong message",
		)
	}
}

// TestCrossValidationRejectsTamperedSignature proves that both
// implementations refuse a signature whose bytes were changed.
//
// The tampered signature is a copy. The original signature is not modified.
func TestCrossValidationRejectsTamperedSignature(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobKey := crossTobPrivateKey(t, seed)
	tobPublicBytes := crossTobPublicKeyBytes(t, tobKey)

	goSignature, err := goKey.SignDeterministic(
		crossMessage(),
		&stdmldsa.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with the standard library: %v", err)
	}

	tobSignature, err := tobKey.Sign(
		&crossZeroReader{},
		crossMessage(),
		&tobopts.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with Trail of Bits: %v", err)
	}

	tamperedGoSignature := append([]byte(nil), goSignature...)
	tamperedGoSignature[0] ^= 0x01

	if crossTobPublicKey(t, goKey.PublicKey().Bytes()).VerifyWithOptions(
		crossMessage(),
		tamperedGoSignature,
		&tobopts.Options{Context: crossContext},
	) {
		t.Fatal(
			"Trail of Bits accepted the tampered signature of the standard " +
				"library",
		)
	}

	tamperedTobSignature := append([]byte(nil), tobSignature...)
	tamperedTobSignature[0] ^= 0x01

	if err := stdmldsa.Verify(
		crossGoPublicKey(t, tobPublicBytes),
		crossMessage(),
		tamperedTobSignature,
		&stdmldsa.Options{Context: crossContext},
	); err == nil {
		t.Fatal(
			"the standard library accepted the tampered signature of Trail " +
				"of Bits",
		)
	}
}

// TestCrossValidationRandomisedSignaturesVerifyAcrossImplementations proves
// that a randomised signature of one implementation verifies with the other
// implementation.
//
// The two randomised signatures are never compared byte by byte. The
// randomness of the standard library comes from its own generator and the
// randomness of Trail of Bits comes from its reader, so the two signatures
// are not expected to be byte-identical.
func TestCrossValidationRandomisedSignaturesVerifyAcrossImplementations(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobKey := crossTobPrivateKey(t, seed)
	tobPublicBytes := crossTobPublicKeyBytes(t, tobKey)

	goSignature, err := goKey.Sign(
		nil,
		crossMessage(),
		&stdmldsa.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with the standard library: %v", err)
	}

	if len(goSignature) != crossSignatureSize {
		t.Fatalf(
			"the randomised signature of the standard library holds %d bytes, "+
				"want %d bytes",
			len(goSignature),
			crossSignatureSize,
		)
	}

	if !crossTobPublicKey(t, goKey.PublicKey().Bytes()).VerifyWithOptions(
		crossMessage(),
		goSignature,
		&tobopts.Options{Context: crossContext},
	) {
		t.Fatal(
			"Trail of Bits rejected the randomised signature of the standard " +
				"library",
		)
	}

	tobSignature, err := tobKey.Sign(
		nil,
		crossMessage(),
		&tobopts.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with Trail of Bits: %v", err)
	}

	if len(tobSignature) != crossSignatureSize {
		t.Fatalf(
			"the randomised signature of Trail of Bits holds %d bytes, want "+
				"%d bytes",
			len(tobSignature),
			crossSignatureSize,
		)
	}

	if err := stdmldsa.Verify(
		crossGoPublicKey(t, tobPublicBytes),
		crossMessage(),
		tobSignature,
		&stdmldsa.Options{Context: crossContext},
	); err != nil {
		t.Fatalf(
			"the standard library rejected the randomised signature of Trail "+
				"of Bits: %v",
			err,
		)
	}
}

// TestCrossValidationPQChainSigningPreimage proves that both
// implementations sign the real PQChain V1 transaction signing preimage
// identically.
//
// The preimage is built by the public API of the transaction package. The
// test does not reimplement the encoding of the transaction.
func TestCrossValidationPQChainSigningPreimage(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobKey := crossTobPrivateKey(t, seed)

	goPublicBytes := goKey.PublicKey().Bytes()

	sender, err := transaction.AddressFromPublicKey(goPublicBytes)
	if err != nil {
		t.Fatalf("derive the sender address: %v", err)
	}

	recipient := transaction.Address{
		0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
		0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50,
		0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
		0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60,
	}

	tx := transaction.Transaction{
		Version:          transaction.TxFormatVersion,
		ChainID:          crossChainID,
		Sender:           sender,
		Recipient:        recipient,
		Nonce:            1,
		Amount:           1000,
		Fee:              10,
		ExpirationHeight: 100,
	}

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("encode the transaction: %v", err)
	}

	if len(encoded) != crossTransactionSize {
		t.Fatalf(
			"the canonical encoding holds %d bytes, want %d bytes",
			len(encoded),
			crossTransactionSize,
		)
	}

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("build the signing preimage: %v", err)
	}

	if len(preimage) != crossPreimageSize {
		t.Fatalf(
			"the signing preimage holds %d bytes, want %d bytes",
			len(preimage),
			crossPreimageSize,
		)
	}

	if !bytes.Equal(
		preimage[:crossPreimagePrefixSize],
		[]byte(crossPreimagePrefix),
	) {
		t.Fatalf(
			"the prefix of the signing preimage is %x, want %x",
			preimage[:crossPreimagePrefixSize],
			[]byte(crossPreimagePrefix),
		)
	}

	if !bytes.Equal(preimage[crossPreimagePrefixSize:], encoded) {
		t.Fatal(
			"the signing preimage does not hold the canonical encoding of the " +
				"transaction",
		)
	}

	goSignature, err := goKey.SignDeterministic(
		preimage,
		&stdmldsa.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign the preimage with the standard library: %v", err)
	}

	tobSignature, err := tobKey.Sign(
		&crossZeroReader{},
		preimage,
		&tobopts.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign the preimage with Trail of Bits: %v", err)
	}

	if !bytes.Equal(goSignature, tobSignature) {
		t.Fatal(
			"the signatures of the standard library and of Trail of Bits over " +
				"the PQChain signing preimage differ",
		)
	}

	if !crossTobPublicKey(t, goPublicBytes).VerifyWithOptions(
		preimage,
		goSignature,
		&tobopts.Options{Context: crossContext},
	) {
		t.Fatal(
			"Trail of Bits rejected the signature of the standard library over " +
				"the PQChain signing preimage",
		)
	}

	if err := stdmldsa.Verify(
		crossGoPublicKey(t, goPublicBytes),
		preimage,
		tobSignature,
		&stdmldsa.Options{Context: crossContext},
	); err != nil {
		t.Fatalf(
			"the standard library rejected the signature of Trail of Bits over "+
				"the PQChain signing preimage: %v",
			err,
		)
	}
}

// TestCrossValidationLengths proves the sizes of the values of the cross
// validation.
func TestCrossValidationLengths(t *testing.T) {
	seed := crossSeed(t)

	goKey := crossGoPrivateKey(t, seed)
	tobKey := crossTobPrivateKey(t, seed)

	if len(seed) != crossSeedSize {
		t.Fatalf(
			"the seed holds %d bytes, want %d bytes",
			len(seed),
			crossSeedSize,
		)
	}

	if len(goKey.Bytes()) != crossSeedSize {
		t.Fatalf(
			"the seed of the standard library holds %d bytes, want %d bytes",
			len(goKey.Bytes()),
			crossSeedSize,
		)
	}

	goPublic := goKey.PublicKey().Bytes()

	if len(goPublic) != crossPublicKeySize {
		t.Fatalf(
			"the public key of the standard library holds %d bytes, want %d bytes",
			len(goPublic),
			crossPublicKeySize,
		)
	}

	tobPublic := crossTobPublicKeyBytes(t, tobKey)

	if len(tobPublic) != crossPublicKeySize {
		t.Fatalf(
			"the public key of Trail of Bits holds %d bytes, want %d bytes",
			len(tobPublic),
			crossPublicKeySize,
		)
	}

	if len(crossTobPublicKey(t, goPublic).Bytes()) != crossPublicKeySize {
		t.Fatalf(
			"the public key imported into Trail of Bits holds %d bytes, "+
				"want %d bytes",
			len(crossTobPublicKey(t, goPublic).Bytes()),
			crossPublicKeySize,
		)
	}

	if len(crossGoPublicKey(t, tobPublic).Bytes()) != crossPublicKeySize {
		t.Fatalf(
			"the public key imported into the standard library holds %d "+
				"bytes, want %d bytes",
			len(crossGoPublicKey(t, tobPublic).Bytes()),
			crossPublicKeySize,
		)
	}

	signature, err := goKey.SignDeterministic(
		crossMessage(),
		&stdmldsa.Options{Context: crossContext},
	)
	if err != nil {
		t.Fatalf("sign with the standard library: %v", err)
	}

	if len(signature) != crossSignatureSize {
		t.Fatalf(
			"the signature holds %d bytes, want %d bytes",
			len(signature),
			crossSignatureSize,
		)
	}
}

// isAllZero reports whether every byte of the buffer is zero.
func isAllZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}

	return true
}
