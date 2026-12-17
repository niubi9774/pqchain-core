//go:build !fips140v1.0

// This file ties the PQChain ML-DSA-65 size constants to the behaviour of
// the implementation.
//
// The checks need a working ML-DSA-65 implementation, so they are excluded
// from the build that replaces the standard library package with the stub
// of the FIPS 140-3 Go Cryptographic Module v1.0.0. That build offers no
// usable key material at all.
//
// The public key and the signature lengths are already checked against the
// constants by the tests of the package itself. This file only covers what
// those tests leave open.
//
// The checks use fixed inputs. They read no clock, no random source and no
// environment data.

package mldsa_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
)

// fixedSeed is the 32 byte seed that the material checks derive from.
var fixedSeed = []byte{
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
}

// TestSeedSizeIsTheAcceptedPrivateKeySeedLength proves that the seed size
// constant of the PQChain package is the length that the implementation
// accepts. The tests of the package itself pin that boundary to the
// standard library constant, so this check ties the two together.
func TestSeedSizeIsTheAcceptedPrivateKeySeedLength(t *testing.T) {
	if got, want := len(fixedSeed), mldsa.SeedSize; got != want {
		t.Fatalf(
			"the fixed seed is %d bytes long, the seed size constant is %d bytes",
			got,
			want,
		)
	}

	privateKey, err := mldsa.NewPrivateKeyFromSeed(fixedSeed)
	if err != nil {
		t.Fatalf("deriving the private key from the fixed seed failed: %v", err)
	}

	if privateKey == nil {
		t.Fatal("the derived private key is nil")
	}

	for _, size := range []int{mldsa.SeedSize - 1, mldsa.SeedSize + 1} {
		seed := make([]byte, size)
		copy(seed, fixedSeed)

		privateKey, err := mldsa.NewPrivateKeyFromSeed(seed)
		if err == nil {
			t.Fatalf("a seed of %d bytes was accepted", size)
		}

		if privateKey != nil {
			t.Fatalf("a private key was returned for a seed of %d bytes", size)
		}

		if !errors.Is(err, mldsa.ErrInvalidKey) {
			t.Fatalf(
				"a seed of %d bytes failed with %v, want %v",
				size,
				err,
				mldsa.ErrInvalidKey,
			)
		}
	}
}

// TestSignedTransactionEncodingEmbedsTheMLDSA65Sizes proves that the
// transaction layer encodes exactly one public key and exactly one
// signature of the authoritative ML-DSA-65 sizes.
func TestSignedTransactionEncodingEmbedsTheMLDSA65Sizes(t *testing.T) {
	privateKey, err := mldsa.NewPrivateKeyFromSeed(fixedSeed)
	if err != nil {
		t.Fatalf("deriving the private key from the fixed seed failed: %v", err)
	}

	publicKey := privateKey.PublicKey().Bytes()

	sender, err := transaction.AddressFromPublicKey(publicKey)
	if err != nil {
		t.Fatalf("deriving the sender address failed: %v", err)
	}

	var recipient transaction.Address
	for i := range recipient {
		recipient[i] = byte(0x40 + i)
	}

	tx := transaction.Transaction{
		Version:          transaction.TxFormatVersion,
		ChainID:          "pqchain-mainnet",
		Sender:           sender,
		Recipient:        recipient,
		Nonce:            7,
		Amount:           1000,
		Fee:              1,
		ExpirationHeight: 500,
	}

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("building the signing preimage failed: %v", err)
	}

	signature, err := privateKey.Sign(preimage, domain.Transaction)
	if err != nil {
		t.Fatalf("signing the transaction preimage failed: %v", err)
	}

	signed := transaction.SignedTransaction{Transaction: tx}
	copy(signed.PublicKey[:], publicKey)
	copy(signed.Signature[:], signature)

	encoded, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("encoding the signed transaction failed: %v", err)
	}

	transactionBytes, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("encoding the transaction failed: %v", err)
	}

	want := len(transactionBytes) + mldsa.PublicKeySize + mldsa.SignatureSize
	if got := len(encoded); got != want {
		t.Fatalf("the encoded signed transaction is %d bytes long, want %d bytes", got, want)
	}

	publicKeyOffset := len(transactionBytes)
	signatureOffset := publicKeyOffset + mldsa.PublicKeySize

	if !bytes.Equal(encoded[publicKeyOffset:signatureOffset], publicKey) {
		t.Error("the encoded public key does not match the derived public key")
	}

	if !bytes.Equal(encoded[signatureOffset:], signature) {
		t.Error("the encoded signature does not match the produced signature")
	}
}
