package mldsa

import (
	"bytes"
	stdmldsa "crypto/mldsa"
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
)

func TestVerifyRejectsInvalidSignatureLength(t *testing.T) {
	privateKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	publicKey := privateKey.PublicKey()
	if publicKey == nil {
		t.Fatal("public key is nil")
	}

	message := []byte("PQChain signature length test")

	signature, err := privateKey.Sign(message, domain.Transaction)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		signature []byte
		wantLen   int
	}{
		{
			name:      "empty",
			signature: nil,
			wantLen:   0,
		},
		{
			name:      "too short",
			signature: signature[:SignatureSize-1],
			wantLen:   SignatureSize - 1,
		},
		{
			name: "too long",
			signature: append(
				append([]byte(nil), signature...),
				0x00,
			),
			wantLen: SignatureSize + 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := publicKey.Verify(
				message,
				tt.signature,
				domain.Transaction,
			)
			if err == nil {
				t.Fatalf(
					"signature of length %d was accepted",
					tt.wantLen,
				)
			}

			if !errors.Is(err, ErrInvalidSignatureLength) {
				t.Fatalf(
					"expected ErrInvalidSignatureLength, got %v",
					err,
				)
			}

			if errors.Is(err, ErrInvalidDomain) ||
				errors.Is(err, ErrInvalidKey) {
				t.Fatalf(
					"length error collided with another sentinel: %v",
					err,
				)
			}

			if !strings.Contains(
				err.Error(),
				strconv.Itoa(tt.wantLen),
			) {
				t.Fatalf(
					"error %q does not report length %d",
					err,
					tt.wantLen,
				)
			}
		})
	}
}

func TestVerifyErrorClassification(t *testing.T) {
	privateKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	publicKey := privateKey.PublicKey()
	if publicKey == nil {
		t.Fatal("public key is nil")
	}

	message := []byte("PQChain verification classification test")

	signature, err := privateKey.Sign(message, domain.Transaction)
	if err != nil {
		t.Fatal(err)
	}

	if err := publicKey.Verify(
		message,
		signature,
		domain.Transaction,
	); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}

	tampered := append([]byte(nil), message...)
	tampered[0] ^= 0xFF

	err = publicKey.Verify(tampered, signature, domain.Transaction)
	if err == nil {
		t.Fatal("tampered message accepted")
	}
	if errors.Is(err, ErrInvalidSignatureLength) {
		t.Fatalf(
			"tampered message misreported as length error: %v",
			err,
		)
	}

	err = publicKey.Verify(
		message,
		signature,
		domain.Domain("UNKNOWN"),
	)
	if !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("expected ErrInvalidDomain, got %v", err)
	}
	if errors.Is(err, ErrInvalidSignatureLength) {
		t.Fatalf(
			"invalid domain misreported as length error: %v",
			err,
		)
	}
}

func TestMLDSA65DomainSigning(t *testing.T) {
	privateKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	publicKey := privateKey.PublicKey()
	if publicKey == nil {
		t.Fatal("public key is nil")
	}

	if len(publicKey.Bytes()) != PublicKeySize {
		t.Fatal("unexpected public key size")
	}

	message := []byte("PQChain transaction test")

	signature, err := privateKey.Sign(
		message,
		domain.Transaction,
	)
	if err != nil {
		t.Fatal(err)
	}

	if len(signature) != SignatureSize {
		t.Fatal("unexpected signature size")
	}

	if err := publicKey.Verify(
		message,
		signature,
		domain.Transaction,
	); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}

	if err := publicKey.Verify(
		[]byte("tampered message"),
		signature,
		domain.Transaction,
	); err == nil {
		t.Fatal("tampered message accepted")
	}

	if err := publicKey.Verify(
		message,
		signature,
		domain.Consensus,
	); err == nil {
		t.Fatal("cross-domain signature accepted")
	}
}

func TestRejectUnknownDomain(t *testing.T) {
	privateKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	_, err = privateKey.Sign(
		[]byte("test"),
		domain.Domain("UNKNOWN"),
	)

	if !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("expected ErrInvalidDomain, got %v", err)
	}
}

func TestPublicKeyImportExport(t *testing.T) {
	privateKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	original := privateKey.PublicKey()
	restored, err := NewPublicKey(original.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	message := []byte("public key import test")
	signature, err := privateKey.Sign(message, domain.Transaction)
	if err != nil {
		t.Fatal(err)
	}

	if err := restored.Verify(
		message,
		signature,
		domain.Transaction,
	); err != nil {
		t.Fatalf("restored public key failed verification: %v", err)
	}
}

func TestNewPrivateKeyFromSeed(t *testing.T) {
	seed := make([]byte, stdmldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}

	privateKey, err := NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	if privateKey == nil {
		t.Fatal("private key is nil")
	}

	publicKey := privateKey.PublicKey()
	if publicKey == nil {
		t.Fatal("public key is nil")
	}

	encoded := publicKey.Bytes()
	if len(encoded) != PublicKeySize {
		t.Fatalf(
			"unexpected public key size: got %d, want %d",
			len(encoded),
			PublicKeySize,
		)
	}

	message := []byte("PQChain seed recovery test")

	signature, err := privateKey.Sign(message, domain.Transaction)
	if err != nil {
		t.Fatal(err)
	}

	if len(signature) != SignatureSize {
		t.Fatalf(
			"unexpected signature size: got %d, want %d",
			len(signature),
			SignatureSize,
		)
	}

	if err := publicKey.Verify(
		message,
		signature,
		domain.Transaction,
	); err != nil {
		t.Fatalf("recovered key failed verification: %v", err)
	}

	restored, err := NewPublicKey(encoded)
	if err != nil {
		t.Fatal(err)
	}

	if err := restored.Verify(
		message,
		signature,
		domain.Transaction,
	); err != nil {
		t.Fatalf("imported public key failed verification: %v", err)
	}
}

func TestNewPrivateKeyFromSeedRejectsInvalidLength(t *testing.T) {
	tests := []struct {
		name string
		size int
	}{
		{
			name: "empty",
			size: 0,
		},
		{
			name: "one byte short",
			size: stdmldsa.PrivateKeySize - 1,
		},
		{
			name: "one byte long",
			size: stdmldsa.PrivateKeySize + 1,
		},
		{
			name: "double",
			size: stdmldsa.PrivateKeySize * 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seed := make([]byte, tt.size)
			if _, err := rand.Read(seed); err != nil {
				t.Fatal(err)
			}

			privateKey, err := NewPrivateKeyFromSeed(seed)
			if err == nil {
				t.Fatalf(
					"seed of length %d was accepted",
					tt.size,
				)
			}

			if privateKey != nil {
				t.Fatal("private key was returned with an error")
			}

			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf(
					"expected ErrInvalidKey, got %v",
					err,
				)
			}

			if errors.Is(err, ErrInvalidDomain) ||
				errors.Is(err, ErrInvalidSignatureLength) {
				t.Fatalf(
					"seed length error collided with another sentinel: %v",
					err,
				)
			}
		})
	}
}

func TestNewPrivateKeyFromSeedDoesNotModifySeed(t *testing.T) {
	seed := make([]byte, stdmldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}

	original := bytes.Clone(seed)

	if _, err := NewPrivateKeyFromSeed(seed); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(seed, original) {
		t.Fatal("seed was modified by NewPrivateKeyFromSeed")
	}
}

func TestNewPrivateKeyFromSeedIsDeterministic(t *testing.T) {
	seed := make([]byte, stdmldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}

	first, err := NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	second, err := NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(first.PublicKey().Bytes(), second.PublicKey().Bytes()) {
		t.Fatal("the same seed produced different public keys")
	}
}
