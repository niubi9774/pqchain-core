package mldsa

import (
	"errors"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
)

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
