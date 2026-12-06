package tests

import (
	"testing"

	mldsa65 "github.com/trailofbits/ml-dsa/mldsa65"
	"github.com/trailofbits/ml-dsa/options"
)

func TestMLDSA65Smoke(t *testing.T) {
	pub, priv, err := mldsa65.GenerateKeyPair(nil)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}

	message := []byte("PQChain transaction test")

	txContext := &options.Options{
		Context: "PQCHAIN-TX-V1",
	}

	signature, err := priv.Sign(nil, message, txContext)
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}

	if len(pub.Bytes()) != 1952 {
		t.Fatalf("unexpected public key size: %d", len(pub.Bytes()))
	}

	if len(signature) != 3309 {
		t.Fatalf("unexpected signature size: %d", len(signature))
	}

	if !pub.VerifyWithOptions(message, signature, txContext) {
		t.Fatal("valid signature was rejected")
	}

	if pub.VerifyWithOptions(
		[]byte("tampered transaction"),
		signature,
		txContext,
	) {
		t.Fatal("tampered message was accepted")
	}

	tamperedSignature := append([]byte(nil), signature...)
	tamperedSignature[0] ^= 1

	if pub.VerifyWithOptions(message, tamperedSignature, txContext) {
		t.Fatal("tampered signature was accepted")
	}

	consensusContext := &options.Options{
		Context: "PQCHAIN-CONSENSUS-V1",
	}

	if pub.VerifyWithOptions(message, signature, consensusContext) {
		t.Fatal("signature crossed domain boundaries")
	}

	longContext := &options.Options{
		Context: string(make([]byte, 256)),
	}

	if _, err := priv.Sign(nil, message, longContext); err == nil {
		t.Fatal("256-byte context was accepted")
	}
}
