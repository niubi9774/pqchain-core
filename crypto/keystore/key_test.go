package keystore

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
)

func makeTestKey(t *testing.T, purpose Purpose) *Key {
	t.Helper()

	seed := make([]byte, SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}

	sk, err := mldsa.NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeed failed: %v", err)
	}

	publicKey := sk.PublicKey().Bytes()

	key, err := newKey(sk, purpose, publicKey)
	if err != nil {
		t.Fatalf("newKey failed: %v", err)
	}

	t.Cleanup(key.Destroy)

	return key
}

func TestNewKeyRejectsNilPrivateKey(t *testing.T) {
	key, err := newKey(nil, PurposeTransaction, make([]byte, PublicKeySize))

	if key != nil {
		t.Fatal("newKey returned a Key for a nil private key")
	}

	if !errors.Is(err, mldsa.ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey, got %v", err)
	}
}

func TestNewKeyRejectsInvalidPurpose(t *testing.T) {
	sk, err := mldsa.NewPrivateKeyFromSeed(make([]byte, SeedSize))
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeed failed: %v", err)
	}

	key, err := newKey(sk, Purpose("invalid"), sk.PublicKey().Bytes())

	if key != nil {
		t.Fatal("newKey returned a Key for an invalid purpose")
	}

	if !errors.Is(err, ErrInvalidPurpose) {
		t.Fatalf("expected ErrInvalidPurpose, got %v", err)
	}
}

func TestNewKeyRejectsMismatchedPublicKey(t *testing.T) {
	seedA := bytes.Repeat([]byte{0x11}, SeedSize)
	seedB := bytes.Repeat([]byte{0x22}, SeedSize)

	skA, err := mldsa.NewPrivateKeyFromSeed(seedA)
	if err != nil {
		t.Fatalf("creating private key A failed: %v", err)
	}

	skB, err := mldsa.NewPrivateKeyFromSeed(seedB)
	if err != nil {
		t.Fatalf("creating private key B failed: %v", err)
	}

	key, err := newKey(
		skA,
		PurposeTransaction,
		skB.PublicKey().Bytes(),
	)

	if key != nil {
		t.Fatal("newKey accepted a mismatched public key")
	}

	if !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch, got %v", err)
	}
}

func TestNewKeyCopiesPublicKey(t *testing.T) {
	sk, err := mldsa.NewPrivateKeyFromSeed(make([]byte, SeedSize))
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeed failed: %v", err)
	}

	publicKey := sk.PublicKey().Bytes()

	key, err := newKey(sk, PurposeTransaction, publicKey)
	if err != nil {
		t.Fatalf("newKey failed: %v", err)
	}
	defer key.Destroy()

	publicKey[0] ^= 0xFF

	got := key.PublicKey()
	if got == nil {
		t.Fatal("PublicKey returned nil")
	}

	if bytes.Equal(got, publicKey) {
		t.Fatal("Key shares the caller's public key storage")
	}
}

func TestKeySignAndVerifyForEveryPurpose(t *testing.T) {
	tests := []struct {
		purpose Purpose
		domain  domain.Domain
	}{
		{PurposeTransaction, domain.Transaction},
		{PurposeContract, domain.Contract},
		{PurposeConsensus, domain.Consensus},
		{PurposeKeyRotation, domain.KeyRotate},
	}

	message := []byte("PQChain keystore key test")

	for _, tt := range tests {
		t.Run(string(tt.purpose), func(t *testing.T) {
			key := makeTestKey(t, tt.purpose)

			signature, err := key.Sign(message, tt.domain)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}

			if len(signature) != mldsa.SignatureSize {
				t.Fatalf(
					"signature size = %d, want %d",
					len(signature),
					mldsa.SignatureSize,
				)
			}

			if err := key.Verify(message, signature, tt.domain); err != nil {
				t.Fatalf("Verify failed: %v", err)
			}
		})
	}
}

func TestKeySignRejectsPurposeMismatch(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	signature, err := key.Sign(
		[]byte("message"),
		domain.Consensus,
	)

	if signature != nil {
		t.Fatal("Sign returned a signature for a mismatched domain")
	}

	if !errors.Is(err, ErrPurposeMismatch) {
		t.Fatalf("expected ErrPurposeMismatch, got %v", err)
	}
}

func TestKeyVerifyRejectsPurposeMismatch(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	err := key.Verify(
		[]byte("message"),
		make([]byte, mldsa.SignatureSize),
		domain.Consensus,
	)

	if !errors.Is(err, ErrPurposeMismatch) {
		t.Fatalf("expected ErrPurposeMismatch, got %v", err)
	}
}

func TestKeyRejectsInvalidDomain(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	invalidDomain := domain.Domain("INVALID-DOMAIN")

	signature, err := key.Sign([]byte("message"), invalidDomain)

	if signature != nil {
		t.Fatal("Sign returned a signature for an invalid domain")
	}

	if !errors.Is(err, mldsa.ErrInvalidDomain) {
		t.Fatalf("expected mldsa.ErrInvalidDomain, got %v", err)
	}

	err = key.Verify(
		[]byte("message"),
		make([]byte, mldsa.SignatureSize),
		invalidDomain,
	)

	if !errors.Is(err, mldsa.ErrInvalidDomain) {
		t.Fatalf("expected mldsa.ErrInvalidDomain, got %v", err)
	}
}

func TestKeyVerifyRejectsModifiedMessage(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	signature, err := key.Sign(
		[]byte("original message"),
		domain.Transaction,
	)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	err = key.Verify(
		[]byte("modified message"),
		signature,
		domain.Transaction,
	)
	if err == nil {
		t.Fatal("Verify accepted a modified message")
	}
}

func TestKeyVerifyRejectsInvalidSignatureLength(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	err := key.Verify(
		[]byte("message"),
		[]byte{0x01},
		domain.Transaction,
	)

	if !errors.Is(err, mldsa.ErrInvalidSignatureLength) {
		t.Fatalf(
			"expected ErrInvalidSignatureLength, got %v",
			err,
		)
	}
}

func TestKeyPublicKeyReturnsIndependentCopy(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	first := key.PublicKey()
	if len(first) != PublicKeySize {
		t.Fatalf("public key size = %d, want %d", len(first), PublicKeySize)
	}

	originalFirstByte := first[0]
	first[0] ^= 0xFF

	second := key.PublicKey()
	if second == nil {
		t.Fatal("second PublicKey call returned nil")
	}

	if second[0] != originalFirstByte {
		t.Fatal("modifying the returned public key changed internal state")
	}
}

func TestKeyPurposeRemainsAvailableAfterDestroy(t *testing.T) {
	key := makeTestKey(t, PurposeConsensus)

	key.Destroy()

	if got := key.Purpose(); got != PurposeConsensus {
		t.Fatalf("Purpose after Destroy = %q, want %q", got, PurposeConsensus)
	}
}

func TestKeyDestroyIsIdempotent(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	key.Destroy()
	key.Destroy()

	if got := key.PublicKey(); got != nil {
		t.Fatal("PublicKey is not nil after Destroy")
	}

	if _, err := key.Sign([]byte("message"), domain.Transaction); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("expected ErrKeyDestroyed, got %v", err)
	}
}

func TestKeyOperationsFailAfterDestroy(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	signature, err := key.Sign([]byte("message"), domain.Transaction)
	if err != nil {
		t.Fatalf("Sign before Destroy failed: %v", err)
	}

	key.Destroy()

	if _, err := key.Sign([]byte("message"), domain.Transaction); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("Sign after Destroy: expected ErrKeyDestroyed, got %v", err)
	}

	if err := key.Verify([]byte("message"), signature, domain.Transaction); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("Verify after Destroy: expected ErrKeyDestroyed, got %v", err)
	}

	if got := key.PublicKey(); got != nil {
		t.Fatal("PublicKey after Destroy is not nil")
	}
}

func TestKeyDestroyWaitsForReadLock(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	// Hold the read lock to simulate an operation already in progress.
	key.mu.RLock()

	destroyStarted := make(chan struct{})
	destroyDone := make(chan struct{})

	go func() {
		close(destroyStarted)
		key.Destroy()
		close(destroyDone)
	}()

	<-destroyStarted

	// Destroy must not complete while the read lock is still held.
	select {
	case <-destroyDone:
		key.mu.RUnlock()
		t.Fatal("Destroy returned while a read lock was held")
	case <-time.After(25 * time.Millisecond):
	}

	key.mu.RUnlock()

	select {
	case <-destroyDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Destroy did not complete after the read lock was released")
	}

	if _, err := key.Sign([]byte("message"), domain.Transaction); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("expected ErrKeyDestroyed after Destroy, got %v", err)
	}
}

func TestKeySupportsConcurrentSigning(t *testing.T) {
	key := makeTestKey(t, PurposeTransaction)

	const workers = 4
	const signaturesPerWorker = 2

	var wg sync.WaitGroup
	errs := make(chan error, workers*signaturesPerWorker)

	for worker := 0; worker < workers; worker++ {
		wg.Add(1)

		go func(worker int) {
			defer wg.Done()

			for i := 0; i < signaturesPerWorker; i++ {
				message := []byte{
					byte(worker),
					byte(i),
					0x50,
					0x51,
				}

				signature, err := key.Sign(message, domain.Transaction)
				if err != nil {
					errs <- err
					return
				}

				if err := key.Verify(message, signature, domain.Transaction); err != nil {
					errs <- err
					return
				}
			}
		}(worker)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent signing or verification failed: %v", err)
	}
}

func TestNilKeyOperationsDoNotPanic(t *testing.T) {
	var key *Key

	if _, err := key.Sign([]byte("message"), domain.Transaction); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("nil Key Sign: expected ErrKeyDestroyed, got %v", err)
	}

	if err := key.Verify(
		[]byte("message"),
		make([]byte, mldsa.SignatureSize),
		domain.Transaction,
	); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("nil Key Verify: expected ErrKeyDestroyed, got %v", err)
	}

	if got := key.PublicKey(); got != nil {
		t.Fatal("nil Key PublicKey is not nil")
	}

	if got := key.Purpose(); got != "" {
		t.Fatalf("nil Key Purpose = %q, want empty purpose", got)
	}

	key.Destroy()
}
