package keystore

import (
	"bytes"
	"errors"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
)

func makeOpenTestFile(
	t *testing.T,
	purpose Purpose,
) (*File, []byte, []byte) {
	t.Helper()

	seed := bytes.Repeat([]byte{0x37}, SeedSize)
	passphrase := []byte("PQChain Open test passphrase")

	randomBytes := bytes.Repeat(
		[]byte{0xA5},
		SaltSize+NonceSize+IDSize,
	)

	file, err := Create(
		purpose,
		seed,
		passphrase,
		bytes.NewReader(randomBytes),
	)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	return file, seed, passphrase
}

func TestOpenRoundTripForEveryPurpose(t *testing.T) {
	tests := []struct {
		purpose Purpose
		domain  domain.Domain
	}{
		{PurposeTransaction, domain.Transaction},
		{PurposeContract, domain.Contract},
		{PurposeConsensus, domain.Consensus},
		{PurposeKeyRotation, domain.KeyRotate},
	}

	message := []byte("PQChain keystore Open round trip")

	for _, tt := range tests {
		t.Run(string(tt.purpose), func(t *testing.T) {
			file, _, passphrase := makeOpenTestFile(t, tt.purpose)

			key, err := Open(file, passphrase)
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			defer key.Destroy()

			if got := key.Purpose(); got != tt.purpose {
				t.Fatalf("Purpose = %q, want %q", got, tt.purpose)
			}

			if !bytes.Equal(key.PublicKey(), file.Key.PublicKey) {
				t.Fatal("restored public key does not match keystore public key")
			}

			signature, err := key.Sign(message, tt.domain)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}

			if err := key.Verify(message, signature, tt.domain); err != nil {
				t.Fatalf("Verify failed: %v", err)
			}
		})
	}
}

func TestOpenRejectsWrongPassphrase(t *testing.T) {
	file, _, _ := makeOpenTestFile(t, PurposeTransaction)

	key, err := Open(file, []byte("incorrect passphrase"))
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for an incorrect passphrase")
	}

	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed, got %v", err)
	}
}

func TestOpenRejectsModifiedCiphertext(t *testing.T) {
	file, _, passphrase := makeOpenTestFile(t, PurposeTransaction)

	file.Key.EncryptedSeed[0] ^= 0x01

	key, err := Open(file, passphrase)
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for modified ciphertext")
	}

	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed, got %v", err)
	}
}

func TestOpenRejectsModifiedAuthenticatedMetadata(t *testing.T) {
	file, _, passphrase := makeOpenTestFile(t, PurposeTransaction)

	// This is a valid purpose, but it differs from the purpose used
	// when the original ciphertext was authenticated.
	file.Key.Purpose = PurposeContract

	key, err := Open(file, passphrase)
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for modified authenticated metadata")
	}

	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed, got %v", err)
	}
}

func TestOpenRejectsInvalidFileBeforeDecryption(t *testing.T) {
	file, _, passphrase := makeOpenTestFile(t, PurposeTransaction)

	file.KDF.MemoryKiB++

	key, err := Open(file, passphrase)
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for invalid KDF parameters")
	}

	if !errors.Is(err, ErrInvalidKDFParams) {
		t.Fatalf("expected ErrInvalidKDFParams, got %v", err)
	}
}

func TestOpenRejectsNilFile(t *testing.T) {
	key, err := Open(nil, []byte("passphrase"))
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for a nil File")
	}

	if !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat, got %v", err)
	}
}

func TestOpenRejectsEmptyPassphrase(t *testing.T) {
	file, _, _ := makeOpenTestFile(t, PurposeTransaction)

	key, err := Open(file, nil)
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for an empty passphrase")
	}

	if !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase, got %v", err)
	}
}

func TestOpenRejectsOversizedPassphrase(t *testing.T) {
	file, _, _ := makeOpenTestFile(t, PurposeTransaction)

	passphrase := make([]byte, MaxPassphraseLen+1)

	key, err := Open(file, passphrase)
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for an oversized passphrase")
	}

	if !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase, got %v", err)
	}
}

func TestOpenDoesNotModifyInputs(t *testing.T) {
	file, _, passphrase := makeOpenTestFile(t, PurposeTransaction)

	originalPassphrase := bytes.Clone(passphrase)
	originalID := bytes.Clone(file.ID)
	originalSalt := bytes.Clone(file.KDF.Salt)
	originalNonce := bytes.Clone(file.Cipher.Nonce)
	originalPublicKey := bytes.Clone(file.Key.PublicKey)
	originalCiphertext := bytes.Clone(file.Key.EncryptedSeed)

	key, err := Open(file, passphrase)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer key.Destroy()

	if !bytes.Equal(passphrase, originalPassphrase) {
		t.Fatal("Open modified the caller's passphrase")
	}
	if !bytes.Equal(file.ID, originalID) {
		t.Fatal("Open modified the file ID")
	}
	if !bytes.Equal(file.KDF.Salt, originalSalt) {
		t.Fatal("Open modified the KDF salt")
	}
	if !bytes.Equal(file.Cipher.Nonce, originalNonce) {
		t.Fatal("Open modified the cipher nonce")
	}
	if !bytes.Equal(file.Key.PublicKey, originalPublicKey) {
		t.Fatal("Open modified the public key")
	}
	if !bytes.Equal(file.Key.EncryptedSeed, originalCiphertext) {
		t.Fatal("Open modified the encrypted seed")
	}
}

func TestOpenRestoredKeyRejectsWrongPurpose(t *testing.T) {
	file, _, passphrase := makeOpenTestFile(t, PurposeTransaction)

	key, err := Open(file, passphrase)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer key.Destroy()

	signature, err := key.Sign([]byte("message"), domain.Consensus)
	if signature != nil {
		t.Fatal("restored Key signed for an unauthorized domain")
	}
	if !errors.Is(err, ErrPurposeMismatch) {
		t.Fatalf("expected ErrPurposeMismatch, got %v", err)
	}
}

func TestOpenRestoredKeyDestroy(t *testing.T) {
	file, _, passphrase := makeOpenTestFile(t, PurposeTransaction)

	key, err := Open(file, passphrase)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	key.Destroy()

	if key.PublicKey() != nil {
		t.Fatal("PublicKey is not nil after Destroy")
	}

	if _, err := key.Sign([]byte("message"), domain.Transaction); !errors.Is(err, ErrKeyDestroyed) {
		t.Fatalf("expected ErrKeyDestroyed, got %v", err)
	}
}

func TestOpenRestoredKeyHasValidMLDSAPublicKey(t *testing.T) {
	file, _, passphrase := makeOpenTestFile(t, PurposeTransaction)

	key, err := Open(file, passphrase)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer key.Destroy()

	publicKey, err := mldsa.NewPublicKey(key.PublicKey())
	if err != nil {
		t.Fatalf("restored public key is invalid: %v", err)
	}

	message := []byte("public key verification")
	signature, err := key.Sign(message, domain.Transaction)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	if err := publicKey.Verify(message, signature, domain.Transaction); err != nil {
		t.Fatalf("independent public key verification failed: %v", err)
	}
}
