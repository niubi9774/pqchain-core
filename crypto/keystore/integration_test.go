package keystore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
)

func integrationPurposeCases() []struct {
	purpose Purpose
	domain  domain.Domain
} {
	return []struct {
		purpose Purpose
		domain  domain.Domain
	}{
		{PurposeTransaction, domain.Transaction},
		{PurposeContract, domain.Contract},
		{PurposeConsensus, domain.Consensus},
		{PurposeKeyRotation, domain.KeyRotate},
	}
}

func integrationCreateFile(
	t *testing.T,
	purpose Purpose,
) (*File, []byte, []byte) {
	t.Helper()

	seed := bytes.Repeat([]byte{0x63}, SeedSize)
	passphrase := []byte("PQChain integration test passphrase")

	file, err := Create(purpose, seed, passphrase, nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	return file, seed, passphrase
}

// TestIntegrationKeystoreLifecycle verifies the complete persistent
// keystore lifecycle for every supported purpose.
func TestIntegrationKeystoreLifecycle(t *testing.T) {
	message := []byte("PQChain complete keystore lifecycle")

	for _, tc := range integrationPurposeCases() {
		t.Run(string(tc.purpose), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "wallet.json")

			created, _, passphrase := integrationCreateFile(
				t,
				tc.purpose,
			)

			originalPublicKey := bytes.Clone(created.Key.PublicKey)

			if err := Save(path, created); err != nil {
				t.Fatalf("Save: %v", err)
			}

			loaded, err := Load(path)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			if !bytes.Equal(loaded.Key.PublicKey, originalPublicKey) {
				t.Fatal("loaded public key differs from created public key")
			}

			key, err := Open(loaded, passphrase)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}

			if got := key.Purpose(); got != tc.purpose {
				t.Fatalf("Purpose = %q, want %q", got, tc.purpose)
			}

			if !bytes.Equal(key.PublicKey(), originalPublicKey) {
				t.Fatal("restored public key differs from original public key")
			}

			signature, err := key.Sign(message, tc.domain)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}

			if err := key.Verify(message, signature, tc.domain); err != nil {
				t.Fatalf("Verify: %v", err)
			}

			if err := key.Verify(
				[]byte("modified message"),
				signature,
				tc.domain,
			); err == nil {
				t.Fatal("Verify accepted a modified message")
			}

			// A key must not authorize another purpose's domain.
			for _, other := range integrationPurposeCases() {
				if other.purpose == tc.purpose {
					continue
				}

				if _, err := key.Sign(message, other.domain); !errors.Is(
					err,
					ErrPurposeMismatch,
				) {
					t.Fatalf(
						"Sign with domain %q error = %v, want ErrPurposeMismatch",
						other.domain,
						err,
					)
				}
			}

			key.Destroy()

			if _, err := key.Sign(message, tc.domain); !errors.Is(
				err,
				ErrKeyDestroyed,
			) {
				t.Fatalf("Sign after Destroy error = %v, want ErrKeyDestroyed", err)
			}

			if err := key.Verify(message, signature, tc.domain); !errors.Is(
				err,
				ErrKeyDestroyed,
			) {
				t.Fatalf("Verify after Destroy error = %v, want ErrKeyDestroyed", err)
			}

			if got := key.PublicKey(); got != nil {
				t.Fatal("PublicKey after Destroy is not nil")
			}
		})
	}
}

// TestIntegrationConcurrentLoad verifies concurrent reads of one
// persisted keystore without modifying the underlying file.
func TestIntegrationConcurrentLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallet.json")

	file, _, _ := integrationCreateFile(t, PurposeTransaction)

	if err := Save(path, file); err != nil {
		t.Fatalf("Save: %v", err)
	}

	const workers = 8

	start := make(chan struct{})
	errs := make(chan error, workers)

	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			loaded, err := Load(path)
			if err != nil {
				errs <- err
				return
			}

			if !bytes.Equal(loaded.Key.PublicKey, file.Key.PublicKey) {
				errs <- fmt.Errorf("loaded public key mismatch")
				return
			}

			errs <- nil
		}()
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Errorf("concurrent Load: %v", err)
		}
	}
}

// TestIntegrationConcurrentSign verifies that a restored Key supports
// concurrent signing and verification.
func TestIntegrationConcurrentSign(t *testing.T) {
	file, _, passphrase := integrationCreateFile(t, PurposeTransaction)

	key, err := Open(file, passphrase)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer key.Destroy()

	const workers = 8

	errs := make(chan error, workers)

	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func(index int) {
			defer wg.Done()

			message := []byte(fmt.Sprintf("concurrent message %d", index))

			signature, err := key.Sign(message, domain.Transaction)
			if err != nil {
				errs <- fmt.Errorf("Sign: %w", err)
				return
			}

			if err := key.Verify(message, signature, domain.Transaction); err != nil {
				errs <- fmt.Errorf("Verify: %w", err)
				return
			}

			errs <- nil
		}(i)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Errorf("concurrent Sign/Verify: %v", err)
		}
	}
}

// TestIntegrationPersistedCiphertextTampering verifies that a modified
// ciphertext remains structurally parseable but cannot be opened.
func TestIntegrationPersistedCiphertextTampering(t *testing.T) {
	dir := t.TempDir()
	originalPath := filepath.Join(dir, "original.json")
	tamperedPath := filepath.Join(dir, "tampered.json")

	file, _, passphrase := integrationCreateFile(t, PurposeTransaction)

	if err := Save(originalPath, file); err != nil {
		t.Fatalf("Save original: %v", err)
	}

	loaded, err := Load(originalPath)
	if err != nil {
		t.Fatalf("Load original: %v", err)
	}

	loaded.Key.EncryptedSeed[0] ^= 0x01

	if err := Save(tamperedPath, loaded); err != nil {
		t.Fatalf("Save tampered: %v", err)
	}

	tampered, err := Load(tamperedPath)
	if err != nil {
		t.Fatalf("Load tampered: %v", err)
	}

	key, err := Open(tampered, passphrase)
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for tampered persisted ciphertext")
	}

	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open error = %v, want ErrDecryptFailed", err)
	}
}

// TestIntegrationWrongPassphraseAfterLoad verifies that a persisted
// keystore cannot be opened with an incorrect passphrase.
func TestIntegrationWrongPassphraseAfterLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.json")

	file, _, _ := integrationCreateFile(t, PurposeTransaction)

	if err := Save(path, file); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	key, err := Open(loaded, []byte("incorrect integration passphrase"))
	if key != nil {
		key.Destroy()
		t.Fatal("Open returned a Key for an incorrect passphrase")
	}

	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Open error = %v, want ErrDecryptFailed", err)
	}
}

// TestIntegrationStorageDoesNotModifyExistingFile verifies that a
// second Save cannot replace an existing persisted keystore.
func TestIntegrationStorageDoesNotModifyExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.json")

	file, _, _ := integrationCreateFile(t, PurposeTransaction)

	if err := Save(path, file); err != nil {
		t.Fatalf("initial Save: %v", err)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile before: %v", err)
	}

	replacement, _, _ := integrationCreateFile(t, PurposeContract)

	err = Save(path, replacement)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("second Save error = %v, want os.ErrExist", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile after: %v", err)
	}

	if !bytes.Equal(before, after) {
		t.Fatal("existing keystore file was modified")
	}
}
