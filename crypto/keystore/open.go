package keystore

import (
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/pqchain/pqchain/crypto/mldsa"
)

// Open decrypts a PQChain keystore and restores its purpose-restricted key.
//
// Open validates the supplied file before performing the expensive Argon2id
// operation. It then takes a deep snapshot and validates that snapshot again.
// The snapshot is used for all subsequent cryptographic operations.
//
// The passphrase is interpreted as raw UTF-8 bytes. It is not normalized.
// An empty passphrase or one longer than MaxPassphraseLen is rejected.
//
// A wrong passphrase and an AEAD authentication failure both return
// ErrDecryptFailed. This avoids distinguishing an incorrect passphrase from
// authenticated metadata or ciphertext modification.
//
// Open never modifies the supplied File or passphrase. The caller must not
// concurrently modify the File while Open is running.
//
// The decrypted seed, copied passphrase, and derived encryption key are
// cleared on a best-effort basis on every return path. The Go standard
// library retains private key material internally after reconstruction;
// that material cannot be erased through its public API.
func Open(file *File, passphrase []byte) (*Key, error) {
	// Reject malformed input before any expensive key derivation.
	if err := file.Validate(); err != nil {
		return nil, fmt.Errorf("pqchain keystore: %w", err)
	}

	if len(passphrase) == 0 {
		return nil, fmt.Errorf("%w: passphrase is empty", ErrInvalidPassphrase)
	}
	if len(passphrase) > MaxPassphraseLen {
		return nil, fmt.Errorf(
			"%w: passphrase length %d exceeds %d",
			ErrInvalidPassphrase,
			len(passphrase),
			MaxPassphraseLen,
		)
	}

	// Work exclusively with a deep copy so later operations do not depend
	// on caller-owned byte slices.
	snapshot := snapshotFile(file)
	if err := snapshot.Validate(); err != nil {
		return nil, fmt.Errorf("pqchain keystore snapshot: %w", err)
	}

	// Build AAD from the validated snapshot before running Argon2id.
	aad, err := snapshot.AAD()
	if err != nil {
		return nil, fmt.Errorf("pqchain keystore AAD: %w", err)
	}

	stagingPassphrase := cloneBytes(passphrase)
	defer zeroize(stagingPassphrase)

	derivedKey := argon2.IDKey(
		stagingPassphrase,
		snapshot.KDF.Salt,
		KDFIterations,
		KDFMemoryKiB,
		KDFParallelism,
		KDFKeyLength,
	)
	defer zeroize(derivedKey)

	aead, err := chacha20poly1305.NewX(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedAlgorithm, err)
	}

	// Open returns the plaintext only after successful authentication.
	// Authentication errors intentionally have one externally visible class.
	stagingSeed, err := aead.Open(
		nil,
		snapshot.Cipher.Nonce,
		snapshot.Key.EncryptedSeed,
		aad,
	)
	if err != nil {
		return nil, fmt.Errorf("%w", ErrDecryptFailed)
	}
	defer zeroize(stagingSeed)

	if len(stagingSeed) != SeedSize {
		return nil, fmt.Errorf(
			"%w: decrypted seed size: got %d, want %d",
			ErrInvalidSeedSize,
			len(stagingSeed),
			SeedSize,
		)
	}

	privateKey, err := mldsa.NewPrivateKeyFromSeed(stagingSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSeedSize, err)
	}

	// The public key is public data. Compare it with the authenticated
	// public key stored in the snapshot before transferring ownership.
	derivedPublicKey := privateKey.PublicKey().Bytes()
	if len(derivedPublicKey) != PublicKeySize ||
		!equalBytes(derivedPublicKey, snapshot.Key.PublicKey) {
		privateKey = nil
		return nil, ErrKeyMismatch
	}

	// The parameter set that the file declares must be the parameter set of
	// the recovered private key. The comparison runs after the public key
	// check and before the key object is built, so a mismatch never yields
	// a usable key and no earlier check is weakened.
	if err := checkKeyParameterSet(
		snapshot.Key.Algorithm,
		privateKey,
	); err != nil {
		return nil, err
	}

	key, err := newKey(
		privateKey,
		snapshot.Key.Purpose,
		snapshot.Key.PublicKey,
	)
	if err != nil {
		privateKey = nil
		return nil, err
	}

	// newKey now owns the private key. Do not use privateKey again.
	privateKey = nil

	return key, nil
}

// equalBytes compares two byte slices without allocating.
func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}
