package keystore

import (
	cryptorand "crypto/rand"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/pqchain/pqchain/crypto/mldsa"
)

// maxNoProgressReads bounds the number of consecutive reads that may return
// no data and no error. A reader that never makes progress would otherwise
// spin forever inside the read loop.
const maxNoProgressReads = 100

// Create builds a new PQChain keystore for the given key purpose.
//
// The seed is the 32 byte ML-DSA-65 private key seed. The private key is
// reconstructed from it, and the corresponding public key is stored in the
// keystore; the caller never supplies a public key. The seed itself is
// encrypted with XChaCha20-Poly1305 under a key derived from the passphrase
// with Argon2id.
//
// The passphrase is used as raw UTF-8 bytes. It is not normalized, so two
// passphrases that look identical but encode differently are different
// passphrases. An empty passphrase is rejected and the maximum accepted
// length is MaxPassphraseLen bytes.
//
// The keystore binds the encrypted seed to its metadata through the
// additional authenticated data built by File.AAD. The ciphertext itself is
// not part of that data.
//
// If rand is nil, crypto/rand.Reader is used. The reader must supply 56
// bytes: 16 bytes of salt, 24 bytes of AEAD nonce, and 16 bytes of
// keystore identifier.
//
// Create never modifies the seed or the passphrase supplied by the caller.
// Internal copies of both, the derived key, and the random scratch buffer are
// wiped on a best-effort basis when Create returns.
//
// The ML-DSA private key that is reconstructed here is only used to derive
// the public key. The standard library keeps its own copy of the seed and
// the expanded key material inside that key object, and those bytes cannot
// be reached or wiped through the public API. Clearing them is therefore
// outside the control of this package.
//
// On any failure Create returns a nil file and never a partial result.
func Create(
	purpose Purpose,
	seed, passphrase []byte,
	rand io.Reader,
) (*File, error) {
	if !purpose.Valid() {
		return nil, fmt.Errorf(
			"%w: %q",
			ErrInvalidPurpose,
			purpose,
		)
	}

	if len(seed) != SeedSize {
		return nil, fmt.Errorf(
			"%w: got %d, want %d",
			ErrInvalidSeedSize,
			len(seed),
			SeedSize,
		)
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

	if rand == nil {
		rand = cryptorand.Reader
	}

	scratch := make([]byte, SaltSize+NonceSize+IDSize)
	defer zeroize(scratch)

	if err := readRandom(rand, scratch); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRandomFailure, err)
	}

	stagingSeed := cloneBytes(seed)
	defer zeroize(stagingSeed)

	stagingPassphrase := cloneBytes(passphrase)
	defer zeroize(stagingPassphrase)

	privateKey, err := mldsa.NewPrivateKeyFromSeed(stagingSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSeedSize, err)
	}

	// The public key is public data and is kept in the keystore. The
	// standard library private key is dropped as soon as its public part
	// has been copied out; the copies it holds internally cannot be wiped
	// from here.
	publicKey := privateKey.PublicKey().Bytes()
	privateKey = nil

	file := &File{
		Format:  FormatName,
		Version: FileFormatVersion,
		ID:      cloneBytes(scratch[SaltSize+NonceSize:]),
		KDF: KDFParams{
			Algorithm:   KDFAlgorithm,
			MemoryKiB:   KDFMemoryKiB,
			Iterations:  KDFIterations,
			Parallelism: KDFParallelism,
			Salt:        cloneBytes(scratch[:SaltSize]),
		},
		Cipher: CipherParams{
			Algorithm: CipherAlgorithm,
			Nonce:     cloneBytes(scratch[SaltSize : SaltSize+NonceSize]),
		},
		Key: KeyParams{
			Algorithm: KeyAlgorithm,
			Purpose:   purpose,
			PublicKey: publicKey,
			// The ciphertext is not part of the AAD, so a placeholder of
			// the final size keeps File.AAD usable before the seed is
			// sealed. It is replaced by the real ciphertext below.
			EncryptedSeed: make([]byte, CiphertextSize),
		},
	}

	aad, err := file.AAD()
	if err != nil {
		return nil, fmt.Errorf("pqchain keystore: %w", err)
	}

	key := argon2.IDKey(
		stagingPassphrase,
		file.KDF.Salt,
		KDFIterations,
		KDFMemoryKiB,
		KDFParallelism,
		KDFKeyLength,
	)
	defer zeroize(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedAlgorithm, err)
	}

	ciphertext := aead.Seal(nil, file.Cipher.Nonce, stagingSeed, aad)
	if len(ciphertext) != CiphertextSize {
		return nil, fmt.Errorf(
			"%w: ciphertext size %d, want %d",
			ErrInvalidCiphertext,
			len(ciphertext),
			CiphertextSize,
		)
	}

	file.Key.EncryptedSeed = ciphertext

	if err := file.Validate(); err != nil {
		return nil, fmt.Errorf("pqchain keystore: %w", err)
	}

	return file, nil
}

// readRandom fills buf with bytes from r.
//
// The read is bounded: a reader that returns no data and no error more than
// maxNoProgressReads times in a row fails with io.ErrNoProgress instead of
// looping forever. An error that arrives together with the last required
// byte is ignored, which matches the behaviour of io.ReadFull.
func readRandom(r io.Reader, buf []byte) error {
	read := 0
	noProgress := 0

	for read < len(buf) {
		n, err := r.Read(buf[read:])
		read += n

		if n > 0 {
			noProgress = 0
		} else {
			noProgress++

			if noProgress >= maxNoProgressReads {
				return io.ErrNoProgress
			}
		}

		if err != nil {
			if read >= len(buf) {
				return nil
			}

			return err
		}
	}

	return nil
}
