package keystore

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
)

// fixedReader serves a fixed byte sequence and then reports io.EOF.
type fixedReader struct {
	data []byte
	pos  int
}

func (r *fixedReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}

	n := copy(p, r.data[r.pos:])
	r.pos += n

	return n, nil
}

// shortReader serves a limited number of bytes and then reports io.EOF.
type shortReader struct {
	data []byte
}

func (r *shortReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}

	n := copy(p, r.data)
	r.data = r.data[n:]

	return n, nil
}

// failingReader always fails with the same error.
type failingReader struct {
	err error
}

func (r *failingReader) Read(p []byte) (int, error) {
	return 0, r.err
}

// stalledReader never returns data and never returns an error.
type stalledReader struct{}

func (r *stalledReader) Read(p []byte) (int, error) {
	return 0, nil
}

// testSeed returns a deterministic 32 byte seed.
func testSeed() []byte {
	seed := make([]byte, SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}

	return seed
}

// testRandomBytes returns 56 deterministic bytes for the random source.
func testRandomBytes() []byte {
	data := make([]byte, SaltSize+NonceSize+IDSize)
	for i := range data {
		data[i] = byte(0xA0 + i)
	}

	return data
}

func TestCreateSucceedsForEveryPurpose(t *testing.T) {
	purposes := []Purpose{
		PurposeTransaction,
		PurposeContract,
		PurposeConsensus,
		PurposeKeyRotation,
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			file, err := Create(
				purpose,
				testSeed(),
				[]byte("correct horse battery staple"),
				&fixedReader{data: testRandomBytes()},
			)
			if err != nil {
				t.Fatalf("creation failed: %v", err)
			}

			if file == nil {
				t.Fatal("creation returned a nil file")
			}

			if file.Key.Purpose != purpose {
				t.Fatalf("purpose = %q, want %q", file.Key.Purpose, purpose)
			}

			if err := file.Validate(); err != nil {
				t.Fatalf("created file is not valid: %v", err)
			}
		})
	}
}

func TestCreateProducesFieldsOfExpectedSize(t *testing.T) {
	file, err := Create(
		PurposeTransaction,
		testSeed(),
		[]byte("passphrase"),
		&fixedReader{data: testRandomBytes()},
	)
	if err != nil {
		t.Fatalf("creation failed: %v", err)
	}

	if len(file.ID) != IDSize {
		t.Fatalf("id size = %d, want %d", len(file.ID), IDSize)
	}

	if len(file.KDF.Salt) != SaltSize {
		t.Fatalf("salt size = %d, want %d", len(file.KDF.Salt), SaltSize)
	}

	if len(file.Cipher.Nonce) != NonceSize {
		t.Fatalf("nonce size = %d, want %d", len(file.Cipher.Nonce), NonceSize)
	}

	if len(file.Key.PublicKey) != PublicKeySize {
		t.Fatalf(
			"public key size = %d, want %d",
			len(file.Key.PublicKey),
			PublicKeySize,
		)
	}

	if len(file.Key.EncryptedSeed) != CiphertextSize {
		t.Fatalf(
			"encrypted seed size = %d, want %d",
			len(file.Key.EncryptedSeed),
			CiphertextSize,
		)
	}
}

func TestCreateRejectsInvalidSeedSize(t *testing.T) {
	sizes := []int{0, 1, SeedSize - 1, SeedSize + 1, 64}

	for _, size := range sizes {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			file, err := Create(
				PurposeTransaction,
				make([]byte, size),
				[]byte("passphrase"),
				&fixedReader{data: testRandomBytes()},
			)
			if err == nil {
				t.Fatal("invalid seed size was accepted")
			}

			if !errors.Is(err, ErrInvalidSeedSize) {
				t.Fatalf("expected ErrInvalidSeedSize, got %v", err)
			}

			if file != nil {
				t.Fatal("a file was returned for an invalid seed size")
			}
		})
	}
}

func TestCreateRejectsEmptyPassphrase(t *testing.T) {
	passphrases := [][]byte{nil, {}}

	for _, passphrase := range passphrases {
		t.Run(fmt.Sprintf("length_%d", len(passphrase)), func(t *testing.T) {
			file, err := Create(
				PurposeTransaction,
				testSeed(),
				passphrase,
				&fixedReader{data: testRandomBytes()},
			)
			if err == nil {
				t.Fatal("an empty passphrase was accepted")
			}

			if !errors.Is(err, ErrInvalidPassphrase) {
				t.Fatalf("expected ErrInvalidPassphrase, got %v", err)
			}

			if file != nil {
				t.Fatal("a file was returned for an empty passphrase")
			}
		})
	}
}

func TestCreateRejectsOversizedPassphrase(t *testing.T) {
	file, err := Create(
		PurposeTransaction,
		testSeed(),
		make([]byte, MaxPassphraseLen+1),
		&fixedReader{data: testRandomBytes()},
	)
	if err == nil {
		t.Fatal("an oversized passphrase was accepted")
	}

	if !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase, got %v", err)
	}

	if file != nil {
		t.Fatal("a file was returned for an oversized passphrase")
	}
}

func TestCreateAcceptsMaximumPassphraseLength(t *testing.T) {
	file, err := Create(
		PurposeTransaction,
		testSeed(),
		bytes.Repeat([]byte{0x41}, MaxPassphraseLen),
		&fixedReader{data: testRandomBytes()},
	)
	if err != nil {
		t.Fatalf("creation failed: %v", err)
	}

	if file == nil {
		t.Fatal("creation returned a nil file")
	}
}

func TestCreateRejectsInvalidPurpose(t *testing.T) {
	purposes := []Purpose{
		Purpose(""),
		Purpose("validator"),
		Purpose("Transaction"),
		Purpose("key_rotation"),
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			file, err := Create(
				purpose,
				testSeed(),
				[]byte("passphrase"),
				&fixedReader{data: testRandomBytes()},
			)
			if err == nil {
				t.Fatal("an invalid purpose was accepted")
			}

			if !errors.Is(err, ErrInvalidPurpose) {
				t.Fatalf("expected ErrInvalidPurpose, got %v", err)
			}

			if file != nil {
				t.Fatal("a file was returned for an invalid purpose")
			}
		})
	}
}

func TestCreateRejectsShortRandomRead(t *testing.T) {
	file, err := Create(
		PurposeTransaction,
		testSeed(),
		[]byte("passphrase"),
		&shortReader{data: testRandomBytes()[:10]},
	)
	if err == nil {
		t.Fatal("a short random read was accepted")
	}

	if !errors.Is(err, ErrRandomFailure) {
		t.Fatalf("expected ErrRandomFailure, got %v", err)
	}

	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF in the error chain, got %v", err)
	}

	if file != nil {
		t.Fatal("a file was returned for a failed random read")
	}
}

func TestCreateRejectsRandomFailure(t *testing.T) {
	sentinel := errors.New("random source unavailable")

	file, err := Create(
		PurposeTransaction,
		testSeed(),
		[]byte("passphrase"),
		&failingReader{err: sentinel},
	)
	if err == nil {
		t.Fatal("a failing random source was accepted")
	}

	if !errors.Is(err, ErrRandomFailure) {
		t.Fatalf("expected ErrRandomFailure, got %v", err)
	}

	if !errors.Is(err, sentinel) {
		t.Fatalf("expected the underlying error in the chain, got %v", err)
	}

	if file != nil {
		t.Fatal("a file was returned for a failed random read")
	}
}

func TestCreateRejectsStalledRandomSource(t *testing.T) {
	file, err := Create(
		PurposeTransaction,
		testSeed(),
		[]byte("passphrase"),
		&stalledReader{},
	)
	if err == nil {
		t.Fatal("a stalled random source was accepted")
	}

	if !errors.Is(err, ErrRandomFailure) {
		t.Fatalf("expected ErrRandomFailure, got %v", err)
	}

	if !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("expected io.ErrNoProgress in the error chain, got %v", err)
	}

	if file != nil {
		t.Fatal("a file was returned for a stalled random source")
	}
}

func TestCreatePlacesRandomBytesInCorrectFields(t *testing.T) {
	random := testRandomBytes()

	file, err := Create(
		PurposeTransaction,
		testSeed(),
		[]byte("passphrase"),
		&fixedReader{data: random},
	)
	if err != nil {
		t.Fatalf("creation failed: %v", err)
	}

	if !bytes.Equal(file.KDF.Salt, random[:SaltSize]) {
		t.Fatalf("salt = %x, want %x", file.KDF.Salt, random[:SaltSize])
	}

	if !bytes.Equal(file.Cipher.Nonce, random[SaltSize:SaltSize+NonceSize]) {
		t.Fatalf(
			"nonce = %x, want %x",
			file.Cipher.Nonce,
			random[SaltSize:SaltSize+NonceSize],
		)
	}

	if !bytes.Equal(file.ID, random[SaltSize+NonceSize:]) {
		t.Fatalf(
			"id = %x, want %x",
			file.ID,
			random[SaltSize+NonceSize:],
		)
	}
}

func TestCreateDoesNotModifyCallerInputs(t *testing.T) {
	seed := testSeed()
	passphrase := []byte("caller passphrase")

	seedBefore := bytes.Clone(seed)
	passphraseBefore := bytes.Clone(passphrase)

	if _, err := Create(
		PurposeTransaction,
		seed,
		passphrase,
		&fixedReader{data: testRandomBytes()},
	); err != nil {
		t.Fatalf("creation failed: %v", err)
	}

	if !bytes.Equal(seed, seedBefore) {
		t.Fatalf("seed was modified: got %x, want %x", seed, seedBefore)
	}

	if !bytes.Equal(passphrase, passphraseBefore) {
		t.Fatalf(
			"passphrase was modified: got %x, want %x",
			passphrase,
			passphraseBefore,
		)
	}
}

func TestCreateUsesDefaultRandomSource(t *testing.T) {
	first, err := Create(
		PurposeTransaction,
		testSeed(),
		[]byte("passphrase"),
		nil,
	)
	if err != nil {
		t.Fatalf("creation failed: %v", err)
	}

	second, err := Create(
		PurposeTransaction,
		testSeed(),
		[]byte("passphrase"),
		nil,
	)
	if err != nil {
		t.Fatalf("creation failed: %v", err)
	}

	if len(first.ID) != IDSize || len(second.ID) != IDSize {
		t.Fatal("the default random source produced an invalid identifier")
	}

	if bytes.Equal(first.ID, second.ID) {
		t.Fatal("the default random source produced the same identifier twice")
	}

	if bytes.Equal(first.KDF.Salt, second.KDF.Salt) {
		t.Fatal("the default random source produced the same salt twice")
	}
}
