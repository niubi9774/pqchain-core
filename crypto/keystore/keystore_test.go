package keystore

import (
	"bytes"
	stdmldsa "crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
)

// wellFormedFile returns a keystore that passes Validate.
//
// The golden vector used by TestFileAADGoldenVector is defined by this fixed
// fixture:
//
//	ID:            16 zero bytes
//	Salt:          16 zero bytes
//	Nonce:         24 zero bytes
//	PublicKey:    1952 zero bytes
//	EncryptedSeed: 48 zero bytes
//
// Only the key purpose varies between test cases. Because every binary field
// is pinned to zero, the AAD encoding and its SHA-256 digest are fully
// deterministic.
//
// The digests asserted by TestFileAADGoldenVector are the digests of this
// exact fixture. They are not the digests of arbitrary keystore files: any
// file with a different identifier, salt, nonce, or public key produces a
// different digest by design.
func wellFormedFile(purpose Purpose) *File {
	return &File{
		Format:  FormatName,
		Version: FileFormatVersion,
		ID:      make([]byte, IDSize),
		KDF: KDFParams{
			Algorithm:   KDFAlgorithm,
			MemoryKiB:   KDFMemoryKiB,
			Iterations:  KDFIterations,
			Parallelism: KDFParallelism,
			Salt:        make([]byte, SaltSize),
		},
		Cipher: CipherParams{
			Algorithm: CipherAlgorithm,
			Nonce:     make([]byte, NonceSize),
		},
		Key: KeyParams{
			Algorithm:     KeyAlgorithm,
			Purpose:       purpose,
			PublicKey:     make([]byte, PublicKeySize),
			EncryptedSeed: make([]byte, CiphertextSize),
		},
	}
}

func TestPurposeDomainMapping(t *testing.T) {
	tests := []struct {
		purpose Purpose
		want    domain.Domain
	}{
		{
			purpose: PurposeTransaction,
			want:    domain.Transaction,
		},
		{
			purpose: PurposeContract,
			want:    domain.Contract,
		},
		{
			purpose: PurposeConsensus,
			want:    domain.Consensus,
		},
		{
			purpose: PurposeKeyRotation,
			want:    domain.KeyRotate,
		},
	}

	for _, tt := range tests {
		t.Run(string(tt.purpose), func(t *testing.T) {
			if !tt.purpose.Valid() {
				t.Fatalf("purpose %q was rejected", tt.purpose)
			}

			got, ok := tt.purpose.Domain()
			if !ok {
				t.Fatalf("purpose %q has no domain", tt.purpose)
			}

			if got != tt.want {
				t.Fatalf(
					"purpose %q maps to %q, want %q",
					tt.purpose,
					got,
					tt.want,
				)
			}

			if !got.Valid() {
				t.Fatalf("mapped domain %q is not valid", got)
			}
		})
	}
}

func TestPurposeRejectsUnknownPurpose(t *testing.T) {
	tests := []struct {
		name    string
		purpose Purpose
	}{
		{
			name:    "empty",
			purpose: Purpose(""),
		},
		{
			name:    "unknown",
			purpose: Purpose("validator"),
		},
		{
			name:    "wrong case",
			purpose: Purpose("Transaction"),
		},
		{
			name:    "wrong separator",
			purpose: Purpose("key_rotation"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.purpose.Valid() {
				t.Fatalf("purpose %q was accepted", tt.purpose)
			}

			got, ok := tt.purpose.Domain()
			if ok {
				t.Fatalf("purpose %q resolved to domain %q", tt.purpose, got)
			}

			if got != "" {
				t.Fatalf("unknown purpose yielded domain %q", got)
			}

			if got.Valid() {
				t.Fatalf("unknown purpose yielded a valid domain %q", got)
			}
		})
	}
}

func TestPurposeDomainMappingIsBijective(t *testing.T) {
	purposes := []Purpose{
		PurposeTransaction,
		PurposeContract,
		PurposeConsensus,
		PurposeKeyRotation,
	}

	seen := make(map[domain.Domain]Purpose, len(purposes))

	for _, purpose := range purposes {
		got, ok := purpose.Domain()
		if !ok {
			t.Fatalf("purpose %q has no domain", purpose)
		}

		if other, dup := seen[got]; dup {
			t.Fatalf(
				"purposes %q and %q map to the same domain %q",
				other,
				purpose,
				got,
			)
		}

		seen[got] = purpose
	}

	if len(seen) != len(purposes) {
		t.Fatalf(
			"mapping is not bijective: got %d domains for %d purposes",
			len(seen),
			len(purposes),
		)
	}
}

func TestSeedSizeMatchesStandardLibrary(t *testing.T) {
	if SeedSize != stdmldsa.PrivateKeySize {
		t.Fatalf(
			"SeedSize = %d, want %d",
			SeedSize,
			stdmldsa.PrivateKeySize,
		)
	}

	if CiphertextSize != SeedSize+TagSize {
		t.Fatalf(
			"CiphertextSize = %d, want %d",
			CiphertextSize,
			SeedSize+TagSize,
		)
	}
}

func TestFileValidateAcceptsWellFormedFile(t *testing.T) {
	purposes := []Purpose{
		PurposeTransaction,
		PurposeContract,
		PurposeConsensus,
		PurposeKeyRotation,
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			if err := wellFormedFile(purpose).Validate(); err != nil {
				t.Fatalf("well-formed file was rejected: %v", err)
			}
		})
	}
}

func TestFileValidateRejectsNilFile(t *testing.T) {
	var file *File

	err := file.Validate()
	if err == nil {
		t.Fatal("nil file was accepted")
	}

	if !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat, got %v", err)
	}
}

func TestFileValidateRejectsInvalidFields(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(file *File)
		want   error
	}{
		{
			name: "wrong format",
			mutate: func(file *File) {
				file.Format = "pqchain-wallet"
			},
			want: ErrInvalidFormat,
		},
		{
			name: "empty format",
			mutate: func(file *File) {
				file.Format = ""
			},
			want: ErrInvalidFormat,
		},
		{
			name: "wrong version",
			mutate: func(file *File) {
				file.Version = 2
			},
			want: ErrUnsupportedVersion,
		},
		{
			name: "zero version",
			mutate: func(file *File) {
				file.Version = 0
			},
			want: ErrUnsupportedVersion,
		},
		{
			name: "unknown purpose",
			mutate: func(file *File) {
				file.Key.Purpose = Purpose("validator")
			},
			want: ErrInvalidPurpose,
		},
		{
			name: "empty purpose",
			mutate: func(file *File) {
				file.Key.Purpose = Purpose("")
			},
			want: ErrInvalidPurpose,
		},
		{
			name: "wrong kdf algorithm",
			mutate: func(file *File) {
				file.KDF.Algorithm = "scrypt"
			},
			want: ErrUnsupportedAlgorithm,
		},
		{
			name: "wrong cipher algorithm",
			mutate: func(file *File) {
				file.Cipher.Algorithm = "aes-256-gcm"
			},
			want: ErrUnsupportedAlgorithm,
		},
		{
			name: "wrong key algorithm",
			mutate: func(file *File) {
				file.Key.Algorithm = "ml-dsa-44"
			},
			want: ErrUnsupportedAlgorithm,
		},
		{
			name: "weaker memory",
			mutate: func(file *File) {
				file.KDF.MemoryKiB = 8 * 1024
			},
			want: ErrInvalidKDFParams,
		},
		{
			name: "stronger memory",
			mutate: func(file *File) {
				file.KDF.MemoryKiB = 128 * 1024
			},
			want: ErrInvalidKDFParams,
		},
		{
			name: "fewer iterations",
			mutate: func(file *File) {
				file.KDF.Iterations = 1
			},
			want: ErrInvalidKDFParams,
		},
		{
			name: "more iterations",
			mutate: func(file *File) {
				file.KDF.Iterations = 4
			},
			want: ErrInvalidKDFParams,
		},
		{
			name: "zero parallelism",
			mutate: func(file *File) {
				file.KDF.Parallelism = 0
			},
			want: ErrInvalidKDFParams,
		},
		{
			name: "more parallelism",
			mutate: func(file *File) {
				file.KDF.Parallelism = 2
			},
			want: ErrInvalidKDFParams,
		},
		{
			name: "id too short",
			mutate: func(file *File) {
				file.ID = make([]byte, IDSize-1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "id too long",
			mutate: func(file *File) {
				file.ID = make([]byte, IDSize+1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "missing id",
			mutate: func(file *File) {
				file.ID = nil
			},
			want: ErrInvalidFormat,
		},
		{
			name: "salt too short",
			mutate: func(file *File) {
				file.KDF.Salt = make([]byte, SaltSize-1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "salt too long",
			mutate: func(file *File) {
				file.KDF.Salt = make([]byte, SaltSize+1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "nonce too short",
			mutate: func(file *File) {
				file.Cipher.Nonce = make([]byte, NonceSize-1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "nonce too long",
			mutate: func(file *File) {
				file.Cipher.Nonce = make([]byte, NonceSize+1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "public key too short",
			mutate: func(file *File) {
				file.Key.PublicKey = make([]byte, PublicKeySize-1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "public key too long",
			mutate: func(file *File) {
				file.Key.PublicKey = make([]byte, PublicKeySize+1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "encrypted seed too short",
			mutate: func(file *File) {
				file.Key.EncryptedSeed = make([]byte, CiphertextSize-1)
			},
			want: ErrInvalidCiphertext,
		},
		{
			name: "encrypted seed too long",
			mutate: func(file *File) {
				file.Key.EncryptedSeed = make([]byte, CiphertextSize+1)
			},
			want: ErrInvalidCiphertext,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := wellFormedFile(PurposeTransaction)
			tt.mutate(file)

			err := file.Validate()
			if err == nil {
				t.Fatal("invalid file was accepted")
			}

			if !errors.Is(err, tt.want) {
				t.Fatalf("expected %v, got %v", tt.want, err)
			}

			if errors.Is(err, ErrDecryptFailed) ||
				errors.Is(err, ErrKeyMismatch) ||
				errors.Is(err, ErrPurposeMismatch) {
				t.Fatalf(
					"validation error collided with another sentinel: %v",
					err,
				)
			}
		})
	}
}

func TestFileAADLengths(t *testing.T) {
	tests := []struct {
		purpose Purpose
		want    int
	}{
		{
			purpose: PurposeTransaction,
			want:    2098,
		},
		{
			purpose: PurposeContract,
			want:    2095,
		},
		{
			purpose: PurposeConsensus,
			want:    2096,
		},
		{
			purpose: PurposeKeyRotation,
			want:    2099,
		},
	}

	for _, tt := range tests {
		t.Run(string(tt.purpose), func(t *testing.T) {
			aad, err := wellFormedFile(tt.purpose).AAD()
			if err != nil {
				t.Fatal(err)
			}

			if len(aad) != tt.want {
				t.Fatalf(
					"AAD length = %d, want %d",
					len(aad),
					tt.want,
				)
			}

			if len(aad) != aadFixedSize+len(tt.purpose) {
				t.Fatalf(
					"AAD length = %d, want %d",
					len(aad),
					aadFixedSize+len(tt.purpose),
				)
			}
		})
	}
}

func TestFileAADGoldenVector(t *testing.T) {
	tests := []struct {
		purpose    Purpose
		wantPrefix string
		wantDigest string
	}{
		{
			purpose:    PurposeTransaction,
			wantPrefix: "00107071636861696e2d6b657973746f726501000b747261",
			wantDigest: "90fd7a1316ac5d47a570e42ddce9caaa5049e831d03adf653eb7231a7c4ede58",
		},
		{
			purpose:    PurposeContract,
			wantPrefix: "00107071636861696e2d6b657973746f7265010008636f6e",
			wantDigest: "9d6870cef003a23183e7050a1a530c6b63cc571fa10b2f44914b1dcc8cd46126",
		},
		{
			purpose:    PurposeConsensus,
			wantPrefix: "00107071636861696e2d6b657973746f7265010009636f6e",
			wantDigest: "60bcec7b0680f0d83ad06c8b272c8010837baad5155bc875c079c205237e86e9",
		},
		{
			purpose:    PurposeKeyRotation,
			wantPrefix: "00107071636861696e2d6b657973746f726501000c6b6579",
			wantDigest: "f501876028ad756419712cc554db513c66bdd2fa3595770bdddd609174b81fba",
		},
	}

	for _, tt := range tests {
		t.Run(string(tt.purpose), func(t *testing.T) {
			aad, err := wellFormedFile(tt.purpose).AAD()
			if err != nil {
				t.Fatal(err)
			}

			if len(aad) < 24 {
				t.Fatalf("AAD is shorter than 24 bytes: %d", len(aad))
			}

			got := hex.EncodeToString(aad[:24])
			if got != tt.wantPrefix {
				t.Fatalf(
					"AAD prefix = %s, want %s",
					got,
					tt.wantPrefix,
				)
			}

			digest := sha256.Sum256(aad)
			gotDigest := hex.EncodeToString(digest[:])
			if gotDigest != tt.wantDigest {
				t.Fatalf(
					"AAD sha256 = %s, want %s",
					gotDigest,
					tt.wantDigest,
				)
			}
		})
	}
}

func TestFileAADExcludesEncryptedSeed(t *testing.T) {
	file := wellFormedFile(PurposeTransaction)
	for i := range file.Key.EncryptedSeed {
		file.Key.EncryptedSeed[i] = 0xAA
	}

	aad, err := file.AAD()
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(aad, file.Key.EncryptedSeed) {
		t.Fatal("AAD contains the encrypted seed")
	}

	if len(aad) != 2098 {
		t.Fatalf(
			"AAD length = %d, want %d",
			len(aad),
			2098,
		)
	}
}

func TestFileAADChangesWithAuthenticatedFields(t *testing.T) {
	baseline, err := wellFormedFile(PurposeTransaction).AAD()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(file *File)
	}{
		{
			name: "purpose",
			mutate: func(file *File) {
				file.Key.Purpose = PurposeConsensus
			},
		},
		{
			name: "id",
			mutate: func(file *File) {
				file.ID[0] = 0x01
			},
		},
		{
			name: "salt",
			mutate: func(file *File) {
				file.KDF.Salt[0] = 0x01
			},
		},
		{
			name: "nonce",
			mutate: func(file *File) {
				file.Cipher.Nonce[0] = 0x01
			},
		},
		{
			name: "public key",
			mutate: func(file *File) {
				file.Key.PublicKey[0] = 0x01
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := wellFormedFile(PurposeTransaction)
			tt.mutate(file)

			aad, err := file.AAD()
			if err != nil {
				t.Fatal(err)
			}

			if bytes.Equal(aad, baseline) {
				t.Fatalf("AAD did not change after modifying %s", tt.name)
			}
		})
	}
}

func TestFileAADRejectsInvalidFile(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(file *File)
		want   error
	}{
		{
			name: "wrong format",
			mutate: func(file *File) {
				file.Format = "not-a-keystore"
			},
			want: ErrInvalidFormat,
		},
		{
			name: "wrong version",
			mutate: func(file *File) {
				file.Version = 99
			},
			want: ErrUnsupportedVersion,
		},
		{
			name: "invalid purpose",
			mutate: func(file *File) {
				file.Key.Purpose = Purpose("validator")
			},
			want: ErrInvalidPurpose,
		},
		{
			name: "wrong kdf algorithm",
			mutate: func(file *File) {
				file.KDF.Algorithm = "scrypt"
			},
			want: ErrUnsupportedAlgorithm,
		},
		{
			name: "wrong cipher algorithm",
			mutate: func(file *File) {
				file.Cipher.Algorithm = "aes-256-gcm"
			},
			want: ErrUnsupportedAlgorithm,
		},
		{
			name: "wrong key algorithm",
			mutate: func(file *File) {
				file.Key.Algorithm = "ml-dsa-87"
			},
			want: ErrUnsupportedAlgorithm,
		},
		{
			name: "custom kdf parameters",
			mutate: func(file *File) {
				file.KDF.MemoryKiB = 1024
			},
			want: ErrInvalidKDFParams,
		},
		{
			name: "kdf iterations",
			mutate: func(file *File) {
				file.KDF.Iterations = 4
			},
			want: ErrInvalidKDFParams,
		},
		{
			name: "kdf parallelism",
			mutate: func(file *File) {
				file.KDF.Parallelism = 0
			},
			want: ErrInvalidKDFParams,
		},
		{
			name: "short id",
			mutate: func(file *File) {
				file.ID = make([]byte, IDSize-1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "short salt",
			mutate: func(file *File) {
				file.KDF.Salt = make([]byte, SaltSize-1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "short nonce",
			mutate: func(file *File) {
				file.Cipher.Nonce = make([]byte, NonceSize-1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "short public key",
			mutate: func(file *File) {
				file.Key.PublicKey = make([]byte, PublicKeySize-1)
			},
			want: ErrInvalidFormat,
		},
		{
			name: "short encrypted seed",
			mutate: func(file *File) {
				file.Key.EncryptedSeed = make([]byte, CiphertextSize-1)
			},
			want: ErrInvalidCiphertext,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := wellFormedFile(PurposeTransaction)
			tt.mutate(file)

			aad, err := file.AAD()
			if err == nil {
				t.Fatal("AAD was produced for an invalid file")
			}

			if aad != nil {
				t.Fatalf("AAD returned data alongside an error: %d bytes", len(aad))
			}

			if !errors.Is(err, tt.want) {
				t.Fatalf("expected %v, got %v", tt.want, err)
			}
		})
	}
}

func TestFileAADDoesNotAliasFileSlices(t *testing.T) {
	file := wellFormedFile(PurposeTransaction)

	aad, err := file.AAD()
	if err != nil {
		t.Fatal(err)
	}

	before := bytes.Clone(aad)

	file.ID[0] = 0x01
	file.KDF.Salt[0] = 0x02
	file.Cipher.Nonce[0] = 0x03
	file.Key.PublicKey[0] = 0x04

	if !bytes.Equal(aad, before) {
		t.Fatal("modifying the file changed a previously returned AAD")
	}

	for i := range aad {
		aad[i] = 0xFF
	}

	if file.ID[0] != 0x01 ||
		file.KDF.Salt[0] != 0x02 ||
		file.Cipher.Nonce[0] != 0x03 ||
		file.Key.PublicKey[0] != 0x04 {
		t.Fatal("modifying the AAD changed the file")
	}
}

func TestFileAADIsDeterministic(t *testing.T) {
	first, err := wellFormedFile(PurposeConsensus).AAD()
	if err != nil {
		t.Fatal(err)
	}

	second, err := wellFormedFile(PurposeConsensus).AAD()
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(first, second) {
		t.Fatal("the same file produced different AAD encodings")
	}
}
