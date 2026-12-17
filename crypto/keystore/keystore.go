// Package keystore implements the PQChain keystore V1 format.
//
// This package is a pure byte-level implementation: it performs no file
// system I/O. It defines the keystore data model, the key purpose
// vocabulary, the sentinel errors, strict field validation, and the
// additional authenticated data (AAD) encoding.
//
// The AAD encoding is the canonical, deterministic binding between the
// keystore metadata and the encrypted private key seed. Its field order is
// fixed and must never be changed.
package keystore

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
)

// Format identity.
const (
	// FormatName identifies the PQChain keystore format.
	FormatName = "pqchain-keystore"

	// FileFormatVersion is the version of the keystore file format.
	FileFormatVersion = 1
)

// Approved key derivation parameters. A keystore that declares any other
// values is rejected; these parameters are never taken from the file.
const (
	// KDFAlgorithm is the approved key derivation function.
	KDFAlgorithm = "argon2id"

	// KDFMemoryKiB is the approved Argon2id memory cost in KiB (64 MiB).
	KDFMemoryKiB = 65536

	// KDFIterations is the approved Argon2id iteration count.
	KDFIterations = 3

	// KDFParallelism is the approved Argon2id degree of parallelism.
	KDFParallelism = 1

	// KDFKeyLength is the approved Argon2id output length in bytes.
	KDFKeyLength = 32
)

// Approved symmetric cipher parameters.
const (
	// CipherAlgorithm is the approved AEAD.
	CipherAlgorithm = "xchacha20-poly1305"

	// TagSize is the size of the Poly1305 authentication tag in bytes.
	TagSize = 16
)

// Approved key algorithm and field sizes.
const (
	// KeyAlgorithm is the approved key algorithm.
	KeyAlgorithm = "ml-dsa-65"

	// IDSize is the size of the keystore identifier in bytes.
	IDSize = 16

	// SaltSize is the size of the KDF salt in bytes.
	SaltSize = 16

	// NonceSize is the size of the AEAD nonce in bytes.
	NonceSize = 24

	// SeedSize is the size of an ML-DSA-65 private key seed in bytes.
	SeedSize = 32

	// PublicKeySize is the size of an ML-DSA-65 public key in bytes.
	PublicKeySize = mldsa.PublicKeySize

	// CiphertextSize is the size of the encrypted seed in bytes.
	CiphertextSize = SeedSize + TagSize
)

// Limits enforced by later stages of the format.
const (
	// MaxFileSize is the maximum size of a serialized keystore in bytes.
	MaxFileSize = 16 * 1024

	// MaxPassphraseLen is the maximum passphrase length in bytes.
	MaxPassphraseLen = 1024
)

// aadFixedSize is the size of an encoded AAD excluding the key purpose
// field. The encoded size of an AAD is aadFixedSize + len(purpose).
const aadFixedSize = 2087

var (
	// ErrInvalidFormat indicates that the data is not a PQChain keystore.
	ErrInvalidFormat = errors.New("invalid PQChain keystore format")

	// ErrUnsupportedVersion indicates an unsupported keystore version.
	ErrUnsupportedVersion = errors.New("unsupported PQChain keystore version")

	// ErrUnsupportedAlgorithm indicates an unapproved algorithm identifier.
	ErrUnsupportedAlgorithm = errors.New("unsupported PQChain keystore algorithm")

	// ErrInvalidKDFParams indicates key derivation parameters that differ
	// from the approved ones.
	ErrInvalidKDFParams = errors.New("invalid PQChain keystore KDF parameters")

	// ErrInvalidCiphertext indicates a malformed ciphertext.
	ErrInvalidCiphertext = errors.New("invalid PQChain keystore ciphertext")

	// ErrDecryptFailed indicates AEAD authentication failure. It is
	// reported identically for a wrong passphrase and for a modified
	// keystore so that it never acts as an oracle.
	ErrDecryptFailed = errors.New("PQChain keystore decryption failed")

	// ErrInvalidSeedSize indicates a malformed private key seed.
	ErrInvalidSeedSize = errors.New("invalid PQChain keystore seed size")

	// ErrKeyMismatch indicates a public key that does not match the
	// private key recovered from the encrypted seed.
	ErrKeyMismatch = errors.New("PQChain keystore public key mismatch")

	// ErrKeyParameterSetMismatch indicates that the parameter set that the
	// keystore file declares and the parameter set of the recovered private
	// key are not the same.
	ErrKeyParameterSetMismatch = errors.New("PQChain keystore key parameter set mismatch")

	// ErrInvalidPassphrase indicates a rejected passphrase.
	ErrInvalidPassphrase = errors.New("invalid PQChain keystore passphrase")

	// ErrInvalidPurpose indicates an unsupported key purpose.
	ErrInvalidPurpose = errors.New("invalid PQChain keystore purpose")

	// ErrPurposeMismatch indicates a domain that the recorded key purpose
	// does not authorize.
	ErrPurposeMismatch = errors.New("PQChain keystore purpose mismatch")

	// ErrFileTooLarge indicates a keystore that exceeds the size limit.
	ErrFileTooLarge = errors.New("PQChain keystore file too large")

	// ErrRandomFailure indicates a failure of the random source.
	ErrRandomFailure = errors.New("PQChain keystore random source failure")

	// ErrKeyDestroyed indicates the use of a destroyed key.
	ErrKeyDestroyed = errors.New("PQChain keystore key destroyed")
)

// Purpose identifies the role that a keystore key is authorized to sign for.
type Purpose string

const (
	// PurposeTransaction authorizes PQCHAIN-TX-V1 signatures.
	PurposeTransaction Purpose = "transaction"

	// PurposeContract authorizes PQCHAIN-CONTRACT-V1 signatures.
	PurposeContract Purpose = "contract"

	// PurposeConsensus authorizes PQCHAIN-CONSENSUS-V1 signatures.
	PurposeConsensus Purpose = "consensus"

	// PurposeKeyRotation authorizes PQCHAIN-KEYROTATE-V1 signatures.
	PurposeKeyRotation Purpose = "key-rotation"
)

// Valid reports whether p is an officially supported PQChain key purpose.
func (p Purpose) Valid() bool {
	switch p {
	case PurposeTransaction, PurposeContract, PurposeConsensus, PurposeKeyRotation:
		return true
	default:
		return false
	}
}

// Domain returns the ML-DSA domain that the purpose authorizes.
//
// The mapping between purposes and domains is a bijection over the four
// supported values. An unknown purpose yields an invalid domain and false.
func (p Purpose) Domain() (domain.Domain, bool) {
	switch p {
	case PurposeTransaction:
		return domain.Transaction, true
	case PurposeContract:
		return domain.Contract, true
	case PurposeConsensus:
		return domain.Consensus, true
	case PurposeKeyRotation:
		return domain.KeyRotate, true
	default:
		return "", false
	}
}

// KDFParams describes the key derivation parameters of a keystore.
type KDFParams struct {
	// Algorithm is the key derivation function identifier.
	Algorithm string

	// MemoryKiB is the memory cost in KiB.
	MemoryKiB uint32

	// Iterations is the iteration count.
	Iterations uint32

	// Parallelism is the degree of parallelism.
	Parallelism uint8

	// Salt is the key derivation salt.
	Salt []byte
}

// CipherParams describes the AEAD parameters of a keystore.
type CipherParams struct {
	// Algorithm is the AEAD identifier.
	Algorithm string

	// Nonce is the AEAD nonce.
	Nonce []byte
}

// KeyParams describes the key material of a keystore.
type KeyParams struct {
	// Algorithm is the key algorithm identifier.
	Algorithm string

	// Purpose is the role the key is authorized to sign for.
	Purpose Purpose

	// PublicKey is the ML-DSA-65 public key.
	PublicKey []byte

	// EncryptedSeed is the encrypted ML-DSA-65 private key seed.
	EncryptedSeed []byte
}

// File is the in-memory representation of a PQChain keystore.
//
// File carries no serialization behaviour; it is the data model that the
// later stages encode, decode, and seal.
type File struct {
	// Format identifies the keystore format.
	Format string

	// Version is the keystore format version.
	Version int

	// ID is the random keystore identifier.
	ID []byte

	// KDF holds the key derivation parameters.
	KDF KDFParams

	// Cipher holds the AEAD parameters.
	Cipher CipherParams

	// Key holds the key material.
	Key KeyParams
}

// Validate reports whether the file is a well-formed PQChain keystore.
//
// Validate performs no key derivation and no decryption. It only checks the
// structural and parameter constraints that must hold before any expensive
// operation is attempted.
func (f *File) Validate() error {
	if f == nil {
		return fmt.Errorf("%w: nil file", ErrInvalidFormat)
	}

	if f.Format != FormatName {
		return fmt.Errorf(
			"%w: %q",
			ErrInvalidFormat,
			f.Format,
		)
	}

	if f.Version != FileFormatVersion {
		return fmt.Errorf(
			"%w: got %d, want %d",
			ErrUnsupportedVersion,
			f.Version,
			FileFormatVersion,
		)
	}

	if !f.Key.Purpose.Valid() {
		return fmt.Errorf(
			"%w: %q",
			ErrInvalidPurpose,
			f.Key.Purpose,
		)
	}

	if f.KDF.Algorithm != KDFAlgorithm {
		return fmt.Errorf(
			"%w: kdf %q",
			ErrUnsupportedAlgorithm,
			f.KDF.Algorithm,
		)
	}

	if f.Cipher.Algorithm != CipherAlgorithm {
		return fmt.Errorf(
			"%w: cipher %q",
			ErrUnsupportedAlgorithm,
			f.Cipher.Algorithm,
		)
	}

	if f.Key.Algorithm != KeyAlgorithm {
		return fmt.Errorf(
			"%w: key %q",
			ErrUnsupportedAlgorithm,
			f.Key.Algorithm,
		)
	}

	if f.KDF.MemoryKiB != KDFMemoryKiB ||
		f.KDF.Iterations != KDFIterations ||
		f.KDF.Parallelism != KDFParallelism {
		return fmt.Errorf(
			"%w: memory_kib=%d iterations=%d parallelism=%d",
			ErrInvalidKDFParams,
			f.KDF.MemoryKiB,
			f.KDF.Iterations,
			f.KDF.Parallelism,
		)
	}

	if len(f.ID) != IDSize {
		return fmt.Errorf(
			"%w: id size: got %d, want %d",
			ErrInvalidFormat,
			len(f.ID),
			IDSize,
		)
	}

	if len(f.KDF.Salt) != SaltSize {
		return fmt.Errorf(
			"%w: salt size: got %d, want %d",
			ErrInvalidFormat,
			len(f.KDF.Salt),
			SaltSize,
		)
	}

	if len(f.Cipher.Nonce) != NonceSize {
		return fmt.Errorf(
			"%w: nonce size: got %d, want %d",
			ErrInvalidFormat,
			len(f.Cipher.Nonce),
			NonceSize,
		)
	}

	if len(f.Key.PublicKey) != PublicKeySize {
		return fmt.Errorf(
			"%w: public key size: got %d, want %d",
			ErrInvalidFormat,
			len(f.Key.PublicKey),
			PublicKeySize,
		)
	}

	if len(f.Key.EncryptedSeed) != CiphertextSize {
		return fmt.Errorf(
			"%w: encrypted seed size: got %d, want %d",
			ErrInvalidCiphertext,
			len(f.Key.EncryptedSeed),
			CiphertextSize,
		)
	}

	return nil
}

// AAD returns the additional authenticated data bound to the keystore's
// encrypted seed.
//
// AAD validates the file first and reports the validation error without
// returning any data. The format identifier, the format version, the
// algorithm identifiers, and the key derivation parameters are taken from
// this package's constants and never from the file's fields, so a caller
// cannot change them through the File value.
//
// The field order of the encoding is fixed:
//
//	format, version, purpose, id, kdf algorithm, memory, iterations,
//	parallelism, salt, cipher algorithm, nonce, key algorithm, public key
//
// The encrypted seed is deliberately not part of the AAD.
func (f *File) AAD() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}

	buf := make([]byte, 0, aadFixedSize+len(f.Key.Purpose))

	buf = appendTLV(buf, []byte(FormatName))
	buf = append(buf, byte(FileFormatVersion))
	buf = appendTLV(buf, []byte(f.Key.Purpose))
	buf = appendTLV(buf, f.ID)
	buf = appendTLV(buf, []byte(KDFAlgorithm))
	buf = binary.BigEndian.AppendUint32(buf, KDFMemoryKiB)
	buf = binary.BigEndian.AppendUint32(buf, KDFIterations)
	buf = append(buf, byte(KDFParallelism))
	buf = appendTLV(buf, f.KDF.Salt)
	buf = appendTLV(buf, []byte(CipherAlgorithm))
	buf = appendTLV(buf, f.Cipher.Nonce)
	buf = appendTLV(buf, []byte(KeyAlgorithm))
	buf = appendTLV(buf, f.Key.PublicKey)

	return buf, nil
}

// appendTLV appends the length-prefixed encoding of b to dst.
//
// TLV(x) is u16be(len(x)) || x. The bytes of b are copied into dst, so the
// result never aliases b.
func appendTLV(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b)))

	return append(dst, b...)
}

// keyParameterSet returns the parameter set that the keystore file declares.
//
// The function reads the algorithm identifier through the parameter set
// registry of the ML-DSA package. An identifier that the registry does not
// hold is rejected. The function never falls back to another parameter set.
//
// The error wraps ErrUnsupportedAlgorithm, so a caller identifies an
// unapproved algorithm identifier with errors.Is.
func keyParameterSet(algorithm string) (mldsa.ParameterSet, error) {
	parameterSet, err := mldsa.ParameterSetFromString(algorithm)
	if err != nil {
		return mldsa.ParameterSetUnknown, fmt.Errorf(
			"%w: %w",
			ErrUnsupportedAlgorithm,
			err,
		)
	}

	return parameterSet, nil
}

// sameKeyParameterSet reports whether the parameter set that the keystore
// file declares and the parameter set of the recovered private key are the
// same registered parameter set.
//
// A parameter set that is not registered is never the same as another one,
// so an unknown identity on either side fails closed.
func sameKeyParameterSet(declared, recovered mldsa.ParameterSet) bool {
	return declared.Valid() && recovered.Valid() && declared == recovered
}

// checkKeyParameterSet compares the parameter set that the keystore file
// declares with the parameter set of the recovered private key.
//
// The function returns ErrUnsupportedAlgorithm for an algorithm identifier
// that the parameter set registry does not hold, and
// ErrKeyParameterSetMismatch when the two identities are not the same
// registered parameter set. A private key that holds no key material
// reports no parameter set and is rejected as well.
//
// The function never returns a key. It only reports the outcome of the
// comparison, so a caller stays in control of the recovery.
func checkKeyParameterSet(algorithm string, privateKey *mldsa.PrivateKey) error {
	declared, err := keyParameterSet(algorithm)
	if err != nil {
		return err
	}

	recovered := privateKey.ParameterSet()
	if !sameKeyParameterSet(declared, recovered) {
		return fmt.Errorf(
			"%w: the file declares %q, the recovered key reports %q",
			ErrKeyParameterSetMismatch,
			declared,
			recovered,
		)
	}

	return nil
}
