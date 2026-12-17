package mldsa

import (
	stdmldsa "crypto/mldsa"
	"errors"
	"fmt"

	"github.com/pqchain/pqchain/crypto/domain"
)

var ErrInvalidDomain = errors.New("invalid PQChain signature domain")

var ErrInvalidKey = errors.New("invalid ML-DSA key")

var ErrInvalidSignatureLength = errors.New("invalid ML-DSA signature length")

const (
	// PublicKeySize is the size of an ML-DSA-65 public key in bytes.
	PublicKeySize = stdmldsa.MLDSA65PublicKeySize

	// SeedSize is the size of an ML-DSA-65 private key seed in bytes.
	SeedSize = stdmldsa.PrivateKeySize

	// SignatureSize is the size of an ML-DSA-65 signature in bytes.
	SignatureSize = stdmldsa.MLDSA65SignatureSize
)

// zeroPrivateKey is the zero value of a standard library private key.
//
// The variable is the sentinel of the zero value check of a private key. It
// exists so that the check does not allocate a zero value key on every call.
//
// The variable is initialised once, at program start, and it is never
// modified. Every function of this package treats it as read only. The
// standard library compares the seed in constant time, so the check does not
// compare secret key material with an ordinary comparison.
var zeroPrivateKey stdmldsa.PrivateKey

type PrivateKey struct {
	key *stdmldsa.PrivateKey
}

type PublicKey struct {
	key *stdmldsa.PublicKey
}

// GenerateKey creates an ML-DSA-65 private key.
func GenerateKey() (*PrivateKey, error) {
	key, err := stdmldsa.GenerateKey(stdmldsa.MLDSA65())
	if err != nil {
		return nil, err
	}

	return &PrivateKey{key: key}, nil
}

// NewPublicKey imports an ML-DSA-65 public key.
func NewPublicKey(encoded []byte) (*PublicKey, error) {
	if len(encoded) != PublicKeySize {
		return nil, fmt.Errorf(
			"%w: unexpected public key size: %d",
			ErrInvalidKey,
			len(encoded),
		)
	}

	key, err := stdmldsa.NewPublicKey(
		stdmldsa.MLDSA65(),
		encoded,
	)
	if err != nil {
		return nil, err
	}

	return &PublicKey{key: key}, nil
}

// NewPrivateKeyFromSeed reconstructs an ML-DSA-65 private key from its seed.
//
// The seed must be exactly SeedSize bytes long. The standard library copies
// the seed, so the caller's buffer is left unchanged.
//
// Every failure is reported as an error that satisfies
// errors.Is(err, ErrInvalidKey).
func NewPrivateKeyFromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf(
			"%w: unexpected seed size: %d",
			ErrInvalidKey,
			len(seed),
		)
	}

	key, err := stdmldsa.NewPrivateKey(
		stdmldsa.MLDSA65(),
		seed,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}

	return &PrivateKey{key: key}, nil
}

// PublicKey returns the public key corresponding to the private key.
func (sk *PrivateKey) PublicKey() *PublicKey {
	if sk == nil || sk.key == nil {
		return nil
	}

	return &PublicKey{key: sk.key.PublicKey()}
}

// ParameterSet returns the identity of the parameter set of the private key.
//
// The identity is read from the key material that the wrapper holds, it is
// not a field of the wrapper. The wrapper therefore cannot hold an identity
// that disagrees with the key it carries.
//
// The function performs no cryptographic operation. It neither generates a
// key, nor signs, nor verifies.
//
// A nil receiver, a wrapper without key material, and a wrapper around an
// invalid standard library key return ParameterSetUnknown.
func (sk *PrivateKey) ParameterSet() ParameterSet {
	if sk == nil || sk.key == nil {
		return ParameterSetUnknown
	}

	// A zero-value standard library key has no parameter-set identity.
	// Checking for the zero value prevents this function from requesting
	// parameters from a key that holds no key material.
	if sk.key.Equal(&zeroPrivateKey) {
		return ParameterSetUnknown
	}

	return parameterSetOf(sk.key.PublicKey().Parameters())
}

// Bytes returns a copy of the public key encoding.
func (pk *PublicKey) Bytes() []byte {
	if pk == nil || pk.key == nil {
		return nil
	}

	return append([]byte(nil), pk.key.Bytes()...)
}

// ParameterSet returns the identity of the parameter set of the public key.
//
// The identity is read from the key material that the wrapper holds, it is
// not a field of the wrapper. The wrapper therefore cannot hold an identity
// that disagrees with the key it carries.
//
// The function performs no cryptographic operation. It neither generates a
// key, nor signs, nor verifies.
//
// A nil receiver, a wrapper without key material, and a wrapper around an
// invalid standard library key return ParameterSetUnknown.
func (pk *PublicKey) ParameterSet() ParameterSet {
	if pk == nil || pk.key == nil {
		return ParameterSetUnknown
	}

	// A zero-value standard library key has no parameter-set identity.
	// Checking for the zero value prevents this function from requesting
	// parameters from a key that holds no key material.
	if *pk.key == (stdmldsa.PublicKey{}) {
		return ParameterSetUnknown
	}

	return parameterSetOf(pk.key.Parameters())
}

// Sign signs a message using an approved PQChain domain.
func (sk *PrivateKey) Sign(
	message []byte,
	purpose domain.Domain,
) ([]byte, error) {
	if sk == nil || sk.key == nil {
		return nil, ErrInvalidKey
	}

	context, ok := purpose.Context()
	if !ok {
		return nil, fmt.Errorf(
			"%w: %q",
			ErrInvalidDomain,
			purpose,
		)
	}

	return sk.key.SignDeterministic(
		message,
		&stdmldsa.Options{Context: context},
	)
}

// Verify verifies a signature using an approved PQChain domain.
func (pk *PublicKey) Verify(
	message []byte,
	signature []byte,
	purpose domain.Domain,
) error {
	if pk == nil || pk.key == nil {
		return ErrInvalidKey
	}

	if len(signature) != SignatureSize {
		return fmt.Errorf(
			"%w: got %d, want %d",
			ErrInvalidSignatureLength,
			len(signature),
			SignatureSize,
		)
	}

	context, ok := purpose.Context()
	if !ok {
		return fmt.Errorf(
			"%w: %q",
			ErrInvalidDomain,
			purpose,
		)
	}

	return stdmldsa.Verify(
		pk.key,
		message,
		signature,
		&stdmldsa.Options{Context: context},
	)
}
