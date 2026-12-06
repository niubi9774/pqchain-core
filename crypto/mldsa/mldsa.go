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
	PublicKeySize = 1952
	SignatureSize = 3309
)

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
// The seed must be exactly stdmldsa.PrivateKeySize bytes long. The standard
// library copies the seed, so the caller's buffer is left unchanged.
//
// Every failure is reported as an error that satisfies
// errors.Is(err, ErrInvalidKey).
func NewPrivateKeyFromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) != stdmldsa.PrivateKeySize {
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

// Bytes returns a copy of the public key encoding.
func (pk *PublicKey) Bytes() []byte {
	if pk == nil || pk.key == nil {
		return nil
	}

	return append([]byte(nil), pk.key.Bytes()...)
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
