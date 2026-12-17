package keystore

import (
	"bytes"
	"sync"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
)

// noCopy is recognized by go vet's copylocks analyzer.
// Key must not be copied after first use.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// Key is an in-memory ML-DSA-65 signing key restricted to one purpose.
//
// A Key must not be copied after first use. Its methods are safe for
// concurrent use.
//
// Destroy is a synchronization barrier: it waits for operations already
// holding the read lock to finish. Once Destroy returns, subsequent
// operations cannot use the private key.
//
// Destroy drops references held by this package. It cannot guarantee
// erasure of private key material retained internally by the Go runtime
// or the standard library.
type Key struct {
	noCopy noCopy
	mu     sync.RWMutex

	destroyed bool
	sk        *mldsa.PrivateKey
	purpose   Purpose
	publicKey []byte
}

// newKey constructs a Key and takes ownership of sk.
//
// The supplied public key must match the public key derived from sk.
// The caller must not use or mutate sk after ownership is transferred.
func newKey(
	sk *mldsa.PrivateKey,
	purpose Purpose,
	publicKey []byte,
) (*Key, error) {
	if sk == nil {
		return nil, mldsa.ErrInvalidKey
	}

	if !purpose.Valid() {
		return nil, ErrInvalidPurpose
	}

	derivedPublicKey := sk.PublicKey().Bytes()
	if len(derivedPublicKey) != PublicKeySize ||
		len(publicKey) != PublicKeySize ||
		!bytes.Equal(derivedPublicKey, publicKey) {
		return nil, ErrKeyMismatch
	}

	return &Key{
		sk:        sk,
		purpose:   purpose,
		publicKey: cloneBytes(publicKey),
	}, nil
}

// Sign signs message only when d matches the Key's authorized purpose.
func (k *Key) Sign(message []byte, d domain.Domain) ([]byte, error) {
	if k == nil {
		return nil, ErrKeyDestroyed
	}

	k.mu.RLock()
	defer k.mu.RUnlock()

	if k.destroyed || k.sk == nil {
		return nil, ErrKeyDestroyed
	}

	if !d.Valid() {
		return nil, mldsa.ErrInvalidDomain
	}

	expectedDomain, ok := k.purpose.Domain()
	if !ok {
		return nil, ErrInvalidPurpose
	}

	if d != expectedDomain {
		return nil, ErrPurposeMismatch
	}

	return k.sk.Sign(message, d)
}

// Verify verifies signature only when d matches the Key's authorized purpose.
func (k *Key) Verify(
	message []byte,
	signature []byte,
	d domain.Domain,
) error {
	if k == nil {
		return ErrKeyDestroyed
	}

	k.mu.RLock()
	defer k.mu.RUnlock()

	if k.destroyed || k.sk == nil {
		return ErrKeyDestroyed
	}

	if !d.Valid() {
		return mldsa.ErrInvalidDomain
	}

	expectedDomain, ok := k.purpose.Domain()
	if !ok {
		return ErrInvalidPurpose
	}

	if d != expectedDomain {
		return ErrPurposeMismatch
	}

	publicKey, err := mldsa.NewPublicKey(k.publicKey)
	if err != nil {
		return err
	}

	return publicKey.Verify(message, signature, d)
}

// PublicKey returns an independent copy of the encoded public key.
//
// It returns nil for a nil or destroyed Key.
func (k *Key) PublicKey() []byte {
	if k == nil {
		return nil
	}

	k.mu.RLock()
	defer k.mu.RUnlock()

	if k.destroyed {
		return nil
	}

	return cloneBytes(k.publicKey)
}

// Purpose returns the Key's authorized purpose.
//
// Purpose remains available after Destroy because it is non-secret metadata.
// A nil Key returns the empty purpose.
func (k *Key) Purpose() Purpose {
	if k == nil {
		return ""
	}

	k.mu.RLock()
	defer k.mu.RUnlock()

	return k.purpose
}

// ParameterSet returns the identity of the parameter set of the key.
//
// The identity is read from the private key material that the key holds. The
// key stores no identity of its own, so it cannot report an identity that
// disagrees with the key material it carries.
//
// The function performs no cryptographic operation. It neither generates a
// key, nor signs, nor verifies.
//
// A nil key, a destroyed key, and a key that holds no key material report
// no parameter set.
func (k *Key) ParameterSet() mldsa.ParameterSet {
	if k == nil {
		return mldsa.ParameterSetUnknown
	}

	k.mu.RLock()
	defer k.mu.RUnlock()

	if k.destroyed || k.sk == nil {
		return mldsa.ParameterSetUnknown
	}

	return k.sk.ParameterSet()
}

// Destroy prevents future signing and verification operations.
//
// It is safe to call Destroy multiple times and safe to call it on a nil Key.
// It waits for operations already holding the read lock to finish.
func (k *Key) Destroy() {
	if k == nil {
		return
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	if k.destroyed {
		return
	}

	k.destroyed = true
	zeroize(k.publicKey)

	k.publicKey = nil
	k.sk = nil
}
