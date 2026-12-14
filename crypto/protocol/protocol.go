// Package protocol holds the registry of the protocol versions of PQChain.
//
// The package maps every protocol version to the hash algorithm that the
// version uses. The mapping is single valued, a version never accepts two
// algorithms and an algorithm never belongs to two versions.
//
// The package holds no global state. Its functions may be called by several
// goroutines at the same time.
package protocol

import (
	"errors"
	"fmt"

	"github.com/pqchain/pqchain/crypto/hash"
)

var (
	// ErrUnsupportedProtocolVersion indicates that a protocol version is not
	// registered.
	ErrUnsupportedProtocolVersion = errors.New("unsupported PQChain protocol version")

	// ErrUnknownHashAlgorithm indicates that a hash algorithm is not
	// registered.
	//
	// The error is the one of the crypto/hash package. It is re-exported so
	// that a caller of this package handles every failure of the registry
	// with this package alone.
	ErrUnknownHashAlgorithm = hash.ErrUnknownAlgorithm

	// ErrHashAlgorithmMismatch indicates that a registered protocol version
	// does not use the given hash algorithm.
	ErrHashAlgorithmMismatch = errors.New(
		"PQChain hash algorithm does not match the protocol version",
	)
)

// ProtocolVersion identifies a version of the PQChain protocol.
//
// The identifier of a version never changes and it is never reused. A
// retired version keeps its identifier and it stays in the registry, so that
// the history of the chain stays verifiable.
//
// The identifier 0 is not registered. The zero value of the type is
// therefore not a valid version.
type ProtocolVersion uint8

const (
	// V1 is the first version of the PQChain protocol.
	//
	// The version uses SHA3-256.
	V1 ProtocolVersion = 1

	// V2 is the second version of the PQChain protocol.
	//
	// The version uses SHA3-384.
	V2 ProtocolVersion = 2
)

// hashAlgorithm returns the hash algorithm that the version uses.
//
// The second result reports whether the version is registered. When it is
// false the algorithm holds no meaning and the caller must not use it.
//
// The helper is the single place where the mapping of a version to an
// algorithm is written. It builds no list, the exported functions of the
// package use it so that a check never allocates a slice of algorithms.
//
// The helper holds no global state. It may be called by several goroutines
// at the same time.
func (v ProtocolVersion) hashAlgorithm() (hash.Algorithm, bool) {
	switch v {
	case V1:
		return hash.AlgSHA3_256, true

	case V2:
		return hash.AlgSHA3_384, true

	default:
		return 0, false
	}
}

// AllowedAlgorithms returns the hash algorithms that the version accepts.
//
// The list of a registered version holds exactly one entry. The mapping of a
// version to an algorithm is single valued, a version never accepts two
// algorithms. The list of a version that is not registered is empty.
//
// The returned slice is independent from the registry, the caller may change
// it. A call never changes the registry.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (v ProtocolVersion) AllowedAlgorithms() []hash.Algorithm {
	algorithm, ok := v.hashAlgorithm()
	if !ok {
		return nil
	}

	return []hash.Algorithm{algorithm}
}

// Valid reports whether the version is registered.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (v ProtocolVersion) Valid() bool {
	_, ok := v.hashAlgorithm()

	return ok
}

// Validate checks that the version accepts the given hash algorithm.
//
// The function returns ErrUnsupportedProtocolVersion for a version that is
// not registered, ErrUnknownHashAlgorithm for an algorithm that is not
// registered, and ErrHashAlgorithmMismatch for a registered version that
// does not use the given algorithm.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (v ProtocolVersion) Validate(algorithm hash.Algorithm) error {
	expected, ok := v.hashAlgorithm()
	if !ok {
		return fmt.Errorf(
			"%w: the version is %d",
			ErrUnsupportedProtocolVersion,
			uint8(v),
		)
	}

	if !algorithm.Valid() {
		return fmt.Errorf(
			"%w: the identifier is 0x%02x",
			ErrUnknownHashAlgorithm,
			uint8(algorithm),
		)
	}

	if algorithm == expected {
		return nil
	}

	return fmt.Errorf(
		"%w: the version %s uses %s, not %s",
		ErrHashAlgorithmMismatch,
		v,
		expected,
		algorithm,
	)
}

// Versions returns the registered protocol versions in ascending order.
//
// The returned slice is independent from the registry, the caller may change
// it. A call never changes the registry.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func Versions() []ProtocolVersion {
	return []ProtocolVersion{V1, V2}
}

// String returns the name of the version.
//
// A version that is not registered returns a name that holds its
// identifier.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (v ProtocolVersion) String() string {
	switch v {
	case V1:
		return "V1"

	case V2:
		return "V2"

	default:
		return fmt.Sprintf("PQChain protocol version %d", uint8(v))
	}
}
