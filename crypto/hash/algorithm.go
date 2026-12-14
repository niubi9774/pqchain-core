package hash

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"hash"
)

// ErrUnknownAlgorithm indicates that a hash algorithm is not registered.
//
// The error is returned for every lookup of an algorithm that the registry
// of the package does not hold.
var ErrUnknownAlgorithm = errors.New("unknown PQChain hash algorithm")

// Algorithm identifies a hash algorithm of the chain.
//
// The identifier of an algorithm never changes and it is never reused. A
// retired algorithm keeps its identifier and it stays in the registry, so
// that the history of the chain stays verifiable.
//
// The identifier 0x00 is the SHA3-256 algorithm of the first generation of
// the chain. The zero value of the type is therefore a registered
// algorithm. A caller must never treat an algorithm as valid without
// asking the registry about it.
type Algorithm uint8

const (
	// AlgSHA3_256 is the SHA3-256 algorithm of the chain.
	//
	// The algorithm is the one of the first generation of the chain. It is
	// marked as legacy. It is kept for the verification of the history of
	// the chain, it is not the target algorithm of the current protocol
	// version.
	AlgSHA3_256 Algorithm = 0x00

	// AlgSHA3_384 is the SHA3-384 algorithm of the chain.
	//
	// The algorithm is the target algorithm of the current protocol
	// version. It is not legacy.
	AlgSHA3_384 Algorithm = 0x01
)

// AlgorithmParams describes the parameters of a hash algorithm.
//
// The structure is exported, a caller may build a value of it. A value that
// a caller built does not hold the parameters that the registry knows, it
// holds the values that the caller chose.
//
// The authoritative parameters of an algorithm come from
// Algorithm.Params(). The value that the function returns is a copy, a
// caller may change it without changing the registry.
type AlgorithmParams struct {
	// ID is the identifier of the algorithm.
	ID Algorithm

	// Name is the name of the algorithm.
	Name string

	// OutputSize is the size of a digest of the algorithm in bytes.
	OutputSize int

	// Rate is the number of bytes that the algorithm absorbs in one
	// Keccak-f[1600] permutation.
	Rate int

	// BlockSize is the block size of the hash.
	//
	// The SHA-3 family is a sponge construction, the block size of the
	// hash is the rate of the sponge. The two values are equal for every
	// algorithm of the family.
	BlockSize int

	// Legacy reports whether the algorithm belongs to a retired generation
	// of the chain.
	//
	// A legacy algorithm stays in the registry for the verification of the
	// history of the chain. It is never the algorithm of the current
	// protocol version.
	Legacy bool
}

// Params returns the parameters of the algorithm.
//
// The function returns ErrUnknownAlgorithm for an algorithm that is not
// registered. The returned parameters are a copy, the caller may change them
// without changing the registry.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (a Algorithm) Params() (AlgorithmParams, error) {
	switch a {
	case AlgSHA3_256:
		return AlgorithmParams{
			ID:         AlgSHA3_256,
			Name:       "SHA3-256",
			OutputSize: 32,
			Rate:       136,
			BlockSize:  136,
			Legacy:     true,
		}, nil

	case AlgSHA3_384:
		return AlgorithmParams{
			ID:         AlgSHA3_384,
			Name:       "SHA3-384",
			OutputSize: 48,
			Rate:       104,
			BlockSize:  104,
			Legacy:     false,
		}, nil

	default:
		return AlgorithmParams{}, fmt.Errorf(
			"%w: the identifier is 0x%02x",
			ErrUnknownAlgorithm,
			uint8(a),
		)
	}
}

// Valid reports whether the algorithm is registered.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (a Algorithm) Valid() bool {
	switch a {
	case AlgSHA3_256, AlgSHA3_384:
		return true

	default:
		return false
	}
}

// AlgorithmFromID returns the algorithm with the given identifier.
//
// The function returns ErrUnknownAlgorithm for an identifier that is not
// registered. The algorithm of the returned value is never the answer of an
// unregistered identifier, a caller must always handle the error.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func AlgorithmFromID(id uint8) (Algorithm, error) {
	algorithm := Algorithm(id)

	if !algorithm.Valid() {
		return algorithm, fmt.Errorf(
			"%w: the identifier is 0x%02x",
			ErrUnknownAlgorithm,
			id,
		)
	}

	return algorithm, nil
}

// NewDigest returns a new hash that implements the standard library
// hash.Hash interface for the algorithm.
//
// The function returns ErrUnknownAlgorithm for an algorithm that is not
// registered. Every call returns an independent hash, a digest holds no
// global state and it never shares anything with another digest.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (a Algorithm) NewDigest() (hash.Hash, error) {
	switch a {
	case AlgSHA3_256:
		return sha3.New256(), nil

	case AlgSHA3_384:
		return sha3.New384(), nil

	default:
		return nil, fmt.Errorf(
			"%w: the identifier is 0x%02x",
			ErrUnknownAlgorithm,
			uint8(a),
		)
	}
}

// Algorithms returns the registered algorithms in ascending identifier order.
//
// The returned slice is independent from the registry, the caller may change
// it. A call never changes the registry.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func Algorithms() []Algorithm {
	return []Algorithm{AlgSHA3_256, AlgSHA3_384}
}

// String returns the name of the algorithm.
//
// An algorithm that is not registered returns a name that holds its
// identifier.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (a Algorithm) String() string {
	params, err := a.Params()
	if err != nil {
		return fmt.Sprintf("PQChain hash algorithm 0x%02x", uint8(a))
	}

	return params.Name
}
