// Package protocol holds the registry of the protocol versions of PQChain.
//
// The package binds every protocol version to the rules that the version
// uses. A binding names the hash algorithm of the version and the version of
// the wire format of a transaction.
//
// The package keeps three notions apart.
//
// A protocol version names a combination of the rules of the chain. It is
// not the version of an encoding and it is not the identifier of a hash
// algorithm.
//
// A transaction format version names the wire format of an encoded
// transaction. The crypto/transaction package owns the encoding itself, the
// package owns the version of that encoding that a protocol version uses.
//
// A hash domain version names the encoding and the framing of a hash
// domain. The crypto/hash package owns the domains and their prefixes.
//
// A higher protocol version does not imply a higher version of the other two
// notions. The second version of the protocol uses SHA3-384 and it keeps
// the first version of the transaction format.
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

	// ErrUnsupportedTxFormatVersion indicates that a transaction format
	// version is not registered.
	ErrUnsupportedTxFormatVersion = errors.New(
		"unsupported PQChain transaction format version",
	)

	// ErrTxFormatMismatch indicates that a registered protocol version does
	// not use the given transaction format version.
	ErrTxFormatMismatch = errors.New(
		"PQChain transaction format does not match the protocol version",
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
	// The version uses SHA3-256 and it uses the first version of the
	// transaction wire format.
	V1 ProtocolVersion = 1

	// V2 is the second version of the PQChain protocol.
	//
	// The version uses SHA3-384 and it uses the first version of the
	// transaction wire format.
	//
	// The higher number of the protocol version does not change the wire
	// format of a transaction. The second version of the protocol is not
	// the second version of the transaction format.
	V2 ProtocolVersion = 2
)

// TxFormatVersion identifies a version of the wire format of a transaction.
//
// The identifier of a version never changes and it is never reused. A
// retired version keeps its identifier and it stays in the registry, so that
// the history of the chain stays verifiable.
//
// The identifier 0 is not registered. The zero value of the type is
// therefore not a valid version.
//
// The type is distinct from the type of a protocol version. A protocol
// version binds a transaction format version, the two numbers are not
// interchangeable and a caller must never convert one into the other.
//
// The package owns the type. The crypto/transaction package owns the
// encoding itself, the package does not depend on it and it does not hold
// a copy of its constants. The two packages keep the same numbering and a
// test of this package checks that they agree.
type TxFormatVersion uint8

const (
	// TxFormatV1 is the first version of the wire format of a transaction.
	//
	// The version is the format that the crypto/transaction package
	// encodes. The identifier of the version is 1.
	TxFormatV1 TxFormatVersion = 1
)

// bindings returns the hash algorithm and the transaction format version
// that the protocol version binds.
//
// The last result reports whether the version is registered. When it is
// false the two other results hold no meaning and the caller must not use
// them.
//
// The helper is the single place where the mapping of a version to its
// rules is written. It builds no list, the exported functions of the
// package use it so that a check never allocates a slice.
//
// The helper holds no global state. It may be called by several goroutines
// at the same time.
func (v ProtocolVersion) bindings() (hash.Algorithm, TxFormatVersion, bool) {
	switch v {
	case V1:
		return hash.AlgSHA3_256, TxFormatV1, true

	case V2:
		return hash.AlgSHA3_384, TxFormatV1, true

	default:
		return 0, 0, false
	}
}

// HashAlgorithm returns the hash algorithm that the protocol version binds.
//
// The second result reports whether the version is registered. When it is
// false the algorithm holds no meaning and the caller must not use it.
//
// A caller must always read the second result. The zero value of the
// algorithm type is the SHA3-256 algorithm of the first generation of the
// chain, so the returned algorithm alone does not tell a caller whether the
// version is registered.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (v ProtocolVersion) HashAlgorithm() (hash.Algorithm, bool) {
	algorithm, _, ok := v.bindings()

	return algorithm, ok
}

// TxFormat returns the transaction format version that the protocol version
// binds.
//
// The second result reports whether the version is registered. When it is
// false the format version holds no meaning and the caller must not use it.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (v ProtocolVersion) TxFormat() (TxFormatVersion, bool) {
	_, format, ok := v.bindings()

	return format, ok
}

// Bindings returns the hash algorithm and the transaction format version
// that the protocol version binds.
//
// The function returns ErrUnsupportedProtocolVersion for a version that is
// not registered. It never falls back to the first version of the protocol
// and it never guesses a default algorithm.
//
// The two results hold no meaning when the function returns an error. The
// caller must always read the error.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (v ProtocolVersion) Bindings() (hash.Algorithm, TxFormatVersion, error) {
	algorithm, format, ok := v.bindings()
	if !ok {
		return 0, 0, fmt.Errorf(
			"%w: the version is %d",
			ErrUnsupportedProtocolVersion,
			uint8(v),
		)
	}

	return algorithm, format, nil
}

// AllowedAlgorithms returns the hash algorithms that the version accepts.
//
// The list of a registered version holds exactly one entry. The mapping of a
// version to an algorithm is single valued, a version never accepts two
// algorithms. The list of a version that is not registered is empty.
//
// The function is a convenience over HashAlgorithm(). A caller that needs
// the transaction format version of a version asks TxFormat().
//
// The returned slice is independent from the registry, the caller may change
// it. A call never changes the registry.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (v ProtocolVersion) AllowedAlgorithms() []hash.Algorithm {
	algorithm, ok := v.HashAlgorithm()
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
	_, _, ok := v.bindings()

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
	expected, _, ok := v.bindings()
	if !ok {
		return fmt.Errorf(
			"%w: the version is %d",
			ErrUnsupportedProtocolVersion,
			uint8(v),
		)
	}

	// The validity of an algorithm comes from the registry of the
	// crypto/hash package. The zero value of the type is the SHA3-256
	// algorithm of the first generation of the chain, a comparison of the
	// algorithm against zero would reject a valid algorithm.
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

// ValidateTxFormat checks that the version accepts the given transaction
// format version.
//
// The function returns ErrUnsupportedProtocolVersion for a version that is
// not registered, ErrUnsupportedTxFormatVersion for a format version that is
// not registered, and ErrTxFormatMismatch for a registered version that does
// not use the given format version.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (v ProtocolVersion) ValidateTxFormat(format TxFormatVersion) error {
	_, expected, ok := v.bindings()
	if !ok {
		return fmt.Errorf(
			"%w: the version is %d",
			ErrUnsupportedProtocolVersion,
			uint8(v),
		)
	}

	if !format.Valid() {
		return fmt.Errorf(
			"%w: the identifier is %d",
			ErrUnsupportedTxFormatVersion,
			uint8(format),
		)
	}

	if format == expected {
		return nil
	}

	return fmt.Errorf(
		"%w: the version %s uses %s, not %s",
		ErrTxFormatMismatch,
		v,
		expected,
		format,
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

// TxFormatVersions returns the registered transaction format versions in
// ascending identifier order.
//
// The returned slice is independent from the registry, the caller may change
// it. A call never changes the registry.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func TxFormatVersions() []TxFormatVersion {
	return []TxFormatVersion{TxFormatV1}
}

// Valid reports whether the transaction format version is registered.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (f TxFormatVersion) Valid() bool {
	switch f {
	case TxFormatV1:
		return true

	default:
		return false
	}
}

// String returns the name of the transaction format version.
//
// The name of a transaction format version differs from the name of a
// protocol version, so that the two kinds of version never look alike in a
// message.
//
// A version that is not registered returns a name that holds its
// identifier.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (f TxFormatVersion) String() string {
	switch f {
	case TxFormatV1:
		return "TxFormatV1"

	default:
		return fmt.Sprintf(
			"PQChain transaction format version %d",
			uint8(f),
		)
	}
}
