package mldsa

import (
	stdmldsa "crypto/mldsa"
	"errors"
	"fmt"
)

// ErrUnknownParameterSet indicates that an ML-DSA parameter set is not
// registered.
//
// The error is returned for every lookup of a parameter set that the
// registry of the package does not hold.
var ErrUnknownParameterSet = errors.New("unknown ML-DSA parameter set")

// ParameterSet identifies an ML-DSA parameter set.
//
// The identifier 0x00 is not registered. The zero value of the type is
// therefore an invalid parameter set and it fails closed: Valid reports
// false for it, String returns "unknown" for it, and ParameterSetFromString
// never returns it without an error.
//
// The zero value exists so that an uninitialised value is distinguishable
// from a real identity. A caller must never treat a parameter set as valid
// without asking Valid.
//
// The identifier of a parameter set never changes and it is never reused.
type ParameterSet uint8

const (
	// ParameterSetUnknown is the zero value of the type.
	//
	// It is not a registered parameter set.
	ParameterSetUnknown ParameterSet = iota

	// ParameterSetMLDSA65 is the ML-DSA-65 parameter set defined in
	// FIPS 204.
	//
	// It is the only parameter set that the production code of PQChain
	// supports. The constant names the algorithm, it does not authorise
	// it: a caller that acts on the identity must still ask the protocol
	// whether the parameter set is allowed.
	ParameterSetMLDSA65
)

// Valid reports whether the parameter set is registered.
//
// An unregistered parameter set, including the zero value, is not valid.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (p ParameterSet) Valid() bool {
	switch p {
	case ParameterSetMLDSA65:
		return true

	default:
		return false
	}
}

// String returns the canonical name of the parameter set.
//
// A registered parameter set returns a stable name. An unregistered
// parameter set returns "unknown", which is not the name of any algorithm
// and which carries no numeric information.
//
// A caller that needs the value of an unregistered parameter set formats
// it as fmt.Sprintf("0x%02x", uint8(p)). A diagnostic string must never
// be used as an algorithm name.
//
// The function is not the inverse of ParameterSetFromString: for an
// unregistered parameter set, String returns "unknown" and
// ParameterSetFromString("unknown") reports an error.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func (p ParameterSet) String() string {
	switch p {
	case ParameterSetMLDSA65:
		return "ml-dsa-65"

	default:
		return "unknown"
	}
}

// ParameterSetFromString returns the parameter set with the given canonical
// name.
//
// The function recognises the canonical names of the registered parameter
// sets only. The comparison is case sensitive, the function trims no
// whitespace, and it accepts no alias. An unknown name returns
// ErrUnknownParameterSet and ParameterSetUnknown.
//
// The function identifies a parameter set, it does not authorise it. A
// caller that acts on the result must still ask the protocol whether the
// parameter set is allowed at the current height.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
func ParameterSetFromString(s string) (ParameterSet, error) {
	switch s {
	case ParameterSetMLDSA65.String():
		return ParameterSetMLDSA65, nil

	default:
		return ParameterSetUnknown, fmt.Errorf(
			"%w: %q",
			ErrUnknownParameterSet,
			s,
		)
	}
}

// parameterSetOf returns the PQChain identity of a standard library
// parameter set.
//
// The function is the only place where the standard library and this
// package agree on a parameter set. A standard library parameter set that
// this package does not register returns ParameterSetUnknown.
//
// The standard library documents that the values of MLDSA44, MLDSA65 and
// MLDSA87 are stable and usable for equality checks and switch statements,
// so the comparison below is on documented behaviour and not on an internal
// representation.
//
// The function reads the identity of key material, it never selects an
// algorithm. There is deliberately no counterpart that maps a PQChain
// identity to a standard library parameter set: the production entry
// points of this package select ML-DSA-65 themselves.
func parameterSetOf(params stdmldsa.Parameters) ParameterSet {
	switch params {
	case stdmldsa.MLDSA65():
		return ParameterSetMLDSA65

	case stdmldsa.MLDSA44(), stdmldsa.MLDSA87():
		// The package does not register ML-DSA-44 and ML-DSA-87. The
		// cases are listed so that the closed mapping stays readable and
		// so that a future registration has to change this function.
		return ParameterSetUnknown

	default:
		return ParameterSetUnknown
	}
}
