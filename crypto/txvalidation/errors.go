package txvalidation

import "errors"

var (
	// ErrNilValidator indicates that a nil validator was used.
	ErrNilValidator = errors.New("nil PQChain transaction validator")

	// ErrInvalidConfig indicates that the configuration of a validator is
	// invalid.
	ErrInvalidConfig = errors.New("invalid PQChain transaction validator configuration")

	// ErrChainIDMismatch indicates that the chain identifier of a
	// transaction does not match the one of the validator.
	ErrChainIDMismatch = errors.New("PQChain transaction chain ID mismatch")
)
