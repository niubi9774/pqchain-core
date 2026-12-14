package txpolicy

import "errors"

var (
	// ErrNilValidator indicates that a nil validator was used.
	ErrNilValidator = errors.New("nil PQChain transaction policy validator")

	// ErrNilSnapshot indicates that a nil state snapshot was used.
	ErrNilSnapshot = errors.New("nil PQChain state snapshot")

	// ErrInvalidConfig indicates that the configuration of a validator is
	// invalid.
	ErrInvalidConfig = errors.New("invalid PQChain transaction policy configuration")

	// ErrExpiredTransaction indicates that the expiration height of a
	// transaction is below the height that is used to check whether the
	// transaction is expired.
	//
	// The height is the height of the snapshot for Validate, and the
	// explicit validation height for ValidateAtHeight.
	ErrExpiredTransaction = errors.New("PQChain transaction expired")

	// ErrSenderAccountNotFound indicates that the account of the sender of
	// a transaction does not exist in the snapshot.
	ErrSenderAccountNotFound = errors.New("PQChain sender account not found")

	// ErrNonceMismatch indicates that the nonce of a transaction does not
	// equal the nonce the account of its sender expects.
	ErrNonceMismatch = errors.New("PQChain transaction nonce mismatch")

	// ErrNonceExhausted indicates that the nonce of the account of the
	// sender of a transaction is exhausted.
	ErrNonceExhausted = errors.New("PQChain account nonce exhausted")

	// ErrFeeBelowMinimum indicates that the fee of a transaction is below
	// the minimum fee of the validator.
	ErrFeeBelowMinimum = errors.New("PQChain transaction fee below the minimum")

	// ErrAmountFeeOverflow indicates that the amount and the fee of a
	// transaction do not fit in an unsigned integer.
	ErrAmountFeeOverflow = errors.New("PQChain transaction amount and fee overflow")

	// ErrInsufficientBalance indicates that the balance of the account of
	// the sender of a transaction does not cover its amount and its fee.
	ErrInsufficientBalance = errors.New("PQChain insufficient account balance")

	// ErrSnapshotRead indicates that the state of the chain could not be
	// read from the snapshot.
	ErrSnapshotRead = errors.New("PQChain state snapshot read error")
)
