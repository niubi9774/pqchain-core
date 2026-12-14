package transaction

import "errors"

var (
	// ErrInvalidVersion indicates that the protocol version of a
	// transaction is not supported.
	ErrInvalidVersion = errors.New("invalid PQChain transaction version")

	// ErrInvalidChainID indicates that the chain identifier of a
	// transaction is malformed.
	ErrInvalidChainID = errors.New("invalid PQChain transaction chain ID")

	// ErrInvalidAddress indicates that an address of a transaction is
	// invalid.
	ErrInvalidAddress = errors.New("invalid PQChain transaction address")

	// ErrInvalidNonce indicates that the nonce of a transaction is
	// invalid. The protocol has no invalid nonce value yet.
	ErrInvalidNonce = errors.New("invalid PQChain transaction nonce")

	// ErrInvalidAmount indicates that the amount of a transaction is
	// invalid.
	ErrInvalidAmount = errors.New("invalid PQChain transaction amount")

	// ErrInvalidFee indicates that the fee of a transaction is invalid.
	// The protocol has no invalid fee value yet.
	ErrInvalidFee = errors.New("invalid PQChain transaction fee")

	// ErrInvalidExpiration indicates that the expiration height of a
	// transaction is invalid.
	ErrInvalidExpiration = errors.New("invalid PQChain transaction expiration")

	// ErrInvalidPublicKey indicates that the public key of a signed
	// transaction is invalid.
	ErrInvalidPublicKey = errors.New("invalid PQChain transaction public key")

	// ErrInvalidSignature indicates that the signature of a signed
	// transaction is invalid.
	ErrInvalidSignature = errors.New("invalid PQChain transaction signature")

	// ErrNilTransaction indicates that a nil transaction was validated.
	ErrNilTransaction = errors.New("nil PQChain transaction")

	// ErrInvalidEncoding indicates that the canonical binary encoding of a
	// transaction is malformed.
	ErrInvalidEncoding = errors.New("invalid PQChain transaction encoding")

	// ErrInvalidEncodingLength indicates that the length of the canonical
	// binary encoding of a transaction is invalid.
	ErrInvalidEncodingLength = errors.New("invalid PQChain transaction encoding length")

	// ErrPublicKeyAddressMismatch indicates that the address derived from the
	// public key of a signed transaction does not match its sender.
	ErrPublicKeyAddressMismatch = errors.New("PQChain public key address mismatch")

	// ErrInvalidTransactionID indicates that the textual representation of a
	// transaction identifier is malformed.
	ErrInvalidTransactionID = errors.New("invalid PQChain transaction ID")

	// ErrNilTransactionID indicates that a nil transaction identifier was
	// parsed.
	ErrNilTransactionID = errors.New("nil PQChain transaction ID")

	// ErrTransactionIDMismatch indicates that the expected transaction
	// identifier does not match the identifier of the signed transaction.
	ErrTransactionIDMismatch = errors.New("PQChain transaction ID mismatch")
)
