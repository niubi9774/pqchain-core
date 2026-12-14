package wallet

import "errors"

var (
	ErrManagerClosed      = errors.New("PQChain wallet manager is closed")
	ErrWalletClosed       = errors.New("PQChain wallet is closed")
	ErrInvalidID          = errors.New("invalid PQChain wallet ID")
	ErrInvalidWallet      = errors.New("invalid PQChain wallet")
	ErrUnsupportedVersion = errors.New("unsupported PQChain wallet version")
	ErrWalletNotFound     = errors.New("PQChain wallet not found")
	ErrWalletAlreadyOpen  = errors.New("PQChain wallet is already open")
	ErrWalletInUse        = errors.New("PQChain wallet is currently open")
	ErrFileTooLarge       = errors.New("PQChain wallet file too large")
	ErrInvalidDirectory   = errors.New("invalid PQChain wallet directory")
	ErrStorageSymlink     = errors.New("PQChain wallet storage path is a symbolic link")
	ErrStorageNotRegular  = errors.New("PQChain wallet storage path is not a regular file")
	ErrInsecureFileMode   = errors.New("PQChain wallet file permissions are insecure")
	ErrUnknownWalletEntry = errors.New("unknown entry in PQChain wallet directory")

	// ErrKeyNotAssociated indicates that an account has no key for the
	// requested purpose.
	ErrKeyNotAssociated = errors.New("PQChain wallet account has no key for this purpose")

	// ErrKeyPurposeMismatch indicates that the key of an account does not
	// have the purpose that was requested.
	ErrKeyPurposeMismatch = errors.New("PQChain wallet key purpose does not match the requested purpose")

	// ErrKeyAlreadyAssociated indicates that an account already has a key
	// for the requested purpose.
	ErrKeyAlreadyAssociated = errors.New("PQChain wallet account already has a key for this purpose")

	// ErrUnsupportedKeyPurpose indicates that a key purpose cannot be
	// associated with an account.
	ErrUnsupportedKeyPurpose = errors.New("unsupported PQChain wallet key purpose")

	// ErrAccountHasKeys indicates that an account still references keys and
	// therefore cannot be deleted.
	ErrAccountHasKeys = errors.New("PQChain wallet account is associated with a key")

	// ErrTransactionSenderMismatch indicates that the sender of a
	// transaction is not the address that belongs to the key of the account.
	ErrTransactionSenderMismatch = errors.New("PQChain wallet transaction sender does not match the account key")
)
