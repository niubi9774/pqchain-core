package keymanager

import "errors"

var (
	// ErrManagerClosed indicates that the manager has been closed.
	ErrManagerClosed = errors.New("PQChain key manager is closed")

	// ErrInvalidID indicates that a key identifier is malformed.
	ErrInvalidID = errors.New("invalid PQChain key identifier")

	// ErrKeyAlreadyUnlocked indicates that the key is already unlocked.
	ErrKeyAlreadyUnlocked = errors.New("PQChain key is already unlocked")

	// ErrKeyNotUnlocked indicates that the key is not currently unlocked.
	ErrKeyNotUnlocked = errors.New("PQChain key is not unlocked")

	// ErrKeyNotFound indicates that the manager does not know the key.
	ErrKeyNotFound = errors.New("PQChain key not found")

	// ErrKeyIDMismatch indicates that the stored keystore ID does not
	// match the requested identifier.
	ErrKeyIDMismatch = errors.New("PQChain keystore ID mismatch")

	// ErrInvalidDirectory indicates that the manager directory is
	// not a secure, ordinary directory.
	ErrInvalidDirectory = errors.New("invalid PQChain key manager directory")

	// ErrInvalidBackupDirectory indicates that the backup directory is
	// missing, is not a secure ordinary directory, or has insecure
	// permissions.
	ErrInvalidBackupDirectory = errors.New("invalid PQChain key backup directory")
)
