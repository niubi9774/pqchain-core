package account

import "errors"

var (
	ErrManagerClosed      = errors.New("PQChain account manager is closed")
	ErrInvalidID          = errors.New("invalid PQChain account ID")
	ErrInvalidAccount     = errors.New("invalid PQChain account")
	ErrUnsupportedVersion = errors.New("unsupported PQChain account version")
	ErrFileTooLarge       = errors.New("PQChain account file too large")
	ErrStorageSymlink     = errors.New("PQChain account storage path is a symbolic link")
	ErrStorageNotRegular  = errors.New("PQChain account storage path is not a regular file")
	ErrInsecureFileMode   = errors.New("PQChain account file permissions are insecure")
	ErrInvalidDirectory   = errors.New("invalid PQChain account directory")
)
