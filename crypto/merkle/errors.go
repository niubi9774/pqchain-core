package merkle

import "errors"

var (
	// ErrInvalidTransaction indicates that a transaction of a merkle tree
	// could not be encoded.
	ErrInvalidTransaction = errors.New("invalid PQChain transaction for merkle tree")

	// ErrInvalidProof indicates that a merkle proof does not hold.
	ErrInvalidProof = errors.New("invalid PQChain merkle proof")

	// ErrInvalidLeafCount indicates that the leaf count of a merkle proof
	// is invalid.
	ErrInvalidLeafCount = errors.New("invalid PQChain merkle proof leaf count")

	// ErrIndexOutOfRange indicates that the index of a merkle proof is not
	// the index of a transaction of the tree.
	ErrIndexOutOfRange = errors.New("PQChain merkle proof index out of range")

	// ErrSiblingMismatch indicates that the siblings of a merkle proof do
	// not match the tree the proof claims.
	ErrSiblingMismatch = errors.New("PQChain merkle proof sibling mismatch")

	// ErrRootMismatch indicates that a merkle proof does not lead to the
	// expected root.
	ErrRootMismatch = errors.New("PQChain merkle proof root mismatch")
)
