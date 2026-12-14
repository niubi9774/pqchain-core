// Package hash defines the domain separated hashes of PQChain.
//
// Every hash of the chain carries a domain separation prefix. The prefix
// names the purpose of the hash, it keeps the hash of one purpose apart
// from the hash of another purpose even when both hash the same bytes.
//
// The package holds no global state. Its functions may be called by several
// goroutines at the same time.
package hash

import (
	"crypto/sha3"
	"hash"
)

// HashSize is the size of a hash in bytes.
const HashSize = 32

// Hash is a SHA3-256 hash that carries a domain separation prefix.
//
// The hash is a plain array of bytes. Two hashes are equal when their bytes
// are equal.
type Hash [HashSize]byte

// The domain separation prefixes of the chain.
//
// Every prefix ends with a zero byte. The zero byte ends the prefix, a
// prefix never runs into the payload that follows it.
const (
	// BlockHashPrefix separates the hash of a block header.
	BlockHashPrefix = "PQCHAIN-BLOCK-HASH-V1\x00"

	// MerkleLeafPrefix separates the hash of a leaf of a transaction merkle
	// tree.
	MerkleLeafPrefix = "PQCHAIN-MERKLE-LEAF-V1\x00"

	// MerkleNodePrefix separates the hash of an inner node of a transaction
	// merkle tree.
	MerkleNodePrefix = "PQCHAIN-MERKLE-NODE-V1\x00"

	// MerklePromotePrefix separates the hash that promotes a lone child of
	// a transaction merkle tree.
	MerklePromotePrefix = "PQCHAIN-MERKLE-PROMOTE-V1\x00"

	// MerkleEmptyPrefix separates the hash of an empty transaction merkle
	// tree.
	MerkleEmptyPrefix = "PQCHAIN-MERKLE-EMPTY-V1\x00"

	// SMTLeafPrefix separates the hash of a leaf of the state tree.
	SMTLeafPrefix = "PQCHAIN-SMT-LEAF-V1\x00"

	// SMTNodePrefix separates the hash of an inner node of the state tree.
	SMTNodePrefix = "PQCHAIN-SMT-NODE-V1\x00"

	// SMTEmptyPrefix separates the hash of an empty subtree of the state
	// tree.
	SMTEmptyPrefix = "PQCHAIN-SMT-EMPTY-V1\x00"
)

// New returns a hash that hashes the given prefix followed by the bytes
// written to it.
//
// The prefix is written to the hash when it is created. A call of Reset
// writes the prefix again, the prefix of a hash never changes.
//
// Every call of New returns an independent hash. A hash holds no global
// state, it never shares anything with another hash.
//
// A single hash is not safe for concurrent use. A caller that writes to a
// hash from several goroutines at the same time must protect the hash
// itself. The function Sum256 may be called by several goroutines at the
// same time.
func New(prefix string) hash.Hash {
	digest := sha3.New256()
	digest.Write([]byte(prefix))

	return &domainHash{
		prefix: []byte(prefix),
		digest: digest,
	}
}

// Sum256 returns the SHA3-256 hash of the given prefix followed by the
// given payloads.
//
// The payloads are written in the order they are given. A payload that is
// nil hashes as no bytes at all.
//
// The function holds no global state. It may be called by several
// goroutines at the same time.
//
// The payloads are not modified.
func Sum256(prefix string, payloads ...[]byte) Hash {
	digest := New(prefix)

	for _, payload := range payloads {
		digest.Write(payload)
	}

	var sum Hash
	digest.Sum(sum[:0])

	return sum
}

// The hash returned by New keeps the domain separation prefix it was
// created with.
type domainHash struct {
	// prefix is the domain separation prefix of the hash. The bytes are
	// written again every time the hash is reset.
	prefix []byte

	// digest is the SHA3-256 hash the bytes are written to.
	digest hash.Hash
}

// The hash of the package implements the hash interface.
var _ hash.Hash = (*domainHash)(nil)

// Write adds the given bytes to the hash.
func (d *domainHash) Write(payload []byte) (int, error) {
	return d.digest.Write(payload)
}

// Sum appends the hash of the bytes written so far to the given slice.
//
// The call does not change the bytes written to the hash.
func (d *domainHash) Sum(target []byte) []byte {
	return d.digest.Sum(target)
}

// Reset clears the bytes written to the hash.
//
// The domain separation prefix is written again, the hash stands for the
// prefix alone.
func (d *domainHash) Reset() {
	d.digest.Reset()
	d.digest.Write(d.prefix)
}

// Size returns the number of bytes the hash produces.
func (d *domainHash) Size() int {
	return d.digest.Size()
}

// BlockSize returns the block size of the hash.
func (d *domainHash) BlockSize() int {
	return d.digest.BlockSize()
}
