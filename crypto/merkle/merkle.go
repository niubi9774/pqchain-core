// Package merkle implements the transaction merkle tree of PQChain.
//
// The tree commits to an ordered list of signed transactions. The root of the
// tree is the commitment a block carries. A proof shows that a single
// transaction is a leaf of the tree.
//
// Every hash of the tree carries a domain separation prefix of the crypto/hash
// package. The leaf, the inner node, the promoted node, and the empty tree
// have a prefix of their own.
//
// The package holds no global state. Its functions may be called by several
// goroutines at the same time.
package merkle

import (
	"fmt"

	"github.com/pqchain/pqchain/crypto/hash"
	"github.com/pqchain/pqchain/crypto/transaction"
)

// LeafHash returns the merkle leaf hash of the given signed transaction.
//
// The hash is SHA3-256 over the domain separation prefix of the merkle leaf
// followed by the canonical binary encoding of the signed transaction. The
// encoding holds the transaction, the public key, and the signature.
//
// The leaf hash is not the hash of the transaction. The transaction carries a
// hash of its own with a prefix of its own.
//
// The function returns an error that matches ErrInvalidTransaction when the
// transaction cannot be encoded. The signed transaction is not modified.
//
// The function holds no global state. It may be called by several goroutines
// at the same time.
func LeafHash(tx *transaction.SignedTransaction) (hash.Hash, error) {
	encoded, err := tx.MarshalBinary()
	if err != nil {
		return hash.Hash{}, fmt.Errorf("%w: %w", ErrInvalidTransaction, err)
	}

	return hash.Sum256(hash.MerkleLeafPrefix, encoded), nil
}

// Root returns the merkle root of the given signed transactions.
//
// The transactions keep the order they are given in. A transaction that
// appears more than once is kept, the tree holds every entry of the list.
//
// The root of an empty list is the root of the empty tree. The root of a
// single transaction is the leaf hash of that transaction.
//
// The function returns an error that matches ErrInvalidTransaction when a
// transaction cannot be encoded. It never skips a transaction and it never
// returns a partial root.
//
// The function holds no global state. It may be called by several goroutines
// at the same time.
func Root(txs []*transaction.SignedTransaction) (hash.Hash, error) {
	levels, err := buildLevels(txs)
	if err != nil {
		return hash.Hash{}, err
	}

	if len(levels) == 0 {
		return EmptyRoot(), nil
	}

	root := levels[len(levels)-1]

	return root[0], nil
}

// EmptyRoot returns the root of an empty transaction merkle tree.
//
// The root is SHA3-256 over the domain separation prefix of the empty tree.
// The root is never the zero hash.
//
// The function holds no global state. It may be called by several goroutines
// at the same time.
func EmptyRoot() hash.Hash {
	return hash.Sum256(hash.MerkleEmptyPrefix)
}

// buildLevels returns the levels of the tree of the given transactions.
//
// The first level holds the leaf hashes of the transactions. Every further
// level holds the inner nodes of the level below it. The last level holds the
// root of the tree.
//
// The levels of an empty list of transactions are empty.
func buildLevels(txs []*transaction.SignedTransaction) ([][]hash.Hash, error) {
	if len(txs) == 0 {
		return nil, nil
	}

	level := make([]hash.Hash, len(txs))
	for index, tx := range txs {
		leaf, err := LeafHash(tx)
		if err != nil {
			return nil, err
		}

		level[index] = leaf
	}

	levels := [][]hash.Hash{level}

	for len(level) > 1 {
		level = nextLevel(level)
		levels = append(levels, level)
	}

	return levels, nil
}

// nextLevel returns the level above the given level.
//
// The nodes of the level are paired from the left. A node without a sibling
// is promoted with the hash of the promoted node.
func nextLevel(level []hash.Hash) []hash.Hash {
	next := make([]hash.Hash, 0, (len(level)+1)/2)

	for index := 0; index+1 < len(level); index += 2 {
		next = append(next, nodeHash(level[index], level[index+1]))
	}

	if len(level)%2 == 1 {
		next = append(next, promoteHash(level[len(level)-1]))
	}

	return next
}

// nodeHash returns the hash of an inner node with the given children.
//
// The children keep their order, the order carries protocol meaning. The
// hash holds no depth and no height.
func nodeHash(left, right hash.Hash) hash.Hash {
	return hash.Sum256(hash.MerkleNodePrefix, left[:], right[:])
}

// promoteHash returns the hash of a node that has no sibling.
//
// A lone node is not paired with itself. It is lifted into the next level
// with a hash of its own.
func promoteHash(child hash.Hash) hash.Hash {
	return hash.Sum256(hash.MerklePromotePrefix, child[:])
}
