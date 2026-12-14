package merkle

import (
	"fmt"

	"github.com/pqchain/pqchain/crypto/hash"
	"github.com/pqchain/pqchain/crypto/transaction"
)

// Proof proves that a transaction is a leaf of a transaction merkle tree.
type Proof struct {
	// Index is the zero based index of the proven transaction in the list of
	// transactions the proof was made for.
	Index uint64

	// LeafCount is the number of transactions in the list of transactions the
	// proof was made for.
	LeafCount uint64

	// Siblings holds the hashes of the siblings of the proven transaction.
	// The list holds one entry for every level of the tree that has a
	// sibling, it holds no entry for a level that promotes a lone node.
	//
	// The entries are ordered from the leaf of the tree to its root.
	Siblings []hash.Hash
}

// Prove returns the proof of the transaction at the given index of the given
// list of transactions.
//
// The proof holds the siblings of the transaction in the order from the leaf
// of the tree to its root.
//
// The function returns an error that matches ErrInvalidProof and
// ErrIndexOutOfRange when the index is not the index of a transaction of the
// list. It returns an error that matches ErrInvalidTransaction when a
// transaction cannot be encoded.
//
// The function holds no global state. It may be called by several goroutines
// at the same time.
func Prove(txs []*transaction.SignedTransaction, index uint64) (*Proof, error) {
	levels, err := buildLevels(txs)
	if err != nil {
		return nil, err
	}

	if len(levels) == 0 {
		return nil, fmt.Errorf(
			"%w: %w: the tree holds no transaction",
			ErrInvalidProof,
			ErrIndexOutOfRange,
		)
	}

	leaves := levels[0]
	if index >= uint64(len(leaves)) {
		return nil, fmt.Errorf(
			"%w: %w: got %d, the tree holds %d transactions",
			ErrInvalidProof,
			ErrIndexOutOfRange,
			index,
			len(leaves),
		)
	}

	proof := &Proof{
		Index:     index,
		LeafCount: uint64(len(leaves)),
	}

	current := index
	for level := 0; level+1 < len(levels); level++ {
		nodes := levels[level]

		switch {
		case current%2 == 0 && current+1 < uint64(len(nodes)):
			proof.Siblings = append(proof.Siblings, nodes[current+1])
		case current%2 == 1:
			proof.Siblings = append(proof.Siblings, nodes[current-1])
		}

		current /= 2
	}

	return proof, nil
}

// Verify checks that the given signed transaction is the leaf at the index of
// the proof and that the proof leads to the given root.
//
// The function returns an error that matches ErrInvalidProof when the proof
// does not hold. It returns an error that matches ErrInvalidTransaction when
// the transaction cannot be encoded.
//
// The function holds no global state. It may be called by several goroutines
// at the same time.
func (p *Proof) Verify(root hash.Hash, tx *transaction.SignedTransaction) error {
	if p == nil {
		return fmt.Errorf("%w: nil proof", ErrInvalidProof)
	}

	leaf, err := LeafHash(tx)
	if err != nil {
		return err
	}

	return p.VerifyLeaf(root, leaf)
}

// VerifyLeaf checks that the given leaf hash is the leaf at the index of the
// proof and that the proof leads to the given root.
//
// The function returns an error that matches ErrInvalidProof when the proof
// does not hold.
//
// The function holds no global state. It may be called by several goroutines
// at the same time.
func (p *Proof) VerifyLeaf(root hash.Hash, leaf hash.Hash) error {
	if p == nil {
		return fmt.Errorf("%w: nil proof", ErrInvalidProof)
	}

	if p.LeafCount == 0 {
		return fmt.Errorf(
			"%w: %w: the proof holds no transaction",
			ErrInvalidProof,
			ErrInvalidLeafCount,
		)
	}

	if p.Index >= p.LeafCount {
		return fmt.Errorf(
			"%w: %w: got %d, the proof holds %d transactions",
			ErrInvalidProof,
			ErrIndexOutOfRange,
			p.Index,
			p.LeafCount,
		)
	}

	node := leaf
	index := p.Index
	count := p.LeafCount
	used := 0

	for count > 1 {
		switch {
		case index%2 == 0 && index+1 < count:
			if used >= len(p.Siblings) {
				return fmt.Errorf(
					"%w: %w: the proof holds %d siblings, the tree needs more",
					ErrInvalidProof,
					ErrSiblingMismatch,
					len(p.Siblings),
				)
			}

			node = nodeHash(node, p.Siblings[used])
			used++
		case index%2 == 1:
			if used >= len(p.Siblings) {
				return fmt.Errorf(
					"%w: %w: the proof holds %d siblings, the tree needs more",
					ErrInvalidProof,
					ErrSiblingMismatch,
					len(p.Siblings),
				)
			}

			node = nodeHash(p.Siblings[used], node)
			used++
		default:
			node = promoteHash(node)
		}

		index /= 2
		count = count/2 + count%2
	}

	if used != len(p.Siblings) {
		return fmt.Errorf(
			"%w: %w: the proof holds %d siblings, the tree needs %d",
			ErrInvalidProof,
			ErrSiblingMismatch,
			len(p.Siblings),
			used,
		)
	}

	if node != root {
		return fmt.Errorf("%w: %w", ErrInvalidProof, ErrRootMismatch)
	}

	return nil
}
