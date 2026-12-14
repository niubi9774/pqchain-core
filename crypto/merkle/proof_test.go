package merkle

import (
	"errors"
	"math"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/hash"
	"github.com/pqchain/pqchain/crypto/transaction"
)

// katProof holds the known siblings of a proof of the known answer
// transactions.
type katProof struct {
	index    uint64
	siblings []string
}

// katProofs holds the known proofs of the trees with three, five, and seven
// known answer transactions. The values were computed with OpenSSL and with
// the hashlib module of Python, independently of this package.
//
// The proof of the last transaction of the tree with five transactions holds a
// single sibling. The last transaction is promoted twice, a promotion never
// adds a sibling.
var katProofs = map[int][]katProof{
	3: {
		{
			index: 0,
			siblings: []string{
				"a9ff4e50e3e6ca15bd8a0cae61bfe4bce64d0c23a6142f61a3403cb91af074be",
				"aafd70bb813fd76bad366dd426b80c492d839a2ae458c24dce747d6a941c0fde",
			},
		},
		{
			index: 1,
			siblings: []string{
				"9a0d82415ee2857265559aa234b95ac7f083c0d304272cf5c532ddc5f02c5115",
				"aafd70bb813fd76bad366dd426b80c492d839a2ae458c24dce747d6a941c0fde",
			},
		},
		{
			index: 2,
			siblings: []string{
				"3dde3aa4fa3f7422d47e6d76d9d9ab8a7a54c67de643ff3415268e946d491830",
			},
		},
	},
	5: {
		{
			index: 0,
			siblings: []string{
				"a9ff4e50e3e6ca15bd8a0cae61bfe4bce64d0c23a6142f61a3403cb91af074be",
				"ea20c03fb08209487868c0c5cd417403f2d18be805b900f0c6e0c727f5ca36b4",
				"5415060a08aae29b905f9b299d8f937d79db749ef447eda868e9eb58bb6277ea",
			},
		},
		{
			index: 1,
			siblings: []string{
				"9a0d82415ee2857265559aa234b95ac7f083c0d304272cf5c532ddc5f02c5115",
				"ea20c03fb08209487868c0c5cd417403f2d18be805b900f0c6e0c727f5ca36b4",
				"5415060a08aae29b905f9b299d8f937d79db749ef447eda868e9eb58bb6277ea",
			},
		},
		{
			index: 2,
			siblings: []string{
				"a78ad34323132e905ed767c3f0a2a30f1074d463579efe94bc9402d05d1d9e64",
				"3dde3aa4fa3f7422d47e6d76d9d9ab8a7a54c67de643ff3415268e946d491830",
				"5415060a08aae29b905f9b299d8f937d79db749ef447eda868e9eb58bb6277ea",
			},
		},
		{
			index: 3,
			siblings: []string{
				"46dcf0cffa406c7604e676eb8c8e71467f639df98bb8f8ce5c9681a9634b54d9",
				"3dde3aa4fa3f7422d47e6d76d9d9ab8a7a54c67de643ff3415268e946d491830",
				"5415060a08aae29b905f9b299d8f937d79db749ef447eda868e9eb58bb6277ea",
			},
		},
		{
			index: 4,
			siblings: []string{
				"151be8697e6a468f3eb1ab7cec77ba6748036b89b684d1ce9810f69309baaa4e",
			},
		},
	},
	7: {
		{
			index: 0,
			siblings: []string{
				"a9ff4e50e3e6ca15bd8a0cae61bfe4bce64d0c23a6142f61a3403cb91af074be",
				"ea20c03fb08209487868c0c5cd417403f2d18be805b900f0c6e0c727f5ca36b4",
				"bfc25f9d01d09dc761a6d52e76c9985967ad5d817fda07b250921b0d893d6a79",
			},
		},
		{
			index: 1,
			siblings: []string{
				"9a0d82415ee2857265559aa234b95ac7f083c0d304272cf5c532ddc5f02c5115",
				"ea20c03fb08209487868c0c5cd417403f2d18be805b900f0c6e0c727f5ca36b4",
				"bfc25f9d01d09dc761a6d52e76c9985967ad5d817fda07b250921b0d893d6a79",
			},
		},
		{
			index: 2,
			siblings: []string{
				"a78ad34323132e905ed767c3f0a2a30f1074d463579efe94bc9402d05d1d9e64",
				"3dde3aa4fa3f7422d47e6d76d9d9ab8a7a54c67de643ff3415268e946d491830",
				"bfc25f9d01d09dc761a6d52e76c9985967ad5d817fda07b250921b0d893d6a79",
			},
		},
		{
			index: 3,
			siblings: []string{
				"46dcf0cffa406c7604e676eb8c8e71467f639df98bb8f8ce5c9681a9634b54d9",
				"3dde3aa4fa3f7422d47e6d76d9d9ab8a7a54c67de643ff3415268e946d491830",
				"bfc25f9d01d09dc761a6d52e76c9985967ad5d817fda07b250921b0d893d6a79",
			},
		},
		{
			index: 4,
			siblings: []string{
				"f71db78bc4a558705b70a5aad6484712370f7a6a66850242205891be93d89a60",
				"a080a12e8e76a6ac9cc958057de125fe9cce929516ba4439997adb5dce7c87f7",
				"151be8697e6a468f3eb1ab7cec77ba6748036b89b684d1ce9810f69309baaa4e",
			},
		},
		{
			index: 5,
			siblings: []string{
				"01ea740a93a708db434eeb1d4a097ef23ca70d9f92f7e681964dafc918c05f75",
				"a080a12e8e76a6ac9cc958057de125fe9cce929516ba4439997adb5dce7c87f7",
				"151be8697e6a468f3eb1ab7cec77ba6748036b89b684d1ce9810f69309baaa4e",
			},
		},
		{
			index: 6,
			siblings: []string{
				"db1ed7a58143cc5cbf7ee3436090283336d2018f0426fef86d8d101bc95e6def",
				"151be8697e6a468f3eb1ab7cec77ba6748036b89b684d1ce9810f69309baaa4e",
			},
		},
	},
}

// cloneProof returns a copy of the given proof.
func cloneProof(proof *Proof) *Proof {
	clone := &Proof{
		Index:     proof.Index,
		LeafCount: proof.LeafCount,
	}

	if proof.Siblings != nil {
		clone.Siblings = make([]hash.Hash, len(proof.Siblings))
		copy(clone.Siblings, proof.Siblings)
	}

	return clone
}

func TestProveMatchesTheKnownAnswers(t *testing.T) {
	for _, count := range []int{3, 5, 7} {
		txs := katTransactions(count)

		for _, expected := range katProofs[count] {
			proof, err := Prove(txs, expected.index)
			if err != nil {
				t.Fatalf("Prove(%d, %d) error = %v", count, expected.index, err)
			}

			if proof.Index != expected.index {
				t.Fatalf(
					"Prove(%d, %d).Index = %d, want %d",
					count,
					expected.index,
					proof.Index,
					expected.index,
				)
			}

			if proof.LeafCount != uint64(count) {
				t.Fatalf(
					"Prove(%d, %d).LeafCount = %d, want %d",
					count,
					expected.index,
					proof.LeafCount,
					count,
				)
			}

			if len(proof.Siblings) != len(expected.siblings) {
				t.Fatalf(
					"Prove(%d, %d) holds %d siblings, want %d",
					count,
					expected.index,
					len(proof.Siblings),
					len(expected.siblings),
				)
			}

			for i, sibling := range expected.siblings {
				if proof.Siblings[i] != decodeHash(t, sibling) {
					t.Fatalf(
						"Prove(%d, %d).Siblings[%d] = %x, want %s",
						count,
						expected.index,
						i,
						proof.Siblings[i],
						sibling,
					)
				}
			}
		}
	}
}

func TestProofVerifiesEveryLeafOfEveryTree(t *testing.T) {
	for count := 1; count <= 7; count++ {
		txs := katTransactions(count)

		root, err := Root(txs)
		if err != nil {
			t.Fatalf("Root(%d) error = %v", count, err)
		}

		for index := range txs {
			proof, err := Prove(txs, uint64(index))
			if err != nil {
				t.Fatalf("Prove(%d, %d) error = %v", count, index, err)
			}

			if err := proof.Verify(root, txs[index]); err != nil {
				t.Fatalf("the proof of %d/%d does not verify: %v", count, index, err)
			}

			leaf, err := LeafHash(txs[index])
			if err != nil {
				t.Fatalf("LeafHash(%d, %d) error = %v", count, index, err)
			}

			if err := proof.VerifyLeaf(root, leaf); err != nil {
				t.Fatalf("the leaf proof of %d/%d does not verify: %v", count, index, err)
			}
		}
	}
}

func TestProofOfTheLastLeafOfAFiveLeafTreeHoldsOneSibling(t *testing.T) {
	txs := katTransactions(5)

	proof, err := Prove(txs, 4)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	if len(proof.Siblings) != 1 {
		t.Fatalf("the proof holds %d siblings, want 1", len(proof.Siblings))
	}

	want := decodeHash(t, katProofs[5][4].siblings[0])
	if proof.Siblings[0] != want {
		t.Fatalf("the proof holds %x, want %x", proof.Siblings[0], want)
	}
}

func TestProofOfASingleLeafTreeHoldsNoSibling(t *testing.T) {
	txs := katTransactions(1)

	proof, err := Prove(txs, 0)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	if len(proof.Siblings) != 0 {
		t.Fatalf("the proof holds %d siblings, want 0", len(proof.Siblings))
	}
}

func TestProofRejectsATamperedIndex(t *testing.T) {
	txs := katTransactions(3)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	proof, err := Prove(txs, 0)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	outOfRange := cloneProof(proof)
	outOfRange.Index = proof.LeafCount

	err = outOfRange.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrIndexOutOfRange) {
		t.Fatalf("Verify() error = %v, want ErrIndexOutOfRange", err)
	}

	other := cloneProof(proof)
	other.Index = 1

	err = other.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrRootMismatch) {
		t.Fatalf("Verify() error = %v, want ErrRootMismatch", err)
	}
}

func TestProofRejectsATamperedLeafCount(t *testing.T) {
	txs := katTransactions(3)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	proof, err := Prove(txs, 0)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	// A smaller leaf count needs fewer siblings, the proof holds more
	// siblings than the tree needs.
	smaller := cloneProof(proof)
	smaller.LeafCount = proof.LeafCount - 1

	err = smaller.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrSiblingMismatch) {
		t.Fatalf("Verify() error = %v, want ErrSiblingMismatch", err)
	}

	// A larger leaf count needs more siblings, the proof holds fewer
	// siblings than the tree needs.
	larger := cloneProof(proof)
	larger.LeafCount = proof.LeafCount + 2

	err = larger.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrSiblingMismatch) {
		t.Fatalf("Verify() error = %v, want ErrSiblingMismatch", err)
	}
}

func TestProofRejectsATamperedSibling(t *testing.T) {
	txs := katTransactions(5)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	proof, err := Prove(txs, 2)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	tampered := cloneProof(proof)
	tampered.Siblings[0][0] ^= 0xFF

	err = tampered.Verify(root, txs[2])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrRootMismatch) {
		t.Fatalf("Verify() error = %v, want ErrRootMismatch", err)
	}
}

func TestProofRejectsATamperedTransaction(t *testing.T) {
	txs := katTransactions(3)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	proof, err := Prove(txs, 1)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	err = proof.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrRootMismatch) {
		t.Fatalf("Verify() error = %v, want ErrRootMismatch", err)
	}
}

func TestProofRejectsATamperedRoot(t *testing.T) {
	txs := katTransactions(3)

	proof, err := Prove(txs, 0)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	root[0] ^= 0xFF

	err = proof.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrRootMismatch) {
		t.Fatalf("Verify() error = %v, want ErrRootMismatch", err)
	}
}

func TestProofRejectsTooManySiblings(t *testing.T) {
	txs := katTransactions(3)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	proof, err := Prove(txs, 0)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	tooMany := cloneProof(proof)
	tooMany.Siblings = append(tooMany.Siblings, decodeHash(t, katLeafHashes[0]))

	err = tooMany.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrSiblingMismatch) {
		t.Fatalf("Verify() error = %v, want ErrSiblingMismatch", err)
	}
}

func TestProofRejectsTooFewSiblings(t *testing.T) {
	txs := katTransactions(3)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	proof, err := Prove(txs, 0)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	tooFew := cloneProof(proof)
	tooFew.Siblings = tooFew.Siblings[:len(tooFew.Siblings)-1]

	err = tooFew.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrSiblingMismatch) {
		t.Fatalf("Verify() error = %v, want ErrSiblingMismatch", err)
	}
}

func TestProveRejectsAnEmptyTree(t *testing.T) {
	proof, err := Prove(nil, 0)
	if err == nil {
		t.Fatal("Prove() error = nil")
	}

	if proof != nil {
		t.Fatalf("Prove() = %v, want nil", proof)
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Prove() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrIndexOutOfRange) {
		t.Fatalf("Prove() error = %v, want ErrIndexOutOfRange", err)
	}
}

func TestProofRejectsAnEmptyTree(t *testing.T) {
	txs := katTransactions(1)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	empty := &Proof{Index: 0, LeafCount: 0}

	err = empty.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrInvalidLeafCount) {
		t.Fatalf("Verify() error = %v, want ErrInvalidLeafCount", err)
	}
}

func TestProofRejectsANilProof(t *testing.T) {
	txs := katTransactions(3)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	var proof *Proof

	err = proof.Verify(root, txs[0])
	if err == nil {
		t.Fatal("Verify() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify() error = %v, want ErrInvalidProof", err)
	}

	leaf, err := LeafHash(txs[0])
	if err != nil {
		t.Fatalf("LeafHash() error = %v", err)
	}

	err = proof.VerifyLeaf(root, leaf)
	if err == nil {
		t.Fatal("VerifyLeaf() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("VerifyLeaf() error = %v, want ErrInvalidProof", err)
	}
}

func TestProveRejectsAnIndexOutOfRange(t *testing.T) {
	txs := katTransactions(3)

	for _, index := range []uint64{3, 4, 1000} {
		proof, err := Prove(txs, index)
		if err == nil {
			t.Fatalf("Prove(%d) error = nil", index)
		}

		if proof != nil {
			t.Fatalf("Prove(%d) = %v, want nil", index, proof)
		}

		if !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("Prove(%d) error = %v, want ErrInvalidProof", index, err)
		}

		if !errors.Is(err, ErrIndexOutOfRange) {
			t.Fatalf("Prove(%d) error = %v, want ErrIndexOutOfRange", index, err)
		}
	}
}

func TestProveFailsOnAnInvalidTransaction(t *testing.T) {
	invalid := katTransaction(1)
	invalid.Transaction.Amount = 0

	txs := []*transaction.SignedTransaction{katTransaction(0), invalid}

	proof, err := Prove(txs, 0)
	if err == nil {
		t.Fatal("Prove() error = nil")
	}

	if proof != nil {
		t.Fatalf("Prove() = %v, want nil", proof)
	}

	if !errors.Is(err, ErrInvalidTransaction) {
		t.Fatalf("Prove() error = %v, want ErrInvalidTransaction", err)
	}

	if !errors.Is(err, transaction.ErrInvalidAmount) {
		t.Fatalf("Prove() error = %v, want transaction.ErrInvalidAmount", err)
	}
}

func TestProofDoesNotChangeTheTransactions(t *testing.T) {
	txs := katTransactions(3)

	before := make([]transaction.SignedTransaction, len(txs))
	for i, tx := range txs {
		before[i] = *tx
	}

	if _, err := Prove(txs, 1); err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	for i, tx := range txs {
		if *tx != before[i] {
			t.Fatalf("the transaction %d was changed", i)
		}
	}
}

func TestProofVerifiesConcurrently(t *testing.T) {
	txs := katTransactions(7)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	const workers = 8
	const rounds = 16

	var group sync.WaitGroup
	failures := make(chan error, workers)

	for worker := range workers {
		group.Add(1)

		go func(worker int) {
			defer group.Done()

			for round := range rounds {
				index := uint64((worker + round) % len(txs))

				proof, err := Prove(txs, index)
				if err != nil {
					failures <- err

					return
				}

				if err := proof.Verify(root, txs[index]); err != nil {
					failures <- err

					return
				}
			}
		}(worker)
	}

	group.Wait()
	close(failures)

	for err := range failures {
		t.Fatalf("the concurrent proof failed: %v", err)
	}
}

func TestProofRejectsAMaximalLeafCount(t *testing.T) {
	txs := katTransactions(2)

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	proof, err := Prove(txs, 1)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	leaf, err := LeafHash(txs[1])
	if err != nil {
		t.Fatalf("LeafHash() error = %v", err)
	}

	// A leaf count that no list of transactions can hold must not stop the
	// verification early. The tree of the maximal leaf count holds more levels
	// than the tree of the proof, the proof runs out of siblings.
	tampered := cloneProof(proof)
	tampered.LeafCount = math.MaxUint64

	err = tampered.VerifyLeaf(root, leaf)
	if err == nil {
		t.Fatal("VerifyLeaf() error = nil")
	}

	if !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("VerifyLeaf() error = %v, want ErrInvalidProof", err)
	}

	if !errors.Is(err, ErrSiblingMismatch) {
		t.Fatalf("VerifyLeaf() error = %v, want ErrSiblingMismatch", err)
	}

	// The copy does not change the proof it was made from.
	if err := proof.VerifyLeaf(root, leaf); err != nil {
		t.Fatalf("the proof of the second transaction does not verify: %v", err)
	}
}
