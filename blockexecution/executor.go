// Package blockexecution implements the execution of a block of the chain.
//
// The package executes the transactions of a block in the order they are
// given, and it applies the new state of the accounts of the block in one
// single atomic commit.
//
// The transactions of the block are executed against an overlay, a state of
// the chain that holds the accounts of the block only. The real state of the
// chain is touched once, at the end of the block, when the block is
// committed.
//
// The package builds no block, it encodes no block, it computes no block
// hash, it holds no Merkle tree, it votes for no block, it broadcasts no
// block, and it writes no file.
package blockexecution

import (
	"fmt"
	"math"

	"github.com/pqchain/pqchain/crypto/transaction"
	"github.com/pqchain/pqchain/state"
	"github.com/pqchain/pqchain/txexecution"
	"github.com/pqchain/pqchain/txpolicy"
)

// Result holds the outcome of a successful block execution.
//
// The result is only built after the block was committed. A failed execution
// returns no result at all.
type Result struct {
	// Height is the height of the chain after the block was committed.
	//
	// The height of the chain advanced by one.
	Height uint64

	// Transactions holds the result of every executed transaction, in the
	// order the transactions were given.
	//
	// The slice holds one entry per transaction of the block.
	Transactions []txexecution.Result
}

// Executor executes the blocks of a single chain.
//
// The executor holds a block store and a validator. It holds no mutable
// state of its own, and it may be used by several goroutines at the same
// time.
type Executor struct {
	// store holds the state of the accounts of the chain.
	store state.BlockStore

	// validator checks a transaction against the state of the chain before
	// it is executed.
	validator *txpolicy.Validator
}

// NewExecutor creates an executor for the given block store and validator.
//
// The store and the validator must not be nil. A typed nil value that
// implements state.BlockStore is not detected, the caller guarantees that
// such a value is never passed.
//
// The executor keeps the store and the validator. It copies no state of the
// chain, it holds no global state.
func NewExecutor(
	store state.BlockStore,
	validator *txpolicy.Validator,
) (*Executor, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil block store", ErrNilBlockStore)
	}

	if validator == nil {
		return nil, fmt.Errorf("%w: nil validator", ErrNilValidator)
	}

	return &Executor{
		store:     store,
		validator: validator,
	}, nil
}

// Execute executes the transactions of a block and commits the block.
//
// The transactions are executed in the order they are given. The order
// decides the state of the accounts and the nonces of the block, the
// transactions are never executed at the same time.
//
// The transactions are executed against an overlay of the state of the
// chain. The real state of the chain is changed once, at the end of the
// block, when the block is committed.
//
// The transactions are checked at the height of the block, the height that
// follows the height of the state of the chain.
//
// A transaction that fails ends the block. The block is not committed, the
// state of the chain does not change, and the height of the chain does not
// advance.
//
// A block without a transaction is a valid block. It advances the height of
// the chain by one.
//
// The transactions are not modified. The executor never unlocks a key, it
// never reaches a wallet or a key manager, it never writes a file, it
// broadcasts nothing, and it never votes for a block.
//
// The method may be called by several goroutines at the same time.
func (e *Executor) Execute(
	transactions []*transaction.SignedTransaction,
) (*Result, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil executor", ErrNilExecutor)
	}

	if e.store == nil {
		return nil, fmt.Errorf("%w: nil block store", ErrNilBlockStore)
	}

	if e.validator == nil {
		return nil, fmt.Errorf("%w: nil validator", ErrNilValidator)
	}

	snapshot, err := e.store.Snapshot()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSnapshotRead, err)
	}

	if snapshot == nil {
		return nil, fmt.Errorf("%w: nil snapshot", ErrNilSnapshot)
	}

	height := snapshot.Height()

	if height == math.MaxUint64 {
		return nil, fmt.Errorf(
			"%w: the height of the store is %d",
			state.ErrHeightOverflow,
			height,
		)
	}

	validationHeight := height + 1

	overlay := newOverlay(snapshot, height)

	executor, err := txexecution.NewExecutor(overlay, e.validator)
	if err != nil {
		return nil, fmt.Errorf("blockexecution: %w", err)
	}

	results := make([]txexecution.Result, 0, len(transactions))

	for _, tx := range transactions {
		result, err := executor.ExecuteAtHeight(tx, validationHeight)
		if err != nil {
			return nil, fmt.Errorf("blockexecution: %w", err)
		}

		results = append(results, *result)
	}

	updates := overlay.updates()

	if err := e.store.CommitBlock(height, updates); err != nil {
		return nil, fmt.Errorf("blockexecution: %w", err)
	}

	return &Result{
		Height:       validationHeight,
		Transactions: results,
	}, nil
}
