// Package txexecution implements the execution of a transaction against the
// state of the chain.
//
// The package takes a transaction that passed the validation of the
// transaction policy package, it applies it to the state of the accounts,
// and it commits the new state atomically.
//
// The package builds no block, it advances no height, it broadcasts no
// transaction, it rewards no validator, and it writes no file. The fee of
// an executed transaction is burned, it is given to no account.
package txexecution

import (
	"fmt"
	"math"

	"github.com/pqchain/pqchain/crypto/transaction"
	"github.com/pqchain/pqchain/state"
	"github.com/pqchain/pqchain/txpolicy"
)

// Result holds the outcome of a successful execution.
//
// The result is only built after the new state of the accounts has been
// committed. A failed execution returns no result at all.
type Result struct {
	// ID is the canonical identifier of the executed transaction.
	ID transaction.TransactionID

	// SnapshotHeight is the height of the snapshot the transaction was
	// executed against.
	SnapshotHeight uint64

	// FeeBurned is the fee the transaction burned.
	//
	// The fee is deducted from the balance of the sender. It is paid to no
	// account, it is not paid to a validator, and it is not paid to a
	// treasury.
	FeeBurned uint64

	// SenderAfter is the state of the sender after the execution.
	//
	// The balance of the sender lost the amount and the fee of the
	// transaction, and the nonce of the sender advanced by one.
	SenderAfter state.AccountState

	// RecipientAfter is the state of the recipient after the execution.
	//
	// For a transfer to another account, the field holds the state of the
	// recipient after it received the amount of the transaction. Its
	// balance gained the amount, and its nonce did not change.
	//
	// For a transfer to the sender itself, the field holds the same state
	// as SenderAfter. The balance of the sender lost the fee of the
	// transaction, and its nonce advanced by one.
	RecipientAfter state.AccountState

	// RecipientCreated reports whether the recipient did not exist before
	// the execution and was created by it.
	//
	// The field is false when the recipient is the sender of the
	// transaction, the sender always exists.
	RecipientCreated bool
}

// Executor executes the transactions of a single chain.
//
// The executor holds a store and a validator. It holds no mutable state of
// its own, and it may be used by several goroutines at the same time.
type Executor struct {
	// store holds the state of the accounts of the chain.
	store state.Store

	// validator checks a transaction against the state of the chain before
	// it is executed.
	validator *txpolicy.Validator
}

// NewExecutor creates an executor for the given store and validator.
//
// The store and the validator must not be nil. A typed nil value that
// implements state.Store is not detected, the caller guarantees that such a
// value is never passed.
//
// The executor keeps the store and the validator. It copies no state of
// the chain, it holds no global state.
func NewExecutor(
	store state.Store,
	validator *txpolicy.Validator,
) (*Executor, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrNilStore)
	}

	if validator == nil {
		return nil, fmt.Errorf("%w: nil validator", ErrNilValidator)
	}

	return &Executor{
		store:     store,
		validator: validator,
	}, nil
}

// Execute applies a transaction to the state of the chain.
//
// The checks run in a fixed order. The executor and its parts come first,
// the transaction comes second, the snapshot comes third, the validation of
// the transaction comes fourth, the state of the accounts comes fifth, and
// the commit comes last.
//
// The transaction must pass the validation of the policy validator. The
// validator and the executor read the same snapshot, so the state they
// check is the state the execution is applied to.
//
// The new state of the accounts is committed in one step. Either every
// account is updated or no account is updated at all. A failed execution
// returns no result, it never changes the state of the chain.
//
// The transaction is not modified. The executor never unlocks a key, it
// never reaches a wallet or a key manager, it never writes a file, it
// broadcasts nothing, and it advances no height.
//
// The executor may be called by several goroutines at the same time.
func (e *Executor) Execute(
	tx *transaction.SignedTransaction,
) (*Result, error) {
	return e.execute(tx, nil)
}

// ExecuteAtHeight applies a transaction to the state of the chain at an
// explicit validation height.
//
// The validation height is used by the expiration check only. The state of
// the accounts is still read from the snapshot of the store, and the height
// of the result is still the height of that snapshot.
//
// Every other check and every other change of the state is the same as the
// one of Execute.
//
// The method may be called by several goroutines at the same time.
func (e *Executor) ExecuteAtHeight(
	tx *transaction.SignedTransaction,
	validationHeight uint64,
) (*Result, error) {
	return e.execute(tx, &validationHeight)
}

// execute applies a transaction to the state of the chain.
//
// The validation height is optional. A nil height means that the height of
// the snapshot is used by the expiration check, a height means that the
// given height is used by the expiration check instead.
//
// The height of the snapshot is never replaced by the validation height, the
// result always holds the height of the snapshot.
//
// The transaction and the snapshot are not modified.
func (e *Executor) execute(
	tx *transaction.SignedTransaction,
	validationHeight *uint64,
) (*Result, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil executor", ErrNilExecutor)
	}

	if e.store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrNilStore)
	}

	if e.validator == nil {
		return nil, fmt.Errorf("%w: nil validator", ErrNilValidator)
	}

	if tx == nil {
		return nil, fmt.Errorf(
			"%w: nil signed transaction",
			transaction.ErrNilTransaction,
		)
	}

	snapshot, err := e.store.Snapshot()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSnapshotRead, err)
	}

	if snapshot == nil {
		return nil, fmt.Errorf("%w: nil snapshot", ErrNilSnapshot)
	}

	var validation *txpolicy.Result

	if validationHeight == nil {
		validation, err = e.validator.Validate(tx, snapshot)
	} else {
		validation, err = e.validator.ValidateAtHeight(tx, snapshot, *validationHeight)
	}

	if err != nil {
		return nil, fmt.Errorf("txexecution: %w", err)
	}

	senderAddress := tx.Transaction.Sender
	recipientAddress := tx.Transaction.Recipient

	sender, senderExists, err := snapshot.Account(senderAddress)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSnapshotRead, err)
	}

	if !senderExists {
		// The policy validator read the same snapshot and found the
		// account of the sender. A missing account here breaks the contract
		// between the validator and the snapshot, the transaction is not
		// executed.
		return nil, fmt.Errorf(
			"txexecution: %w: the sender address is %x",
			txpolicy.ErrSenderAccountNotFound,
			senderAddress,
		)
	}

	// A transfer to the sender itself reads the state of the sender once.
	selfTransfer := senderAddress == recipientAddress

	recipient := sender
	recipientExists := true

	if !selfTransfer {
		recipient, recipientExists, err = snapshot.Account(recipientAddress)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSnapshotRead, err)
		}
	}

	amount := tx.Transaction.Amount
	fee := tx.Transaction.Fee

	// The policy validator checked the arithmetic of the transaction. The
	// checks are repeated here so that the executor never relies on an
	// unchecked assumption.
	if amount > math.MaxUint64-fee {
		return nil, fmt.Errorf(
			"txexecution: %w: the amount is %d and the fee is %d",
			txpolicy.ErrAmountFeeOverflow,
			amount,
			fee,
		)
	}

	total := amount + fee

	// The balance of the sender must cover the amount and the fee, also
	// for a transfer to the sender itself. The rule of the balance is not
	// relaxed for a transfer to the sender.
	if sender.Balance < total {
		return nil, fmt.Errorf(
			"txexecution: %w: the balance is %d, the required balance is %d",
			txpolicy.ErrInsufficientBalance,
			sender.Balance,
			total,
		)
	}

	if sender.Nonce == math.MaxUint64 {
		return nil, fmt.Errorf(
			"txexecution: %w: the nonce of the account is %d",
			txpolicy.ErrNonceExhausted,
			sender.Nonce,
		)
	}

	senderAfter := state.AccountState{
		Balance: sender.Balance - total,
		Nonce:   sender.Nonce + 1,
	}

	var recipientAfter state.AccountState

	recipientCreated := false

	if selfTransfer {
		// A transfer to the sender itself moves no value, only the fee of
		// the transaction is burned.
		senderAfter.Balance = sender.Balance - fee
		recipientAfter = senderAfter
	} else {
		if amount > math.MaxUint64-recipient.Balance {
			return nil, fmt.Errorf(
				"%w: the balance of the recipient is %d and the amount is %d",
				ErrRecipientBalanceOverflow,
				recipient.Balance,
				amount,
			)
		}

		recipientAfter = state.AccountState{
			Balance: recipient.Balance + amount,
			Nonce:   recipient.Nonce,
		}

		recipientCreated = !recipientExists
	}

	updates := []state.AccountUpdate{
		{
			Address:        senderAddress,
			Expected:       sender,
			ExpectedExists: true,
			Next:           senderAfter,
		},
	}

	// A transfer to the sender itself updates the sender only. The same
	// address is never committed twice.
	if !selfTransfer {
		updates = append(updates, state.AccountUpdate{
			Address:        recipientAddress,
			Expected:       recipient,
			ExpectedExists: recipientExists,
			Next:           recipientAfter,
		})
	}

	if err := e.store.Commit(validation.SnapshotHeight, updates); err != nil {
		return nil, fmt.Errorf("txexecution: %w", err)
	}

	return &Result{
		ID:               validation.ID,
		SnapshotHeight:   validation.SnapshotHeight,
		FeeBurned:        fee,
		SenderAfter:      senderAfter,
		RecipientAfter:   recipientAfter,
		RecipientCreated: recipientCreated,
	}, nil
}
