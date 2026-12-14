// Package txpolicy implements the validation of a transaction against the
// state of the chain, before the transaction is executed.
//
// The package checks the static validity of a signed transaction, and it
// checks the transaction against a read only snapshot of the chain state.
//
// The package executes nothing. A transaction that passes the validation is
// well formed, authentic, and eligible for execution, it is not executed.
// The package never changes the state of the chain, it never deducts a
// balance, it never increments a nonce, and it never broadcasts a
// transaction.
package txpolicy

import (
	"fmt"

	"github.com/pqchain/pqchain/crypto/transaction"
	"github.com/pqchain/pqchain/crypto/txvalidation"
	"github.com/pqchain/pqchain/state"
)

// Config holds the configuration of a validator.
type Config struct {
	// ChainID is the chain identifier the validator accepts.
	ChainID string

	// MinimumFee is the lowest fee a transaction may pay. A fee below
	// the minimum is rejected. A minimum fee of zero accepts every fee.
	MinimumFee uint64
}

// Result holds the outcome of a successful validation.
type Result struct {
	// ID is the canonical identifier of the validated transaction.
	ID transaction.TransactionID

	// SnapshotHeight is the height of the snapshot the transaction was
	// checked against.
	SnapshotHeight uint64
}

// Validator checks the transactions of a single chain against the state of
// the chain.
//
// The configuration of a validator never changes after its creation. The
// validator holds no mutable chain state, and it may be used by several
// goroutines at the same time.
type Validator struct {
	// static checks the structure, the chain identifier, and the
	// signature of a transaction.
	static *txvalidation.Validator

	// minimumFee is the lowest fee a transaction may pay. The field is
	// only written by NewValidator.
	minimumFee uint64
}

// NewValidator creates a validator for the given configuration.
//
// The chain identifier of the configuration is checked by the transaction
// validation package. The validator holds no other configuration rule, a
// minimum fee of zero is a valid configuration.
//
// The configuration is copied. The caller cannot change the validator
// afterwards.
func NewValidator(config Config) (*Validator, error) {
	static, err := txvalidation.NewValidator(txvalidation.Config{
		ChainID: config.ChainID,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	return &Validator{
		static:     static,
		minimumFee: config.MinimumFee,
	}, nil
}

// Validate checks a signed transaction against a snapshot of the chain
// state.
//
// The checks run in a fixed order. The static validity of the transaction
// comes first, the expiration height comes second, the state of the sender
// comes third, the nonce comes fourth, the fee comes fifth, and the
// balance comes last.
//
// The expiration check uses the height of the snapshot. A transaction whose
// expiration height is below the height of the snapshot is expired.
//
// The snapshot must not be a nil interface. A typed nil value that
// implements state.Snapshot is not detected, the caller guarantees that
// such a value is never passed.
//
// The transaction and the snapshot are not modified. The method touches no
// balance and no nonce. It never unlocks a key, it never writes to the
// chain, and it never broadcasts the transaction.
//
// The method may be called by several goroutines at the same time.
func (v *Validator) Validate(
	tx *transaction.SignedTransaction,
	snapshot state.Snapshot,
) (*Result, error) {
	return v.validate(tx, snapshot, nil)
}

// ValidateAtHeight checks a signed transaction against a snapshot of the
// chain state at an explicit validation height.
//
// The validation height is used by the expiration check only. The state of
// the accounts is still read from the given snapshot, and the height of
// the result is still the height of the snapshot.
//
// The checks run in the same fixed order as the checks of Validate. The
// static validity of the transaction comes first, the expiration height
// comes second, the state of the sender comes third, the nonce comes
// fourth, the fee comes fifth, and the balance comes last.
//
// A transaction is expired when its expiration height is below the
// validation height. A transaction that expires at the validation height is
// not expired.
//
// The snapshot must not be a nil interface. A typed nil value that
// implements state.Snapshot is not detected, the caller guarantees that
// such a value is never passed.
//
// The transaction and the snapshot are not modified. The method touches no
// balance and no nonce. It never unlocks a key, it never writes to the
// chain, and it never broadcasts the transaction.
//
// The method may be called by several goroutines at the same time.
func (v *Validator) ValidateAtHeight(
	tx *transaction.SignedTransaction,
	snapshot state.Snapshot,
	validationHeight uint64,
) (*Result, error) {
	return v.validate(tx, snapshot, &validationHeight)
}

// validate checks a signed transaction against a snapshot of the chain
// state.
//
// The validation height is optional. A nil height means that the height of
// the snapshot is used by the expiration check, a height means that the
// given height is used by the expiration check instead.
//
// The height of the snapshot is read exactly once. The result always holds
// the height of the snapshot, it never holds the validation height.
//
// The transaction and the snapshot are not modified.
func (v *Validator) validate(
	tx *transaction.SignedTransaction,
	snapshot state.Snapshot,
	validationHeight *uint64,
) (*Result, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil validator", ErrNilValidator)
	}

	if tx == nil {
		return nil, fmt.Errorf(
			"%w: nil signed transaction",
			transaction.ErrNilTransaction,
		)
	}

	if snapshot == nil {
		return nil, fmt.Errorf("%w: nil snapshot", ErrNilSnapshot)
	}

	staticResult, err := v.static.Validate(tx)
	if err != nil {
		return nil, fmt.Errorf("txpolicy: %w", err)
	}

	snapshotHeight := snapshot.Height()

	expirationHeight := snapshotHeight

	if validationHeight != nil {
		expirationHeight = *validationHeight
	}

	if tx.Transaction.ExpirationHeight < expirationHeight {
		if validationHeight == nil {
			return nil, fmt.Errorf(
				"%w: the expiration height is %d, the height of the snapshot is %d",
				ErrExpiredTransaction,
				tx.Transaction.ExpirationHeight,
				snapshotHeight,
			)
		}

		return nil, fmt.Errorf(
			"%w: the expiration height is %d, the height of the validation is %d",
			ErrExpiredTransaction,
			tx.Transaction.ExpirationHeight,
			expirationHeight,
		)
	}

	account, exists, err := snapshot.Account(tx.Transaction.Sender)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSnapshotRead, err)
	}

	if !exists {
		return nil, fmt.Errorf(
			"%w: the sender address is %x",
			ErrSenderAccountNotFound,
			tx.Transaction.Sender,
		)
	}

	if account.Nonce != tx.Transaction.Nonce {
		return nil, fmt.Errorf(
			"%w: the transaction nonce is %d, the account expects the nonce %d",
			ErrNonceMismatch,
			tx.Transaction.Nonce,
			account.Nonce,
		)
	}

	if account.Nonce == ^uint64(0) {
		return nil, fmt.Errorf(
			"%w: the nonce of the account is %d",
			ErrNonceExhausted,
			account.Nonce,
		)
	}

	if tx.Transaction.Fee < v.minimumFee {
		return nil, fmt.Errorf(
			"%w: the fee is %d, the minimum fee is %d",
			ErrFeeBelowMinimum,
			tx.Transaction.Fee,
			v.minimumFee,
		)
	}

	if tx.Transaction.Amount > ^uint64(0)-tx.Transaction.Fee {
		return nil, fmt.Errorf(
			"%w: the amount is %d and the fee is %d",
			ErrAmountFeeOverflow,
			tx.Transaction.Amount,
			tx.Transaction.Fee,
		)
	}

	requiredBalance := tx.Transaction.Amount + tx.Transaction.Fee

	if account.Balance < requiredBalance {
		return nil, fmt.Errorf(
			"%w: the balance is %d, the required balance is %d",
			ErrInsufficientBalance,
			account.Balance,
			requiredBalance,
		)
	}

	return &Result{
		ID:             staticResult.ID,
		SnapshotHeight: snapshotHeight,
	}, nil
}
