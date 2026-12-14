package state

import (
	"errors"
	"fmt"

	"github.com/pqchain/pqchain/crypto/transaction"
)

// AccountUpdate describes the update of one account of the chain.
//
// An update holds the state the account must hold before the update, and
// the state the account holds after the update. The two states are
// compared exactly, the balance and the nonce must both match.
type AccountUpdate struct {
	// Address is the address of the account to update.
	//
	// The address must not be the zero address.
	Address transaction.Address

	// Expected is the state the account must hold before the update.
	//
	// The value must be the zero value of AccountState when
	// ExpectedExists is false.
	Expected AccountState

	// ExpectedExists reports whether the account must exist before the
	// update.
	//
	// The field is the expectation of the caller. It is checked against
	// the state of the store.
	ExpectedExists bool

	// Next is the state of the account after the update.
	//
	// The account always exists after the update. The zero value of
	// AccountState is a valid state, it means an account that holds no
	// value and that expects the nonce zero.
	Next AccountState
}

// Store holds the state of the accounts of the chain.
//
// A store hands out read only snapshots, and it applies the updates of the
// accounts atomically.
//
// A store holds no global state. Its methods may be called by several
// goroutines at the same time.
type Store interface {
	// Snapshot returns a read only view of the state of the chain.
	//
	// The snapshot stands for one state version. It is not changed by a
	// later commit of the store.
	Snapshot() (Snapshot, error)

	// Commit applies the given updates to the state of the chain.
	//
	// Every update is checked before any account is changed. The updates
	// are applied atomically, either all of them are applied or none of
	// them is.
	//
	// The expected height must be the height of the store. The height of
	// the chain does not change, a commit applies the updates of the
	// accounts of one block.
	//
	// The same address must not appear twice in the updates.
	Commit(expectedHeight uint64, updates []AccountUpdate) error
}

// BlockStore holds the state of the accounts of the chain and applies the
// updates of one block atomically.
//
// A block store hands out read only snapshots, it applies the updates of
// the accounts of one block atomically, and it advances the height of the
// chain by one.
//
// A block store holds no global state. Its methods may be called by several
// goroutines at the same time.
type BlockStore interface {
	Store

	// CommitBlock applies the given updates to the state of the chain and
	// advances the height of the chain by one.
	//
	// The updates are applied atomically, either all of them are applied
	// or none of them is. A commit of a block may hold no update at all,
	// an empty block still advances the height of the chain.
	//
	// The expected height must be the height of the store. The height of
	// the store must not be the greatest height an unsigned integer can
	// hold, the height of the chain cannot be advanced beyond it.
	//
	// The same address must not appear twice in the updates.
	CommitBlock(expectedHeight uint64, updates []AccountUpdate) error
}

var (
	// ErrNilStore indicates that a nil store was used.
	ErrNilStore = errors.New("nil PQChain state store")

	// ErrInvalidAccountAddress indicates that an update holds the zero
	// address.
	ErrInvalidAccountAddress = errors.New("invalid PQChain state account address")

	// ErrInvalidAccountUpdate indicates that an update is malformed.
	ErrInvalidAccountUpdate = errors.New("invalid PQChain state account update")

	// ErrDuplicateAccountUpdate indicates that the same address appears
	// twice in the updates of one commit.
	ErrDuplicateAccountUpdate = errors.New("duplicate PQChain state account update")

	// ErrEmptyCommit indicates that a commit holds no update.
	ErrEmptyCommit = errors.New("empty PQChain state commit")

	// ErrHeightConflict indicates that the expected height of a commit is
	// not the height of the store.
	ErrHeightConflict = errors.New("PQChain state height conflict")

	// ErrAccountStateConflict indicates that the state of an account does
	// not match the state the update expects.
	ErrAccountStateConflict = errors.New("PQChain state account conflict")

	// ErrHeightOverflow indicates that the height of the chain cannot be
	// advanced any further.
	ErrHeightOverflow = errors.New("PQChain state height overflow")
)

// validateAccountUpdate checks the input of one update.
//
// The helper checks the shape of the update only. It never reads the state
// of the store.
func validateAccountUpdate(index int, update AccountUpdate) error {
	if isZeroAddress(update.Address) {
		return fmt.Errorf(
			"%w: the update %d holds the zero address",
			ErrInvalidAccountAddress,
			index,
		)
	}

	if !update.ExpectedExists && update.Expected != (AccountState{}) {
		return fmt.Errorf(
			"%w: the update %d expects a missing account and holds an expected state",
			ErrInvalidAccountUpdate,
			index,
		)
	}

	return nil
}
