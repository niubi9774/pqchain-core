package blockexecution

import (
	"bytes"
	"fmt"
	"sort"
	"sync"

	"github.com/pqchain/pqchain/crypto/transaction"
	"github.com/pqchain/pqchain/state"
)

// overlayAccount holds the state of one account of a block.
//
// The base fields hold the state of the account at the beginning of the
// block. The current fields hold the state of the account after the
// transactions of the block that were executed so far.
//
// The two states are never mixed. The base state is the expectation of the
// commit of the block, the current state is the state the next transaction
// of the block is checked against.
type overlayAccount struct {
	// base is the state of the account at the beginning of the block.
	base state.AccountState

	// baseExists reports whether the account existed at the beginning of
	// the block.
	baseExists bool

	// current is the state of the account after the transactions of the
	// block that were executed so far.
	current state.AccountState

	// currentExists reports whether the account exists after the
	// transactions of the block that were executed so far.
	currentExists bool
}

// overlay is the state of the chain while a block is executed.
//
// The overlay holds the accounts the block touches only. An account the
// block does not touch is never copied, it is read from the base snapshot
// when it is needed.
//
// The overlay implements the state store interface, the transaction
// executor executes the transactions of the block against it.
//
// The overlay advances no height. The height of the overlay is the height
// of the block, it never changes.
//
// The overlay holds no global state. Its methods may be called by several
// goroutines at the same time.
type overlay struct {
	// mu guards the accounts of the overlay.
	mu sync.Mutex

	// height is the height of the block. The field is only written by
	// newOverlay.
	height uint64

	// base is the snapshot of the chain at the beginning of the block.
	base state.Snapshot

	// accounts holds the accounts the block touches.
	accounts map[transaction.Address]*overlayAccount
}

// The overlay implements the state store interface.
var _ state.Store = (*overlay)(nil)

// newOverlay returns an overlay that holds the given base snapshot.
//
// The overlay stands at the given height. The base snapshot is the state of
// the chain at the beginning of the block.
func newOverlay(base state.Snapshot, height uint64) *overlay {
	return &overlay{
		height:   height,
		base:     base,
		accounts: make(map[transaction.Address]*overlayAccount),
	}
}

// Snapshot returns an immutable view of the state of the overlay.
//
// The view holds the accounts the block touched at the moment it was
// created. An account the block did not touch is read from the base
// snapshot.
//
// The height of the view is the height of the block. A later transaction
// of the block never changes a view that was already returned.
func (o *overlay) Snapshot() (state.Snapshot, error) {
	if o == nil {
		return nil, fmt.Errorf("%w: nil overlay", ErrNilOverlay)
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	copied := make(map[transaction.Address]state.AccountState, len(o.accounts))
	exists := make(map[transaction.Address]bool, len(o.accounts))

	for address, account := range o.accounts {
		copied[address] = account.current
		exists[address] = account.currentExists
	}

	return &overlaySnapshot{
		height:   o.height,
		accounts: copied,
		exists:   exists,
		base:     o.base,
	}, nil
}

// Commit applies the given updates to the state of the overlay.
//
// The expected height must be the height of the block. The overlay advances
// no height.
//
// Every update is checked before any account is changed. The expected state
// of every account is compared with the current state of the overlay and
// not with the state at the beginning of the block, because a transaction
// of the block may have changed the account already.
//
// The state of an account at the beginning of the block is recorded when
// the block touches the account for the first time. The base state of an
// account the block touched already never changes.
//
// A failing commit changes nothing at all.
func (o *overlay) Commit(
	expectedHeight uint64,
	updates []state.AccountUpdate,
) error {
	if o == nil {
		return fmt.Errorf("%w: nil overlay", ErrNilOverlay)
	}

	if len(updates) == 0 {
		return fmt.Errorf("%w: the commit holds no update", state.ErrEmptyCommit)
	}

	seen := make(map[transaction.Address]struct{}, len(updates))

	for i := range updates {
		update := &updates[i]

		if isZeroAddress(update.Address) {
			return fmt.Errorf(
				"%w: the update %d holds the zero address",
				state.ErrInvalidAccountAddress,
				i,
			)
		}

		if !update.ExpectedExists && update.Expected != (state.AccountState{}) {
			return fmt.Errorf(
				"%w: the update %d expects a missing account and holds an expected state",
				state.ErrInvalidAccountUpdate,
				i,
			)
		}

		if _, ok := seen[update.Address]; ok {
			return fmt.Errorf(
				"%w: the update %d holds the address %x twice",
				state.ErrDuplicateAccountUpdate,
				i,
				update.Address,
			)
		}

		seen[update.Address] = struct{}{}
	}

	if expectedHeight != o.height {
		return fmt.Errorf(
			"%w: the expected height is %d, the height of the block is %d",
			state.ErrHeightConflict,
			expectedHeight,
			o.height,
		)
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	// The current state of every account is read before the first account
	// is changed.
	current := make(map[transaction.Address]state.AccountState, len(updates))
	exists := make(map[transaction.Address]bool, len(updates))

	for i := range updates {
		update := &updates[i]

		account, ok, err := o.currentAccount(update.Address)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrSnapshotRead, err)
		}

		current[update.Address] = account
		exists[update.Address] = ok

		if !update.ExpectedExists {
			if ok {
				return fmt.Errorf(
					"%w: the account %x exists",
					state.ErrAccountStateConflict,
					update.Address,
				)
			}

			continue
		}

		if !ok {
			return fmt.Errorf(
				"%w: the account %x does not exist",
				state.ErrAccountStateConflict,
				update.Address,
			)
		}

		if account != update.Expected {
			return fmt.Errorf(
				"%w: the account %x holds the state %+v, want %+v",
				state.ErrAccountStateConflict,
				update.Address,
				account,
				update.Expected,
			)
		}
	}

	// The base state of an account is recorded when the block touches the
	// account for the first time.
	for i := range updates {
		address := updates[i].Address

		if _, ok := o.accounts[address]; ok {
			continue
		}

		o.accounts[address] = &overlayAccount{
			base:          current[address],
			baseExists:    exists[address],
			current:       current[address],
			currentExists: exists[address],
		}
	}

	// Every account is changed only after every account was checked.
	for i := range updates {
		update := &updates[i]

		account := o.accounts[update.Address]
		account.current = update.Next
		account.currentExists = true
	}

	return nil
}

// updates returns the update of every account the block touched.
//
// The update of an account holds the state of the account at the beginning
// of the block and the state of the account at the end of the block. The
// state of an account in the middle of the block is never used.
//
// The updates hold one entry per address. The addresses are sorted in
// ascending byte order.
func (o *overlay) updates() []state.AccountUpdate {
	if o == nil {
		return nil
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	if len(o.accounts) == 0 {
		return nil
	}

	addresses := make([]transaction.Address, 0, len(o.accounts))

	for address := range o.accounts {
		addresses = append(addresses, address)
	}

	sort.Slice(addresses, func(i, j int) bool {
		return bytes.Compare(addresses[i][:], addresses[j][:]) < 0
	})

	updates := make([]state.AccountUpdate, 0, len(addresses))

	for _, address := range addresses {
		account := o.accounts[address]

		updates = append(updates, state.AccountUpdate{
			Address:        address,
			Expected:       account.base,
			ExpectedExists: account.baseExists,
			Next:           account.current,
		})
	}

	return updates
}

// currentAccount returns the current state of the given account.
//
// The account is read from the accounts of the overlay when the block
// touched it, and from the base snapshot otherwise.
//
// The caller holds the lock of the overlay.
func (o *overlay) currentAccount(
	address transaction.Address,
) (state.AccountState, bool, error) {
	if account, ok := o.accounts[address]; ok {
		return account.current, account.currentExists, nil
	}

	if o.base == nil {
		return state.AccountState{}, false, fmt.Errorf(
			"%w: nil snapshot",
			ErrNilSnapshot,
		)
	}

	return o.base.Account(address)
}

// overlaySnapshot is an immutable view of the state of an overlay.
//
// The view holds the accounts the block touched at the moment it was
// created. An account the block did not touch is read from the base
// snapshot, the base snapshot never changes.
//
// The view needs no lock, it is read only.
type overlaySnapshot struct {
	// height is the height of the block.
	height uint64

	// accounts holds the state of the accounts the block touched.
	accounts map[transaction.Address]state.AccountState

	// exists holds the existence of the accounts the block touched.
	exists map[transaction.Address]bool

	// base is the snapshot of the chain at the beginning of the block.
	base state.Snapshot
}

// The overlay view implements the snapshot interface.
var _ state.Snapshot = (*overlaySnapshot)(nil)

// Account returns the state of the account of the given address.
func (s *overlaySnapshot) Account(
	address transaction.Address,
) (state.AccountState, bool, error) {
	if account, ok := s.accounts[address]; ok {
		return account, s.exists[address], nil
	}

	if s.base == nil {
		return state.AccountState{}, false, fmt.Errorf(
			"%w: nil snapshot",
			ErrNilSnapshot,
		)
	}

	return s.base.Account(address)
}

// Height returns the height of the block.
func (s *overlaySnapshot) Height() uint64 {
	return s.height
}

// isZeroAddress reports whether an address holds only zero bytes.
func isZeroAddress(address transaction.Address) bool {
	for _, b := range address {
		if b != 0 {
			return false
		}
	}

	return true
}
