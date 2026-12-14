package state

import (
	"fmt"
	"math"
	"sync"

	"github.com/pqchain/pqchain/crypto/transaction"
)

// MemoryStore holds the state of the accounts of the chain in memory.
//
// The store keeps the accounts in a map that it guards with a read write
// mutex. It never hands the map out, the callers only receive copies.
//
// A snapshot of the store is a copy of the accounts taken under the lock.
// The snapshot is immutable, a later commit of the store never changes it.
//
// The store holds no global state. Its methods may be called by several
// goroutines at the same time.
//
// The zero value of the store is usable. It holds no account, and its first
// successful commit creates the account map.
type MemoryStore struct {
	// mu guards the height and the accounts of the store.
	mu sync.RWMutex

	// height is the height of the chain the store stands for. The field
	// is only written by CommitBlock.
	height uint64

	// accounts holds the state of the accounts of the chain. The map is
	// only read and written under the lock.
	accounts map[transaction.Address]AccountState
}

// The memory store implements the store interface.
var _ Store = (*MemoryStore)(nil)

// The memory store implements the block store interface.
var _ BlockStore = (*MemoryStore)(nil)

// NewMemoryStore returns a store that holds the given accounts at the given
// height.
//
// The accounts map may be nil, it then means that the chain holds no
// account. The map is copied, the caller cannot change the store through
// the map it passes.
//
// The address of an account must not be the zero address. The balance and
// the nonce of an account are not restricted.
func NewMemoryStore(
	height uint64,
	accounts map[transaction.Address]AccountState,
) (*MemoryStore, error) {
	copied := make(map[transaction.Address]AccountState, len(accounts))

	for address, account := range accounts {
		if isZeroAddress(address) {
			return nil, fmt.Errorf(
				"%w: the account %x is the zero address",
				ErrInvalidAccountAddress,
				address,
			)
		}

		copied[address] = account
	}

	return &MemoryStore{
		height:   height,
		accounts: copied,
	}, nil
}

// Snapshot returns a read only view of the state of the chain.
//
// The snapshot holds a copy of the accounts of the store taken under the
// lock, and the height it holds is the height of the same state version.
//
// A later commit of the store never changes the snapshot.
func (s *MemoryStore) Snapshot() (Snapshot, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrNilStore)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	copied := make(map[transaction.Address]AccountState, len(s.accounts))

	for address, account := range s.accounts {
		copied[address] = account
	}

	return &snapshotView{
		height:   s.height,
		accounts: copied,
	}, nil
}

// Commit applies the given updates to the state of the chain.
//
// The expected height must be the height of the store. The height of the
// chain does not change.
//
// Every update is checked before any account is changed. The expected state
// of every account is checked before the first account is written, and the
// writes happen in one step under the exclusive lock. A failing commit
// changes nothing at all.
//
// The same address must not appear twice in the updates. The updates slice
// is not kept, the store only holds the states it applied.
//
// A commit holds at least one update. The height of the chain is advanced
// by CommitBlock only.
func (s *MemoryStore) Commit(
	expectedHeight uint64,
	updates []AccountUpdate,
) error {
	return s.commit(expectedHeight, updates, false)
}

// CommitBlock applies the given updates to the state of the chain and
// advances the height of the chain by one.
//
// The expected height must be the height of the store. The height of the
// store must not be the greatest height an unsigned integer can hold, the
// height of the chain cannot be advanced beyond it.
//
// Every update is checked before any account is changed. The expected state
// of every account is checked before the first account is written, and the
// writes and the advance of the height happen in one step under the
// exclusive lock. A failing commit changes neither an account nor the
// height.
//
// The same address must not appear twice in the updates. The updates slice
// is not kept, the store only holds the states it applied.
//
// A commit of a block may hold no update at all, an empty block still
// advances the height of the chain.
func (s *MemoryStore) CommitBlock(
	expectedHeight uint64,
	updates []AccountUpdate,
) error {
	return s.commit(expectedHeight, updates, true)
}

// commit applies the given updates to the state of the chain.
//
// The commit is the shared body of Commit and of CommitBlock. The flag
// tells whether the height of the chain is advanced by one.
//
// The checks run in a fixed order. The store comes first, the shape of the
// updates comes second, the height comes third, the state of the accounts
// comes fourth, and the accounts are written last.
//
// Every account is checked before the first account is written, and the
// writes and the advance of the height happen in one step under the
// exclusive lock. A failing commit changes nothing at all.
//
// The updates slice is not kept, the store only holds the states it
// applied.
func (s *MemoryStore) commit(
	expectedHeight uint64,
	updates []AccountUpdate,
	advanceHeight bool,
) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrNilStore)
	}

	if len(updates) == 0 && !advanceHeight {
		return fmt.Errorf("%w: the commit holds no update", ErrEmptyCommit)
	}

	seen := make(map[transaction.Address]struct{}, len(updates))

	for i := range updates {
		if err := validateAccountUpdate(i, updates[i]); err != nil {
			return err
		}

		if _, ok := seen[updates[i].Address]; ok {
			return fmt.Errorf(
				"%w: the update %d holds the address %x twice",
				ErrDuplicateAccountUpdate,
				i,
				updates[i].Address,
			)
		}

		seen[updates[i].Address] = struct{}{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if expectedHeight != s.height {
		return fmt.Errorf(
			"%w: the expected height is %d, the height of the store is %d",
			ErrHeightConflict,
			expectedHeight,
			s.height,
		)
	}

	if advanceHeight && s.height == math.MaxUint64 {
		return fmt.Errorf(
			"%w: the height of the store is %d",
			ErrHeightOverflow,
			s.height,
		)
	}

	for i := range updates {
		update := &updates[i]

		current, exists := s.accounts[update.Address]

		if !update.ExpectedExists {
			if exists {
				return fmt.Errorf(
					"%w: the account %x exists",
					ErrAccountStateConflict,
					update.Address,
				)
			}

			continue
		}

		if !exists {
			return fmt.Errorf(
				"%w: the account %x does not exist",
				ErrAccountStateConflict,
				update.Address,
			)
		}

		if current != update.Expected {
			return fmt.Errorf(
				"%w: the account %x holds the state %+v, want %+v",
				ErrAccountStateConflict,
				update.Address,
				current,
				update.Expected,
			)
		}
	}

	// The zero value of the store holds no account map. The map is created
	// here, after every account state has been checked, so that a failing
	// commit changes nothing at all.
	if s.accounts == nil {
		s.accounts = make(map[transaction.Address]AccountState, len(updates))
	}

	for i := range updates {
		s.accounts[updates[i].Address] = updates[i].Next
	}

	if advanceHeight {
		s.height++
	}

	return nil
}

// snapshotView is a read only view of the state of a memory store.
//
// The view holds a copy of the accounts of the store. It is immutable, it
// needs no lock, and it offers no write method.
type snapshotView struct {
	// height is the height of the chain the view stands for.
	height uint64

	// accounts holds the state of the accounts of the view.
	accounts map[transaction.Address]AccountState
}

// The memory view implements the snapshot interface.
var _ Snapshot = (*snapshotView)(nil)

// Account returns the state of the account of the given address.
//
// The state is a copy, the caller cannot change the view through it.
func (v *snapshotView) Account(
	address transaction.Address,
) (AccountState, bool, error) {
	account, ok := v.accounts[address]

	return account, ok, nil
}

// Height returns the block height of the view.
func (v *snapshotView) Height() uint64 {
	return v.height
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
