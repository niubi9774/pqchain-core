package state

import (
	"errors"
	"math"
	"reflect"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/transaction"
)

// newTestStore returns a store that holds the given accounts.
func newTestStore(
	t *testing.T,
	height uint64,
	accounts map[transaction.Address]AccountState,
) *MemoryStore {
	t.Helper()

	store, err := NewMemoryStore(height, accounts)
	if err != nil {
		t.Fatalf("NewMemoryStore() error = %v", err)
	}

	return store
}

// storeAccounts returns the state of the given accounts of the store.
func storeAccounts(
	t *testing.T,
	store *MemoryStore,
	addresses ...transaction.Address,
) map[transaction.Address]AccountState {
	t.Helper()

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	accounts := make(map[transaction.Address]AccountState, len(addresses))

	for _, address := range addresses {
		account, exists, err := snapshot.Account(address)
		if err != nil {
			t.Fatalf("Account() error = %v", err)
		}

		if !exists {
			t.Fatalf("the account %x is missing", address)
		}

		accounts[address] = account
	}

	return accounts
}

func TestNewMemoryStoreAcceptsAnEmptyAccountMap(t *testing.T) {
	store := newTestStore(t, 7, map[transaction.Address]AccountState{})

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 7 {
		t.Fatalf("the height = %d, want 7", got)
	}

	address := testAddress(0x11)

	_, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if exists {
		t.Fatal("the store holds an account it should not hold")
	}
}

func TestNewMemoryStoreAcceptsAccounts(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 500, Nonce: 3},
	})

	account, exists, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account.Balance != 500 || account.Nonce != 3 {
		t.Fatalf("the account holds the state %+v, want {500 3}", account)
	}
}

func TestNewMemoryStoreAcceptsANilAccountMap(t *testing.T) {
	store := newTestStore(t, 0, nil)

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 0 {
		t.Fatalf("the height = %d, want 0", got)
	}

	_, exists, err := snapshot.Account(testAddress(0x11))
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if exists {
		t.Fatal("the store holds an account it should not hold")
	}
}

func TestNewMemoryStoreCopiesTheAccountMap(t *testing.T) {
	address := testAddress(0x11)

	accounts := map[transaction.Address]AccountState{
		address: {Balance: 500, Nonce: 3},
	}

	store := newTestStore(t, 1, accounts)

	accounts[address] = AccountState{Balance: 1, Nonce: 1}
	accounts[testAddress(0x22)] = AccountState{Balance: 2, Nonce: 2}

	account, exists, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account.Balance != 500 || account.Nonce != 3 {
		t.Fatalf("the account holds the state %+v, want {500 3}", account)
	}

	other, exists, err := storeAccount(t, store, testAddress(0x22))
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if exists {
		t.Fatalf("the account %x exists, want a missing account", other)
	}
}

func TestNewMemoryStoreRejectsTheZeroAddress(t *testing.T) {
	store, err := NewMemoryStore(1, map[transaction.Address]AccountState{
		transaction.Address{}: {Balance: 1, Nonce: 1},
	})
	if err == nil {
		t.Fatal("NewMemoryStore() accepted the zero address")
	}

	if store != nil {
		t.Fatal("NewMemoryStore() returned a store for the zero address")
	}

	if !errors.Is(err, ErrInvalidAccountAddress) {
		t.Fatalf("NewMemoryStore() error = %v, want %v", err, ErrInvalidAccountAddress)
	}
}

func TestNewMemoryStoreAcceptsZeroBalanceAndNonce(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 0, Nonce: 0},
	})

	account, exists, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account.Balance != 0 || account.Nonce != 0 {
		t.Fatalf("the account holds the state %+v, want {0 0}", account)
	}
}

// storeAccount returns the state of one account of the store.
func storeAccount(
	t *testing.T,
	store *MemoryStore,
	address transaction.Address,
) (AccountState, bool, error) {
	t.Helper()

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	return snapshot.Account(address)
}

func TestMemoryStoreSnapshotReadsAnAccount(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	account, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("Account() reported a missing account")
	}

	if account.Balance != 700 || account.Nonce != 8 {
		t.Fatalf("Account() returned the state %+v, want {700 8}", account)
	}
}

func TestMemoryStoreSnapshotReportsAMissingAccount(t *testing.T) {
	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		testAddress(0x11): {Balance: 700, Nonce: 8},
	})

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	account, exists, err := snapshot.Account(testAddress(0x22))
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if exists {
		t.Fatal("Account() reported an existing account")
	}

	if account != (AccountState{}) {
		t.Fatalf("Account() returned the state %+v, want the zero state", account)
	}
}

func TestMemoryStoreSnapshotReturnsTheHeight(t *testing.T) {
	store := newTestStore(t, 4242, nil)

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 4242 {
		t.Fatalf("Height() = %d, want 4242", got)
	}
}

func TestMemoryStoreSnapshotReturnsValueCopies(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	account, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("Account() reported a missing account")
	}

	account.Balance = 1
	account.Nonce = 1

	again, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("Account() reported a missing account")
	}

	if again.Balance != 700 || again.Nonce != 8 {
		t.Fatalf("Account() returned the state %+v, want {700 8}", again)
	}
}

func TestMemoryStoreSnapshotIsNotChangedByALaterCommit(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	err = store.Commit(1, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	account, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("Account() reported a missing account")
	}

	if account.Balance != 700 || account.Nonce != 8 {
		t.Fatalf("the snapshot holds the state %+v, want {700 8}", account)
	}
}

func TestMemoryStoreSnapshotsAreIndependent(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	first, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	err = store.Commit(1, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	second, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	firstAccount, _, err := first.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if firstAccount.Balance != 700 || firstAccount.Nonce != 8 {
		t.Fatalf("the first snapshot holds the state %+v, want {700 8}", firstAccount)
	}

	secondAccount, _, err := second.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if secondAccount.Balance != 1 || secondAccount.Nonce != 9 {
		t.Fatalf("the second snapshot holds the state %+v, want {1 9}", secondAccount)
	}

	if first.Height() != second.Height() {
		t.Fatalf(
			"the heights are %d and %d, want the same height",
			first.Height(),
			second.Height(),
		)
	}
}

func TestMemoryStoreCommitUpdatesOneAccount(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 100, Nonce: 9},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	account, exists, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account.Balance != 100 || account.Nonce != 9 {
		t.Fatalf("the account holds the state %+v, want {100 9}", account)
	}
}

func TestMemoryStoreCommitUpdatesSeveralAccounts(t *testing.T) {
	first := testAddress(0x11)
	second := testAddress(0x22)
	third := testAddress(0x33)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		first:  {Balance: 100, Nonce: 1},
		second: {Balance: 200, Nonce: 2},
		third:  {Balance: 300, Nonce: 3},
	})

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        first,
			Expected:       AccountState{Balance: 100, Nonce: 1},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 2},
		},
		{
			Address:        second,
			Expected:       AccountState{Balance: 200, Nonce: 2},
			ExpectedExists: true,
			Next:           AccountState{Balance: 2, Nonce: 3},
		},
		{
			Address:        third,
			Expected:       AccountState{Balance: 300, Nonce: 3},
			ExpectedExists: true,
			Next:           AccountState{Balance: 3, Nonce: 4},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	accounts := storeAccounts(t, store, first, second, third)

	want := map[transaction.Address]AccountState{
		first:  {Balance: 1, Nonce: 2},
		second: {Balance: 2, Nonce: 3},
		third:  {Balance: 3, Nonce: 4},
	}

	if !reflect.DeepEqual(accounts, want) {
		t.Fatalf("the accounts are %+v, want %+v", accounts, want)
	}
}

func TestMemoryStoreCommitCreatesAnAccount(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, nil)

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{},
			ExpectedExists: false,
			Next:           AccountState{Balance: 42, Nonce: 1},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	account, exists, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account.Balance != 42 || account.Nonce != 1 {
		t.Fatalf("the account holds the state %+v, want {42 1}", account)
	}
}

func TestMemoryStoreCommitCreatesAnAccountWithAZeroState(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, nil)

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{},
			ExpectedExists: false,
			Next:           AccountState{},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	account, exists, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account.Balance != 0 || account.Nonce != 0 {
		t.Fatalf("the account holds the state %+v, want {0 0}", account)
	}
}

func TestMemoryStoreCommitDoesNotChangeTheHeight(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 77, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.Commit(77, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 77 {
		t.Fatalf("the height = %d, want 77", got)
	}
}

func TestMemoryStoreCommitRejectsANilStore(t *testing.T) {
	var store *MemoryStore

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        testAddress(0x11),
			ExpectedExists: false,
			Next:           AccountState{Balance: 1},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a nil store")
	}

	if !errors.Is(err, ErrNilStore) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrNilStore)
	}

	snapshot, err := store.Snapshot()
	if err == nil {
		t.Fatal("Snapshot() accepted a nil store")
	}

	if snapshot != nil {
		t.Fatalf("Snapshot() returned %v, want nil", snapshot)
	}

	if !errors.Is(err, ErrNilStore) {
		t.Fatalf("Snapshot() error = %v, want %v", err, ErrNilStore)
	}
}

func TestMemoryStoreCommitRejectsAnEmptyUpdateList(t *testing.T) {
	store := newTestStore(t, 1, nil)

	err := store.Commit(1, nil)
	if err == nil {
		t.Fatal("Commit() accepted an empty update list")
	}

	if !errors.Is(err, ErrEmptyCommit) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrEmptyCommit)
	}

	err = store.Commit(1, []AccountUpdate{})
	if err == nil {
		t.Fatal("Commit() accepted an empty update list")
	}

	if !errors.Is(err, ErrEmptyCommit) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrEmptyCommit)
	}
}

func TestMemoryStoreCommitRejectsTheZeroAddress(t *testing.T) {
	store := newTestStore(t, 1, nil)

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        transaction.Address{},
			ExpectedExists: false,
			Next:           AccountState{Balance: 1},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted the zero address")
	}

	if !errors.Is(err, ErrInvalidAccountAddress) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrInvalidAccountAddress)
	}
}

func TestMemoryStoreCommitRejectsADuplicateAddress(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 2, Nonce: 10},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted the same address twice")
	}

	if !errors.Is(err, ErrDuplicateAccountUpdate) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrDuplicateAccountUpdate)
	}

	account, _, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if account.Balance != 700 || account.Nonce != 8 {
		t.Fatalf("the account holds the state %+v, want {700 8}", account)
	}
}

func TestMemoryStoreCommitRejectsAnExpectedStateOfAMissingAccount(t *testing.T) {
	store := newTestStore(t, 1, nil)

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        testAddress(0x11),
			Expected:       AccountState{Balance: 1, Nonce: 1},
			ExpectedExists: false,
			Next:           AccountState{Balance: 2, Nonce: 2},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted an expected state of a missing account")
	}

	if !errors.Is(err, ErrInvalidAccountUpdate) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrInvalidAccountUpdate)
	}
}

func TestMemoryStoreCommitDoesNotKeepTheUpdateSlice(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	updates := []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 100, Nonce: 9},
		},
	}

	err := store.Commit(1, updates)
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	updates[0].Next = AccountState{Balance: 999, Nonce: 999}
	updates[0].Address = testAddress(0x22)

	account, exists, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account.Balance != 100 || account.Nonce != 9 {
		t.Fatalf("the account holds the state %+v, want {100 9}", account)
	}
}

func TestMemoryStoreCommitRejectsAHeightMismatch(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 10, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.Commit(9, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a wrong height")
	}

	if !errors.Is(err, ErrHeightConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrHeightConflict)
	}

	account, _, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if account.Balance != 700 || account.Nonce != 8 {
		t.Fatalf("the account holds the state %+v, want {700 8}", account)
	}
}

func TestMemoryStoreCommitRejectsAMissingExpectedAccount(t *testing.T) {
	store := newTestStore(t, 1, nil)

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        testAddress(0x11),
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a missing account")
	}

	if !errors.Is(err, ErrAccountStateConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrAccountStateConflict)
	}
}

func TestMemoryStoreCommitRejectsABalanceMismatch(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 701, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a balance mismatch")
	}

	if !errors.Is(err, ErrAccountStateConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrAccountStateConflict)
	}
}

func TestMemoryStoreCommitRejectsANonceMismatch(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 9},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a nonce mismatch")
	}

	if !errors.Is(err, ErrAccountStateConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrAccountStateConflict)
	}
}

func TestMemoryStoreCommitRejectsAnExistingAccountThatMustNotExist(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{},
			ExpectedExists: false,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted an existing account that must not exist")
	}

	if !errors.Is(err, ErrAccountStateConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrAccountStateConflict)
	}
}

func TestMemoryStoreCommitRejectsAPartiallyFailingUpdate(t *testing.T) {
	first := testAddress(0x11)
	second := testAddress(0x22)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		first:  {Balance: 100, Nonce: 1},
		second: {Balance: 200, Nonce: 2},
	})

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        first,
			Expected:       AccountState{Balance: 100, Nonce: 1},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
		{
			Address:        second,
			Expected:       AccountState{Balance: 999, Nonce: 2},
			ExpectedExists: true,
			Next:           AccountState{Balance: 2, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a conflicting update")
	}

	if !errors.Is(err, ErrAccountStateConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrAccountStateConflict)
	}
}

func TestMemoryStoreCommitLeavesEveryAccountUnchangedAfterAFailure(t *testing.T) {
	first := testAddress(0x11)
	second := testAddress(0x22)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		first:  {Balance: 100, Nonce: 1},
		second: {Balance: 200, Nonce: 2},
	})

	before := storeAccounts(t, store, first, second)

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        first,
			Expected:       AccountState{Balance: 100, Nonce: 1},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
		{
			Address:        second,
			Expected:       AccountState{Balance: 999, Nonce: 2},
			ExpectedExists: true,
			Next:           AccountState{Balance: 2, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a conflicting update")
	}

	after := storeAccounts(t, store, first, second)

	if !reflect.DeepEqual(before, after) {
		t.Fatalf("the accounts are %+v, want %+v", after, before)
	}
}

func TestMemoryStoreCommitLetsOnlyOneGoroutineWin(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 100, Nonce: 1},
	})

	updates := []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 100, Nonce: 1},
			ExpectedExists: true,
			Next:           AccountState{Balance: 50, Nonce: 2},
		},
	}

	const goroutines = 2

	start := make(chan struct{})
	results := make(chan error, goroutines)

	var group sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		group.Add(1)

		go func() {
			defer group.Done()

			<-start

			results <- store.Commit(1, updates)
		}()
	}

	close(start)
	group.Wait()
	close(results)

	succeeded := 0

	for err := range results {
		if err == nil {
			succeeded++
			continue
		}

		if !errors.Is(err, ErrAccountStateConflict) {
			t.Fatalf("Commit() error = %v, want %v", err, ErrAccountStateConflict)
		}
	}

	if succeeded != 1 {
		t.Fatalf("%d commits succeeded, want 1", succeeded)
	}

	account, _, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if account.Balance != 50 || account.Nonce != 2 {
		t.Fatalf("the account holds the state %+v, want {50 2}", account)
	}
}

func TestMemoryStoreCommitLeavesNoPartialUpdateAfterAFailure(t *testing.T) {
	first := testAddress(0x11)
	second := testAddress(0x22)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		first:  {Balance: 100, Nonce: 1},
		second: {Balance: 200, Nonce: 2},
	})

	before := storeAccounts(t, store, first, second)

	err := store.Commit(1, []AccountUpdate{
		{
			Address:        first,
			Expected:       AccountState{Balance: 100, Nonce: 1},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
		{
			Address:        second,
			Expected:       AccountState{Balance: 999, Nonce: 2},
			ExpectedExists: true,
			Next:           AccountState{Balance: 2, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a conflicting update")
	}

	after := storeAccounts(t, store, first, second)

	if !reflect.DeepEqual(before, after) {
		t.Fatalf("the accounts are %+v, want %+v", after, before)
	}
}

func TestMemoryStoreSupportsConcurrentSnapshots(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 3, map[transaction.Address]AccountState{
		address: {Balance: 100, Nonce: 1},
	})

	const goroutines = 8
	const iterations = 50

	failures := make(chan string, goroutines*iterations)

	var group sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		group.Add(1)

		go func() {
			defer group.Done()

			for j := 0; j < iterations; j++ {
				snapshot, err := store.Snapshot()
				if err != nil {
					failures <- err.Error()
					return
				}

				if got := snapshot.Height(); got != 3 {
					failures <- "Snapshot() returned a wrong height"
					return
				}

				account, exists, err := snapshot.Account(address)
				if err != nil {
					failures <- err.Error()
					return
				}

				if !exists || account.Balance != 100 || account.Nonce != 1 {
					failures <- "Snapshot() returned a wrong state"
					return
				}
			}
		}()
	}

	group.Wait()
	close(failures)

	for message := range failures {
		t.Fatal(message)
	}
}

func TestMemoryStoreSupportsConcurrentSnapshotAndCommit(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 100, Nonce: 1},
	})

	const goroutines = 8
	const iterations = 25

	failures := make(chan string, goroutines*iterations)

	var group sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		group.Add(1)

		go func(index int) {
			defer group.Done()

			for j := 0; j < iterations; j++ {
				snapshot, err := store.Snapshot()
				if err != nil {
					failures <- err.Error()
					return
				}

				account, exists, err := snapshot.Account(address)
				if err != nil {
					failures <- err.Error()
					return
				}

				if !exists {
					failures <- "Snapshot() reported a missing account"
					return
				}

				if account.Balance != 100 && account.Balance != 50 {
					failures <- "Snapshot() returned a wrong balance"
					return
				}

				if account.Nonce != 1 && account.Nonce != 2 {
					failures <- "Snapshot() returned a wrong nonce"
					return
				}

				if index%2 == 0 {
					err = store.Commit(1, []AccountUpdate{
						{
							Address:        address,
							Expected:       AccountState{Balance: 100, Nonce: 1},
							ExpectedExists: true,
							Next:           AccountState{Balance: 50, Nonce: 2},
						},
					})
					if err != nil && !errors.Is(err, ErrAccountStateConflict) {
						failures <- err.Error()
						return
					}
				}
			}
		}(i)
	}

	group.Wait()
	close(failures)

	for message := range failures {
		t.Fatal(message)
	}
}

func TestMemoryStoreErrorsAreRecognizedByErrorsIs(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 1, map[transaction.Address]AccountState{
		address: {Balance: 100, Nonce: 1},
	})

	cases := []struct {
		name   string
		run    func() error
		target error
	}{
		{
			name: "nil store",
			run: func() error {
				var store *MemoryStore

				return store.Commit(1, []AccountUpdate{{Address: address}})
			},
			target: ErrNilStore,
		},
		{
			name: "nil store snapshot",
			run: func() error {
				var store *MemoryStore

				_, err := store.Snapshot()

				return err
			},
			target: ErrNilStore,
		},
		{
			name: "empty commit",
			run: func() error {
				return store.Commit(1, nil)
			},
			target: ErrEmptyCommit,
		},
		{
			name: "invalid address",
			run: func() error {
				return store.Commit(1, []AccountUpdate{
					{
						Address: transaction.Address{},
					},
				})
			},
			target: ErrInvalidAccountAddress,
		},
		{
			name: "invalid update",
			run: func() error {
				return store.Commit(1, []AccountUpdate{
					{
						Address:        address,
						Expected:       AccountState{Balance: 1},
						ExpectedExists: false,
					},
				})
			},
			target: ErrInvalidAccountUpdate,
		},
		{
			name: "duplicate update",
			run: func() error {
				return store.Commit(1, []AccountUpdate{
					{Address: address},
					{Address: address},
				})
			},
			target: ErrDuplicateAccountUpdate,
		},
		{
			name: "height conflict",
			run: func() error {
				return store.Commit(2, []AccountUpdate{{Address: address}})
			},
			target: ErrHeightConflict,
		},
		{
			name: "account state conflict",
			run: func() error {
				return store.Commit(1, []AccountUpdate{
					{
						Address:        address,
						Expected:       AccountState{Balance: 999, Nonce: 1},
						ExpectedExists: true,
					},
				})
			},
			target: ErrAccountStateConflict,
		},
		{
			name: "nil block store",
			run: func() error {
				var store *MemoryStore

				return store.CommitBlock(1, nil)
			},
			target: ErrNilStore,
		},
		{
			name: "height overflow",
			run: func() error {
				overflow := newTestStore(t, math.MaxUint64, nil)

				return overflow.CommitBlock(math.MaxUint64, nil)
			},
			target: ErrHeightOverflow,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := testCase.run()
			if err == nil {
				t.Fatal("the call returned no error")
			}

			if !errors.Is(err, testCase.target) {
				t.Fatalf(
					"the error = %v, want %v",
					err,
					testCase.target,
				)
			}
		})
	}
}

func TestMemoryStoreZeroValueCanCommit(t *testing.T) {
	var store MemoryStore

	address := testAddress(0x11)

	next := AccountState{Balance: 500, Nonce: 2}

	err := store.Commit(0, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{},
			ExpectedExists: false,
			Next:           next,
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 0 {
		t.Fatalf("the height = %d, want 0", got)
	}

	account, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account != next {
		t.Fatalf("the account holds the state %+v, want %+v", account, next)
	}
}

func TestMemoryStoreZeroValueRejectsInvalidCommitWithoutMutation(t *testing.T) {
	var store MemoryStore

	first := testAddress(0x11)
	second := testAddress(0x22)

	err := store.Commit(0, []AccountUpdate{
		{
			Address:        first,
			Expected:       AccountState{},
			ExpectedExists: false,
			Next:           AccountState{Balance: 100, Nonce: 1},
		},
		{
			Address:        second,
			Expected:       AccountState{Balance: 999, Nonce: 1},
			ExpectedExists: true,
			Next:           AccountState{Balance: 200, Nonce: 1},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a conflicting update")
	}

	if !errors.Is(err, ErrAccountStateConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrAccountStateConflict)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	for _, address := range []transaction.Address{first, second} {
		_, exists, err := snapshot.Account(address)
		if err != nil {
			t.Fatalf("Account() error = %v", err)
		}

		if exists {
			t.Fatalf("the account %x exists, want a missing account", address)
		}
	}

	err = store.Commit(0, []AccountUpdate{
		{
			Address:        first,
			Expected:       AccountState{},
			ExpectedExists: false,
			Next:           AccountState{Balance: 100, Nonce: 1},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	account, exists, err := storeAccount(t, &store, first)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account != (AccountState{Balance: 100, Nonce: 1}) {
		t.Fatalf("the account holds the state %+v, want {100 1}", account)
	}
}

func TestMemoryStoreCommitBlockUpdatesSeveralAccountsAndAdvancesTheHeight(t *testing.T) {
	first := testAddress(0x11)
	second := testAddress(0x22)

	store := newTestStore(t, 10, map[transaction.Address]AccountState{
		first:  {Balance: 100, Nonce: 1},
		second: {Balance: 200, Nonce: 2},
	})

	err := store.CommitBlock(10, []AccountUpdate{
		{
			Address:        first,
			Expected:       AccountState{Balance: 100, Nonce: 1},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
		{
			Address:        second,
			Expected:       AccountState{Balance: 200, Nonce: 2},
			ExpectedExists: true,
			Next:           AccountState{Balance: 2, Nonce: 9},
		},
	})
	if err != nil {
		t.Fatalf("CommitBlock() error = %v", err)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 11 {
		t.Fatalf("the height = %d, want 11", got)
	}

	accounts := storeAccounts(t, store, first, second)

	want := map[transaction.Address]AccountState{
		first:  {Balance: 1, Nonce: 9},
		second: {Balance: 2, Nonce: 9},
	}

	if !reflect.DeepEqual(accounts, want) {
		t.Fatalf("the accounts are %+v, want %+v", accounts, want)
	}
}

func TestMemoryStoreCommitBlockAdvancesTheHeightOfAnEmptyBlock(t *testing.T) {
	store := newTestStore(t, 10, nil)

	err := store.CommitBlock(10, nil)
	if err != nil {
		t.Fatalf("CommitBlock() error = %v", err)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 11 {
		t.Fatalf("the height = %d, want 11", got)
	}
}

func TestMemoryStoreCommitBlockRejectsANilStore(t *testing.T) {
	var store *MemoryStore

	err := store.CommitBlock(1, nil)
	if err == nil {
		t.Fatal("CommitBlock() accepted a nil store")
	}

	if !errors.Is(err, ErrNilStore) {
		t.Fatalf("CommitBlock() error = %v, want %v", err, ErrNilStore)
	}
}

func TestMemoryStoreCommitBlockRejectsAHeightMismatch(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 10, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.CommitBlock(9, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("CommitBlock() accepted a wrong height")
	}

	if !errors.Is(err, ErrHeightConflict) {
		t.Fatalf("CommitBlock() error = %v, want %v", err, ErrHeightConflict)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 10 {
		t.Fatalf("the height = %d, want 10", got)
	}

	account, _, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if account.Balance != 700 || account.Nonce != 8 {
		t.Fatalf("the account holds the state %+v, want {700 8}", account)
	}
}

func TestMemoryStoreCommitBlockRejectsTheGreatestHeight(t *testing.T) {
	store := newTestStore(t, math.MaxUint64, nil)

	err := store.CommitBlock(math.MaxUint64, nil)
	if err == nil {
		t.Fatal("CommitBlock() accepted the greatest height")
	}

	if !errors.Is(err, ErrHeightOverflow) {
		t.Fatalf("CommitBlock() error = %v, want %v", err, ErrHeightOverflow)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != math.MaxUint64 {
		t.Fatalf("the height = %d, want %d", got, uint64(math.MaxUint64))
	}
}

func TestMemoryStoreCommitBlockRejectsAnAccountStateConflict(t *testing.T) {
	first := testAddress(0x11)
	second := testAddress(0x22)

	store := newTestStore(t, 10, map[transaction.Address]AccountState{
		first:  {Balance: 100, Nonce: 1},
		second: {Balance: 200, Nonce: 2},
	})

	before := storeAccounts(t, store, first, second)

	err := store.CommitBlock(10, []AccountUpdate{
		{
			Address:        first,
			Expected:       AccountState{Balance: 100, Nonce: 1},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
		{
			Address:        second,
			Expected:       AccountState{Balance: 999, Nonce: 2},
			ExpectedExists: true,
			Next:           AccountState{Balance: 2, Nonce: 9},
		},
	})
	if err == nil {
		t.Fatal("CommitBlock() accepted a conflicting update")
	}

	if !errors.Is(err, ErrAccountStateConflict) {
		t.Fatalf("CommitBlock() error = %v, want %v", err, ErrAccountStateConflict)
	}

	after := storeAccounts(t, store, first, second)

	if !reflect.DeepEqual(before, after) {
		t.Fatalf("the accounts are %+v, want %+v", after, before)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 10 {
		t.Fatalf("the height = %d, want 10", got)
	}
}

func TestMemoryStoreCommitBlockRejectsADuplicateAddress(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 10, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.CommitBlock(10, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 2, Nonce: 10},
		},
	})
	if err == nil {
		t.Fatal("CommitBlock() accepted the same address twice")
	}

	if !errors.Is(err, ErrDuplicateAccountUpdate) {
		t.Fatalf("CommitBlock() error = %v, want %v", err, ErrDuplicateAccountUpdate)
	}

	account, _, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if account.Balance != 700 || account.Nonce != 8 {
		t.Fatalf("the account holds the state %+v, want {700 8}", account)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 10 {
		t.Fatalf("the height = %d, want 10", got)
	}
}

func TestMemoryStoreCommitBlockRejectsAnInvalidUpdate(t *testing.T) {
	store := newTestStore(t, 10, nil)

	err := store.CommitBlock(10, []AccountUpdate{
		{
			Address:        testAddress(0x11),
			Expected:       AccountState{Balance: 1, Nonce: 1},
			ExpectedExists: false,
			Next:           AccountState{Balance: 2, Nonce: 2},
		},
	})
	if err == nil {
		t.Fatal("CommitBlock() accepted an expected state of a missing account")
	}

	if !errors.Is(err, ErrInvalidAccountUpdate) {
		t.Fatalf("CommitBlock() error = %v, want %v", err, ErrInvalidAccountUpdate)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 10 {
		t.Fatalf("the height = %d, want 10", got)
	}
}

func TestMemoryStoreCommitBlockAcceptsAZeroValueStore(t *testing.T) {
	var store MemoryStore

	address := testAddress(0x11)

	next := AccountState{Balance: 500, Nonce: 2}

	err := store.CommitBlock(0, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{},
			ExpectedExists: false,
			Next:           next,
		},
	})
	if err != nil {
		t.Fatalf("CommitBlock() error = %v", err)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 1 {
		t.Fatalf("the height = %d, want 1", got)
	}

	account, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account != next {
		t.Fatalf("the account holds the state %+v, want %+v", account, next)
	}
}

func TestMemoryStoreCommitBlockLetsOnlyOneGoroutineWin(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 10, map[transaction.Address]AccountState{
		address: {Balance: 100, Nonce: 1},
	})

	updates := []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 100, Nonce: 1},
			ExpectedExists: true,
			Next:           AccountState{Balance: 50, Nonce: 2},
		},
	}

	const goroutines = 2

	start := make(chan struct{})
	results := make(chan error, goroutines)

	var group sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		group.Add(1)

		go func() {
			defer group.Done()

			<-start

			results <- store.CommitBlock(10, updates)
		}()
	}

	close(start)
	group.Wait()
	close(results)

	succeeded := 0

	for err := range results {
		if err == nil {
			succeeded++

			continue
		}

		if !errors.Is(err, ErrHeightConflict) {
			t.Fatalf(
				"CommitBlock() error = %v, want %v",
				err,
				ErrHeightConflict,
			)
		}
	}

	if succeeded != 1 {
		t.Fatalf("%d commits succeeded, want 1", succeeded)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 11 {
		t.Fatalf("the height = %d, want 11", got)
	}

	account, _, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if account.Balance != 50 || account.Nonce != 2 {
		t.Fatalf("the account holds the state %+v, want {50 2}", account)
	}
}

func TestMemoryStoreCommitBlockSeparatesTheSnapshots(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 10, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	before, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	err = store.CommitBlock(10, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err != nil {
		t.Fatalf("CommitBlock() error = %v", err)
	}

	after, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if before.Height() != 10 {
		t.Fatalf("the height of the first snapshot = %d, want 10", before.Height())
	}

	if after.Height() != 11 {
		t.Fatalf("the height of the second snapshot = %d, want 11", after.Height())
	}

	beforeAccount, _, err := before.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if beforeAccount.Balance != 700 || beforeAccount.Nonce != 8 {
		t.Fatalf("the first snapshot holds the state %+v, want {700 8}", beforeAccount)
	}

	afterAccount, _, err := after.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if afterAccount.Balance != 1 || afterAccount.Nonce != 9 {
		t.Fatalf("the second snapshot holds the state %+v, want {1 9}", afterAccount)
	}
}

func TestMemoryStoreCommitDoesNotAdvanceTheHeight(t *testing.T) {
	address := testAddress(0x11)

	store := newTestStore(t, 10, map[transaction.Address]AccountState{
		address: {Balance: 700, Nonce: 8},
	})

	err := store.Commit(10, []AccountUpdate{
		{
			Address:        address,
			Expected:       AccountState{Balance: 700, Nonce: 8},
			ExpectedExists: true,
			Next:           AccountState{Balance: 1, Nonce: 9},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 10 {
		t.Fatalf("the height = %d, want 10", got)
	}

	account, _, err := storeAccount(t, store, address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if account.Balance != 1 || account.Nonce != 9 {
		t.Fatalf("the account holds the state %+v, want {1 9}", account)
	}
}

func TestMemoryStoreCommitStillRejectsAnEmptyUpdateList(t *testing.T) {
	store := newTestStore(t, 10, nil)

	err := store.Commit(10, nil)
	if err == nil {
		t.Fatal("Commit() accepted an empty update list")
	}

	if !errors.Is(err, ErrEmptyCommit) {
		t.Fatalf("Commit() error = %v, want %v", err, ErrEmptyCommit)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 10 {
		t.Fatalf("the height = %d, want 10", got)
	}
}

func TestMemoryStoreImplementsTheBlockStoreInterface(t *testing.T) {
	var store BlockStore = newTestStore(t, 10, nil)

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 10 {
		t.Fatalf("the height = %d, want 10", got)
	}

	if err := store.CommitBlock(10, nil); err != nil {
		t.Fatalf("CommitBlock() error = %v", err)
	}

	snapshot, err = store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if got := snapshot.Height(); got != 11 {
		t.Fatalf("the height = %d, want 11", got)
	}
}
