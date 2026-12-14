package state

import (
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/transaction"
)

// memorySnapshot is a read only in memory snapshot used by the tests.
//
// The implementation guards its map with a mutex. The production interface
// exposes neither the map nor a reference to it.
type memorySnapshot struct {
	mu       sync.RWMutex
	height   uint64
	accounts map[transaction.Address]AccountState
}

// newMemorySnapshot returns a snapshot that holds a copy of the given
// accounts. The caller cannot change the snapshot through the map it
// passes.
func newMemorySnapshot(
	height uint64,
	accounts map[transaction.Address]AccountState,
) *memorySnapshot {
	copied := make(map[transaction.Address]AccountState, len(accounts))

	for address, account := range accounts {
		copied[address] = account
	}

	return &memorySnapshot{
		height:   height,
		accounts: copied,
	}
}

// Account returns the state of the account of the given address.
func (m *memorySnapshot) Account(
	address transaction.Address,
) (AccountState, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	account, ok := m.accounts[address]

	return account, ok, nil
}

// Height returns the block height of the snapshot.
func (m *memorySnapshot) Height() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return m.height
}

// The in memory snapshot implements the interface.
var _ Snapshot = (*memorySnapshot)(nil)

// testAddress returns a fixed address that is not the zero address.
func testAddress(seed byte) transaction.Address {
	var address transaction.Address

	for i := range address {
		address[i] = seed
	}

	return address
}

func TestAccountStateZeroValueIsValid(t *testing.T) {
	var account AccountState

	if account.Balance != 0 {
		t.Fatalf("the balance = %d, want 0", account.Balance)
	}

	if account.Nonce != 0 {
		t.Fatalf("the nonce = %d, want 0", account.Nonce)
	}
}

func TestAccountStateHoldsPlainUnsignedIntegers(t *testing.T) {
	account := AccountState{
		Balance: 1_000_000_000_000,
		Nonce:   42,
	}

	var balance uint64 = account.Balance
	var nonce uint64 = account.Nonce

	if balance != 1_000_000_000_000 {
		t.Fatalf("the balance = %d, want %d", balance, uint64(1_000_000_000_000))
	}

	if nonce != 42 {
		t.Fatalf("the nonce = %d, want 42", nonce)
	}

	if reflect.TypeOf(account.Balance).Kind() != reflect.Uint64 {
		t.Fatalf("the balance is a %v, want uint64", reflect.TypeOf(account.Balance).Kind())
	}

	if reflect.TypeOf(account.Nonce).Kind() != reflect.Uint64 {
		t.Fatalf("the nonce is a %v, want uint64", reflect.TypeOf(account.Nonce).Kind())
	}
}

func TestAccountReturnsAZeroAccountThatExists(t *testing.T) {
	address := testAddress(0x11)

	snapshot := newMemorySnapshot(1, map[transaction.Address]AccountState{
		address: {Balance: 0, Nonce: 0},
	})

	account, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("Account() reported a missing account")
	}

	if account.Balance != 0 {
		t.Fatalf("the balance = %d, want 0", account.Balance)
	}

	if account.Nonce != 0 {
		t.Fatalf("the nonce = %d, want 0", account.Nonce)
	}
}

func TestAccountReportsAMissingAccount(t *testing.T) {
	snapshot := newMemorySnapshot(1, map[transaction.Address]AccountState{
		testAddress(0x11): {Balance: 500, Nonce: 1},
	})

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

func TestAccountReturnsTheStateOfAnExistingAccount(t *testing.T) {
	address := testAddress(0x33)

	want := AccountState{Balance: 987_654_321, Nonce: 17}

	snapshot := newMemorySnapshot(1, map[transaction.Address]AccountState{
		address: want,
	})

	account, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("Account() reported a missing account")
	}

	if account != want {
		t.Fatalf("Account() returned the state %+v, want %+v", account, want)
	}
}

func TestHeightReturnsTheHeightOfTheSnapshot(t *testing.T) {
	snapshot := newMemorySnapshot(1_234_567, nil)

	if got := snapshot.Height(); got != 1_234_567 {
		t.Fatalf("Height() = %d, want %d", got, uint64(1_234_567))
	}
}

func TestHeightOfAnEmptySnapshotIsZero(t *testing.T) {
	snapshot := newMemorySnapshot(0, nil)

	if got := snapshot.Height(); got != 0 {
		t.Fatalf("Height() = %d, want 0", got)
	}
}

func TestSnapshotReturnsStableResults(t *testing.T) {
	address := testAddress(0x44)

	want := AccountState{Balance: 42, Nonce: 7}

	snapshot := newMemorySnapshot(100, map[transaction.Address]AccountState{
		address: want,
	})

	for i := 0; i < 5; i++ {
		account, exists, err := snapshot.Account(address)
		if err != nil {
			t.Fatalf("Account() error = %v", err)
		}

		if !exists {
			t.Fatal("Account() reported a missing account")
		}

		if account != want {
			t.Fatalf("Account() returned the state %+v, want %+v", account, want)
		}

		if got := snapshot.Height(); got != 100 {
			t.Fatalf("Height() = %d, want 100", got)
		}
	}
}

func TestAccountReadsDoNotInterfere(t *testing.T) {
	first := testAddress(0x51)
	second := testAddress(0x52)
	third := testAddress(0x53)

	firstState := AccountState{Balance: 1, Nonce: 1}
	secondState := AccountState{Balance: 0, Nonce: 2}
	thirdState := AccountState{Balance: 3, Nonce: 0}

	snapshot := newMemorySnapshot(9, map[transaction.Address]AccountState{
		first:  firstState,
		second: secondState,
		third:  thirdState,
	})

	cases := []struct {
		address transaction.Address
		want    AccountState
	}{
		{address: first, want: firstState},
		{address: second, want: secondState},
		{address: third, want: thirdState},
	}

	for _, testCase := range cases {
		account, exists, err := snapshot.Account(testCase.address)
		if err != nil {
			t.Fatalf("Account() error = %v", err)
		}

		if !exists {
			t.Fatalf("Account() reported a missing account for %x", testCase.address)
		}

		if account != testCase.want {
			t.Fatalf(
				"Account() returned the state %+v, want %+v",
				account,
				testCase.want,
			)
		}
	}

	// The reads did not change the snapshot.
	if got := snapshot.Height(); got != 9 {
		t.Fatalf("Height() = %d, want 9", got)
	}
}

func TestAccountUsesATransactionAddress(t *testing.T) {
	address := transaction.Address{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	}

	if len(address) != transaction.AddressSize {
		t.Fatalf("the address is %d bytes long, want %d", len(address), transaction.AddressSize)
	}

	snapshot := newMemorySnapshot(1, map[transaction.Address]AccountState{
		address: {Balance: 11, Nonce: 22},
	})

	account, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("Account() reported a missing account")
	}

	if account.Balance != 11 || account.Nonce != 22 {
		t.Fatalf("Account() returned the state %+v, want {11 22}", account)
	}
}

func TestSnapshotInterfaceExposesNoWriteMethod(t *testing.T) {
	iface := reflect.TypeOf((*Snapshot)(nil)).Elem()

	if iface.Kind() != reflect.Interface {
		t.Fatalf("Snapshot is a %v, want an interface", iface.Kind())
	}

	if iface.NumMethod() != 2 {
		t.Fatalf("Snapshot holds %d methods, want 2", iface.NumMethod())
	}

	forbidden := []string{
		"Set", "Write", "Put", "Delete", "Remove",
		"Update", "Apply", "Commit", "Increment", "Incr",
	}

	for i := 0; i < iface.NumMethod(); i++ {
		method := iface.Method(i)

		switch method.Name {
		case "Account", "Height":
		default:
			t.Fatalf("Snapshot holds the unexpected method %q", method.Name)
		}

		for _, name := range forbidden {
			if strings.Contains(method.Name, name) {
				t.Fatalf("Snapshot holds the write method %q", method.Name)
			}
		}
	}

	account, ok := iface.MethodByName("Account")
	if !ok {
		t.Fatal("Snapshot holds no Account method")
	}

	accountType := account.Type

	if accountType.NumIn() != 1 {
		t.Fatalf("Account() takes %d arguments, want 1", accountType.NumIn())
	}

	if accountType.In(0) != reflect.TypeOf(transaction.Address{}) {
		t.Fatalf("Account() takes a %v, want a transaction.Address", accountType.In(0))
	}

	if accountType.NumOut() != 3 {
		t.Fatalf("Account() returns %d values, want 3", accountType.NumOut())
	}

	if accountType.Out(0) != reflect.TypeOf(AccountState{}) {
		t.Fatalf("Account() returns a %v, want an AccountState", accountType.Out(0))
	}

	if accountType.Out(1).Kind() != reflect.Bool {
		t.Fatalf("Account() returns a %v, want a bool", accountType.Out(1).Kind())
	}

	if accountType.Out(2) != reflect.TypeOf((*error)(nil)).Elem() {
		t.Fatalf("Account() returns a %v, want an error", accountType.Out(2))
	}

	height, ok := iface.MethodByName("Height")
	if !ok {
		t.Fatal("Snapshot holds no Height method")
	}

	heightType := height.Type

	if heightType.NumIn() != 0 {
		t.Fatalf("Height() takes %d arguments, want 0", heightType.NumIn())
	}

	if heightType.NumOut() != 1 {
		t.Fatalf("Height() returns %d values, want 1", heightType.NumOut())
	}

	if heightType.Out(0).Kind() != reflect.Uint64 {
		t.Fatalf("Height() returns a %v, want uint64", heightType.Out(0).Kind())
	}
}

func TestSnapshotDoesNotExposeItsMap(t *testing.T) {
	address := testAddress(0x61)

	accounts := map[transaction.Address]AccountState{
		address: {Balance: 5, Nonce: 6},
	}

	snapshot := newMemorySnapshot(1, accounts)

	// The snapshot copied the map, the caller cannot change it.
	accounts[address] = AccountState{Balance: 999, Nonce: 999}

	account, exists, err := snapshot.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("Account() reported a missing account")
	}

	if account.Balance != 5 || account.Nonce != 6 {
		t.Fatalf("Account() returned the state %+v, want {5 6}", account)
	}
}

func TestSnapshotSupportsConcurrentReads(t *testing.T) {
	first := testAddress(0x71)
	second := testAddress(0x72)

	firstState := AccountState{Balance: 10, Nonce: 1}
	secondState := AccountState{Balance: 20, Nonce: 2}

	snapshot := newMemorySnapshot(55, map[transaction.Address]AccountState{
		first:  firstState,
		second: secondState,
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
				account, exists, err := snapshot.Account(first)
				if err != nil {
					failures <- err.Error()
					return
				}

				if !exists || account != firstState {
					failures <- "Account() returned a wrong state"
					return
				}

				account, exists, err = snapshot.Account(second)
				if err != nil {
					failures <- err.Error()
					return
				}

				if !exists || account != secondState {
					failures <- "Account() returned a wrong state"
					return
				}

				if _, exists, err := snapshot.Account(testAddress(0x79)); err != nil || exists {
					failures <- "Account() reported a wrong existence"
					return
				}

				if got := snapshot.Height(); got != 55 {
					failures <- "Height() returned a wrong height"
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
