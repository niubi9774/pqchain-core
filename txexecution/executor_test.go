package txexecution

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
	"github.com/pqchain/pqchain/crypto/txvalidation"
	"github.com/pqchain/pqchain/state"
	"github.com/pqchain/pqchain/txpolicy"
)

// testChainID is the chain identifier of the test transactions.
const testChainID = "pqchain-mainnet"

// errSnapshotRead is the read error the test snapshot can return.
var errSnapshotRead = errors.New("the state snapshot is unavailable")

// errCommit is the error the test store can return on commit.
var errCommit = errors.New("the state commit failed")

// testSeed returns a deterministic ML-DSA-65 seed. The bytes are fixed, the
// tests never depend on a random key.
func testSeed(marker byte) []byte {
	seed := make([]byte, 32)

	for i := range seed {
		seed[i] = byte(i) + marker
	}

	return seed
}

// testPrivateKey returns the deterministic ML-DSA-65 private key of the given
// seed marker. The seed buffer is cleared once the key is derived.
func testPrivateKey(t *testing.T, marker byte) *mldsa.PrivateKey {
	t.Helper()

	seed := testSeed(marker)
	defer clear(seed)

	key, err := mldsa.NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeed() error = %v", err)
	}

	return key
}

// baseTransaction returns an unsigned transaction with valid field values.
// The sender is filled by signTransaction.
func baseTransaction(chainID string) transaction.Transaction {
	tx := transaction.Transaction{
		Version:          transaction.TxFormatVersion,
		ChainID:          chainID,
		Nonce:            7,
		Amount:           1000,
		Fee:              10,
		ExpirationHeight: 500,
	}

	for i := range tx.Recipient {
		tx.Recipient[i] = byte(0x40 + i + 1)
	}

	return tx
}

// signTransaction signs the transaction with the given key in the
// transaction domain and returns the signed form.
func signTransaction(
	t *testing.T,
	key *mldsa.PrivateKey,
	tx transaction.Transaction,
) transaction.SignedTransaction {
	t.Helper()

	publicKey := key.PublicKey()
	if publicKey == nil {
		t.Fatal("the public key is nil")
	}

	address, err := transaction.AddressFromPublicKey(publicKey.Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	tx.Sender = address

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	signature, err := key.Sign(preimage, domain.Transaction)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}

	signed := transaction.SignedTransaction{Transaction: tx}
	copy(signed.PublicKey[:], publicKey.Bytes())
	copy(signed.Signature[:], signature)

	return signed
}

// signSelfTransaction signs a transaction that pays the sender itself.
func signSelfTransaction(
	t *testing.T,
	key *mldsa.PrivateKey,
	tx transaction.Transaction,
) transaction.SignedTransaction {
	t.Helper()

	publicKey := key.PublicKey()
	if publicKey == nil {
		t.Fatal("the public key is nil")
	}

	address, err := transaction.AddressFromPublicKey(publicKey.Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	tx.Sender = address
	tx.Recipient = address

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	signature, err := key.Sign(preimage, domain.Transaction)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}

	signed := transaction.SignedTransaction{Transaction: tx}
	copy(signed.PublicKey[:], publicKey.Bytes())
	copy(signed.Signature[:], signature)

	return signed
}

// testSnapshot is a read only in memory snapshot used by the tests.
//
// The snapshot holds a copy of the accounts it receives. It never exposes
// the map, and it can fail on demand for a given address.
type testSnapshot struct {
	mu       sync.Mutex
	height   uint64
	accounts map[transaction.Address]state.AccountState
	failures map[transaction.Address]error
}

// newTestSnapshot returns a snapshot that holds a copy of the given
// accounts.
func newTestSnapshot(
	height uint64,
	accounts map[transaction.Address]state.AccountState,
	failures map[transaction.Address]error,
) *testSnapshot {
	copied := make(map[transaction.Address]state.AccountState, len(accounts))

	for address, account := range accounts {
		copied[address] = account
	}

	copiedFailures := make(map[transaction.Address]error, len(failures))

	for address, err := range failures {
		copiedFailures[address] = err
	}

	return &testSnapshot{
		height:   height,
		accounts: copied,
		failures: copiedFailures,
	}
}

// Account returns the state of the account of the given address.
func (s *testSnapshot) Account(
	address transaction.Address,
) (state.AccountState, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err, ok := s.failures[address]; ok {
		return state.AccountState{}, false, err
	}

	account, ok := s.accounts[address]

	return account, ok, nil
}

// Height returns the block height of the snapshot.
func (s *testSnapshot) Height() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.height
}

// The test snapshot implements the state interface.
var _ state.Snapshot = (*testSnapshot)(nil)

// testStore is a state store used by the tests.
//
// The store holds the accounts in memory. It copies the map it receives, it
// never exposes the map, and it can fail on demand.
type testStore struct {
	mu            sync.Mutex
	height        uint64
	accounts      map[transaction.Address]state.AccountState
	failures      map[transaction.Address]error
	snapshotErr   error
	nilSnapshot   bool
	commitErr     error
	commitUpdates [][]state.AccountUpdate
	commitHeights []uint64
}

// newTestStore returns a store that holds the given accounts.
func newTestStore(
	height uint64,
	accounts map[transaction.Address]state.AccountState,
) *testStore {
	copied := make(map[transaction.Address]state.AccountState, len(accounts))

	for address, account := range accounts {
		copied[address] = account
	}

	return &testStore{
		height:   height,
		accounts: copied,
		failures: make(map[transaction.Address]error),
	}
}

// Snapshot returns a read only view of the state of the chain.
func (s *testStore) Snapshot() (state.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.snapshotErr != nil {
		return nil, s.snapshotErr
	}

	if s.nilSnapshot {
		return nil, nil
	}

	return newTestSnapshot(s.height, s.accounts, s.failures), nil
}

// Commit applies the given updates to the state of the chain.
func (s *testStore) Commit(
	expectedHeight uint64,
	updates []state.AccountUpdate,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	copied := make([]state.AccountUpdate, len(updates))
	copy(copied, updates)

	s.commitUpdates = append(s.commitUpdates, copied)
	s.commitHeights = append(s.commitHeights, expectedHeight)

	if s.commitErr != nil {
		return s.commitErr
	}

	if expectedHeight != s.height {
		return fmt.Errorf(
			"%w: the expected height is %d, the height of the store is %d",
			state.ErrHeightConflict,
			expectedHeight,
			s.height,
		)
	}

	// The same address must not appear twice in the updates.
	seen := make(map[transaction.Address]struct{}, len(updates))

	for _, update := range updates {
		if _, ok := seen[update.Address]; ok {
			return fmt.Errorf(
				"%w: the address %x appears twice",
				state.ErrDuplicateAccountUpdate,
				update.Address,
			)
		}

		seen[update.Address] = struct{}{}
	}

	// Every expected state is checked before the first account is written.
	// A failing commit changes nothing at all.
	for _, update := range updates {
		current, exists := s.accounts[update.Address]

		if update.ExpectedExists {
			if !exists {
				return fmt.Errorf(
					"%w: the account %x does not exist",
					state.ErrAccountStateConflict,
					update.Address,
				)
			}

			if current != update.Expected {
				return fmt.Errorf(
					"%w: the account %x holds the state %+v, want %+v",
					state.ErrAccountStateConflict,
					update.Address,
					current,
					update.Expected,
				)
			}

			continue
		}

		if exists {
			return fmt.Errorf(
				"%w: the account %x exists",
				state.ErrAccountStateConflict,
				update.Address,
			)
		}
	}

	for _, update := range updates {
		s.accounts[update.Address] = update.Next
	}

	return nil
}

// setFailure makes every read of the given address fail with the given
// error.
func (s *testStore) setFailure(address transaction.Address, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.failures[address] = err
}

// setSnapshotError makes every snapshot of the store fail with the given
// error.
func (s *testStore) setSnapshotError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.snapshotErr = err
}

// setNilSnapshot makes the store return no snapshot and no error.
func (s *testStore) setNilSnapshot() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.nilSnapshot = true
}

// setCommitError makes every commit of the store fail with the given error.
func (s *testStore) setCommitError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.commitErr = err
}

// account returns the state of the account of the given address.
func (s *testStore) account(address transaction.Address) (state.AccountState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	account, ok := s.accounts[address]

	return account, ok
}

// commits returns the recorded commits of the store.
func (s *testStore) commits() ([][]state.AccountUpdate, []uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.commitUpdates, s.commitHeights
}

// The test store implements the state store interface.
var _ state.Store = (*testStore)(nil)

// newTestValidator returns a validator for the test chain.
func newTestValidator(t *testing.T) *txpolicy.Validator {
	t.Helper()

	validator, err := txpolicy.NewValidator(txpolicy.Config{
		ChainID:    testChainID,
		MinimumFee: 10,
	})
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	return validator
}

// newTestExecutor returns an executor that uses the given store and a
// validator for the test chain.
func newTestExecutor(t *testing.T, store state.Store) *Executor {
	t.Helper()

	executor, err := NewExecutor(store, newTestValidator(t))
	if err != nil {
		t.Fatalf("NewExecutor() error = %v", err)
	}

	return executor
}

func TestNewExecutorAcceptsAStoreAndAValidator(t *testing.T) {
	store := newTestStore(100, nil)

	executor, err := NewExecutor(store, newTestValidator(t))
	if err != nil {
		t.Fatalf("NewExecutor() error = %v", err)
	}

	if executor == nil {
		t.Fatal("NewExecutor() returned a nil executor")
	}
}

func TestNewExecutorRejectsANilStore(t *testing.T) {
	executor, err := NewExecutor(nil, newTestValidator(t))
	if err == nil {
		t.Fatal("NewExecutor() accepted a nil store")
	}

	if executor != nil {
		t.Fatal("NewExecutor() returned an executor for a nil store")
	}

	if !errors.Is(err, ErrNilStore) {
		t.Fatalf("NewExecutor() error = %v, want %v", err, ErrNilStore)
	}
}

func TestNewExecutorRejectsANilValidator(t *testing.T) {
	executor, err := NewExecutor(newTestStore(100, nil), nil)
	if err == nil {
		t.Fatal("NewExecutor() accepted a nil validator")
	}

	if executor != nil {
		t.Fatal("NewExecutor() returned an executor for a nil validator")
	}

	if !errors.Is(err, ErrNilValidator) {
		t.Fatalf("NewExecutor() error = %v, want %v", err, ErrNilValidator)
	}
}

func TestExecuteRejectsANilExecutor(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	var executor *Executor

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a nil executor")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a nil executor")
	}

	if !errors.Is(err, ErrNilExecutor) {
		t.Fatalf("Execute() error = %v, want %v", err, ErrNilExecutor)
	}
}

func TestExecuteRejectsANilTransaction(t *testing.T) {
	executor := newTestExecutor(t, newTestStore(100, nil))

	result, err := executor.Execute(nil)
	if err == nil {
		t.Fatal("Execute() accepted a nil transaction")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a nil transaction")
	}

	if !errors.Is(err, transaction.ErrNilTransaction) {
		t.Fatalf("Execute() error = %v, want %v", err, transaction.ErrNilTransaction)
	}
}

func TestExecuteRejectsANilSnapshot(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	store := newTestStore(100, nil)
	store.setNilSnapshot()

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a nil snapshot")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a nil snapshot")
	}

	if !errors.Is(err, ErrNilSnapshot) {
		t.Fatalf("Execute() error = %v, want %v", err, ErrNilSnapshot)
	}
}

func TestExecuteReportsASnapshotError(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	store := newTestStore(100, nil)
	store.setSnapshotError(errSnapshotRead)

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a failing snapshot")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a failing snapshot")
	}

	if !errors.Is(err, ErrSnapshotRead) {
		t.Fatalf("Execute() error = %v, want %v", err, ErrSnapshotRead)
	}

	if !errors.Is(err, errSnapshotRead) {
		t.Fatalf("Execute() error = %v, want %v", err, errSnapshotRead)
	}
}

func TestExecuteReportsAnAccountReadError(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})
	store.setFailure(signed.Transaction.Recipient, errSnapshotRead)

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a failing account read")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a failing account read")
	}

	if !errors.Is(err, ErrSnapshotRead) {
		t.Fatalf("Execute() error = %v, want %v", err, ErrSnapshotRead)
	}

	if !errors.Is(err, errSnapshotRead) {
		t.Fatalf("Execute() error = %v, want %v", err, errSnapshotRead)
	}

	commits, _ := store.commits()
	if len(commits) != 0 {
		t.Fatalf("the store holds %d commits, want 0", len(commits))
	}
}

func TestExecutorErrorsAreRecognizedByErrorsIs(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	cases := []struct {
		name   string
		run    func() error
		target error
	}{
		{
			name: "nil executor",
			run: func() error {
				var executor *Executor

				_, err := executor.Execute(&signed)

				return err
			},
			target: ErrNilExecutor,
		},
		{
			name: "nil store",
			run: func() error {
				executor := &Executor{validator: newTestValidator(t)}

				_, err := executor.Execute(&signed)

				return err
			},
			target: ErrNilStore,
		},
		{
			name: "nil validator",
			run: func() error {
				executor := &Executor{store: newTestStore(100, nil)}

				_, err := executor.Execute(&signed)

				return err
			},
			target: ErrNilValidator,
		},
		{
			name: "nil transaction",
			run: func() error {
				executor := newTestExecutor(t, newTestStore(100, nil))

				_, err := executor.Execute(nil)

				return err
			},
			target: transaction.ErrNilTransaction,
		},
		{
			name: "nil snapshot",
			run: func() error {
				store := newTestStore(100, nil)
				store.setNilSnapshot()

				executor := newTestExecutor(t, store)

				_, err := executor.Execute(&signed)

				return err
			},
			target: ErrNilSnapshot,
		},
		{
			name: "snapshot error",
			run: func() error {
				store := newTestStore(100, nil)
				store.setSnapshotError(errSnapshotRead)

				executor := newTestExecutor(t, store)

				_, err := executor.Execute(&signed)

				return err
			},
			target: ErrSnapshotRead,
		},
		{
			name: "recipient balance overflow",
			run: func() error {
				store := newTestStore(100, map[transaction.Address]state.AccountState{
					signed.Transaction.Sender:    {Balance: 1_000_000, Nonce: 7},
					signed.Transaction.Recipient: {Balance: math.MaxUint64 - 5, Nonce: 0},
				})

				executor := newTestExecutor(t, store)

				_, err := executor.Execute(&signed)

				return err
			},
			target: ErrRecipientBalanceOverflow,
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

func TestExecuteTransfersTheAmountAndBurnsTheFee(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	sender := signed.Transaction.Sender
	recipient := signed.Transaction.Recipient

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		sender:    {Balance: 1_000_000, Nonce: 7},
		recipient: {Balance: 500, Nonce: 3},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	if result.SenderAfter.Balance != 1_000_000-1000-10 {
		t.Fatalf(
			"the balance of the sender = %d, want %d",
			result.SenderAfter.Balance,
			uint64(1_000_000-1010),
		)
	}

	if result.SenderAfter.Nonce != 8 {
		t.Fatalf("the nonce of the sender = %d, want 8", result.SenderAfter.Nonce)
	}

	if result.RecipientAfter.Balance != 500+1000 {
		t.Fatalf(
			"the balance of the recipient = %d, want %d",
			result.RecipientAfter.Balance,
			uint64(1500),
		)
	}

	if result.RecipientAfter.Nonce != 3 {
		t.Fatalf("the nonce of the recipient = %d, want 3", result.RecipientAfter.Nonce)
	}

	if result.FeeBurned != 10 {
		t.Fatalf("the burned fee = %d, want 10", result.FeeBurned)
	}

	if result.RecipientCreated {
		t.Fatal("the result reports a created recipient")
	}

	// The store holds the same states as the result.
	senderState, exists := store.account(sender)
	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState != result.SenderAfter {
		t.Fatalf(
			"the sender holds the state %+v, want %+v",
			senderState,
			result.SenderAfter,
		)
	}

	recipientState, exists := store.account(recipient)
	if !exists {
		t.Fatal("the recipient is missing")
	}

	if recipientState != result.RecipientAfter {
		t.Fatalf(
			"the recipient holds the state %+v, want %+v",
			recipientState,
			result.RecipientAfter,
		)
	}

	// The fee left the chain, the amount did not.
	total := senderState.Balance + recipientState.Balance

	if total != 1_000_000+500-10 {
		t.Fatalf("the total balance = %d, want %d", total, uint64(1_000_000+500-10))
	}
}

func TestExecuteReturnsTheResultOfTheExecution(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	want, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if result.ID != want {
		t.Fatalf("the identifier = %s, want %s", result.ID, want)
	}

	if result.SnapshotHeight != 100 {
		t.Fatalf("the snapshot height = %d, want 100", result.SnapshotHeight)
	}

	if result.FeeBurned != signed.Transaction.Fee {
		t.Fatalf("the burned fee = %d, want %d", result.FeeBurned, signed.Transaction.Fee)
	}

	commits, heights := store.commits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	if heights[0] != 100 {
		t.Fatalf("the committed height = %d, want 100", heights[0])
	}
}

func TestExecuteCreatesAMissingRecipient(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	sender := signed.Transaction.Sender
	recipient := signed.Transaction.Recipient

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if !result.RecipientCreated {
		t.Fatal("the result reports no created recipient")
	}

	if result.RecipientAfter.Balance != 1000 {
		t.Fatalf(
			"the balance of the recipient = %d, want 1000",
			result.RecipientAfter.Balance,
		)
	}

	if result.RecipientAfter.Nonce != 0 {
		t.Fatalf("the nonce of the recipient = %d, want 0", result.RecipientAfter.Nonce)
	}

	// The store holds the new account.
	recipientState, exists := store.account(recipient)
	if !exists {
		t.Fatal("the recipient is missing")
	}

	if recipientState != result.RecipientAfter {
		t.Fatalf(
			"the recipient holds the state %+v, want %+v",
			recipientState,
			result.RecipientAfter,
		)
	}
}

func TestExecuteHandlesATransferToTheSender(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signSelfTransaction(t, key, baseTransaction(testChainID))

	sender := signed.Transaction.Sender

	if signed.Transaction.Recipient != sender {
		t.Fatal("the recipient is not the sender")
	}

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	// Only the fee is burned, no value is moved.
	if result.SenderAfter.Balance != 1_000_000-10 {
		t.Fatalf(
			"the balance of the sender = %d, want %d",
			result.SenderAfter.Balance,
			uint64(1_000_000-10),
		)
	}

	if result.SenderAfter.Nonce != 8 {
		t.Fatalf("the nonce of the sender = %d, want 8", result.SenderAfter.Nonce)
	}

	if result.SenderAfter != result.RecipientAfter {
		t.Fatalf(
			"the recipient holds the state %+v, want %+v",
			result.RecipientAfter,
			result.SenderAfter,
		)
	}

	if result.FeeBurned != 10 {
		t.Fatalf("the burned fee = %d, want 10", result.FeeBurned)
	}

	if result.RecipientCreated {
		t.Fatal("the result reports a created recipient")
	}

	// The commit holds one update only, the address is never committed
	// twice.
	commits, _ := store.commits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	if len(commits[0]) != 1 {
		t.Fatalf("the commit holds %d updates, want 1", len(commits[0]))
	}

	if commits[0][0].Address != sender {
		t.Fatalf(
			"the committed address = %x, want %x",
			commits[0][0].Address,
			sender,
		)
	}

	// The store holds the state of the sender.
	senderState, exists := store.account(sender)
	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState != result.SenderAfter {
		t.Fatalf(
			"the sender holds the state %+v, want %+v",
			senderState,
			result.SenderAfter,
		)
	}
}

func TestExecuteKeepsTheBalanceRuleOfASelfTransfer(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signSelfTransaction(t, key, baseTransaction(testChainID))

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1005, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a self transfer with a low balance")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a self transfer with a low balance")
	}

	if !errors.Is(err, txpolicy.ErrInsufficientBalance) {
		t.Fatalf("Execute() error = %v, want %v", err, txpolicy.ErrInsufficientBalance)
	}
}

func TestExecuteRejectsATransactionWithAnInsufficientBalance(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 100, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a transaction with a low balance")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a transaction with a low balance")
	}

	if !errors.Is(err, txpolicy.ErrInsufficientBalance) {
		t.Fatalf("Execute() error = %v, want %v", err, txpolicy.ErrInsufficientBalance)
	}
}

func TestExecuteRejectsATransactionWithAWrongNonce(t *testing.T) {
	key := testPrivateKey(t, 1)

	tx := baseTransaction(testChainID)
	tx.Nonce = 8

	signed := signTransaction(t, key, tx)

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a transaction with a wrong nonce")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a transaction with a wrong nonce")
	}

	if !errors.Is(err, txpolicy.ErrNonceMismatch) {
		t.Fatalf("Execute() error = %v, want %v", err, txpolicy.ErrNonceMismatch)
	}
}

func TestExecuteRejectsAnExpiredTransaction(t *testing.T) {
	key := testPrivateKey(t, 1)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 50

	signed := signTransaction(t, key, tx)

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted an expired transaction")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for an expired transaction")
	}

	if !errors.Is(err, txpolicy.ErrExpiredTransaction) {
		t.Fatalf("Execute() error = %v, want %v", err, txpolicy.ErrExpiredTransaction)
	}
}

func TestExecuteRejectsAWrongChainID(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction("pqchain-testnet"))

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a transaction of another chain")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a transaction of another chain")
	}

	if !errors.Is(err, txvalidation.ErrChainIDMismatch) {
		t.Fatalf("Execute() error = %v, want %v", err, txvalidation.ErrChainIDMismatch)
	}
}

func TestExecuteRejectsAnInvalidSignature(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	signed.Signature[0] ^= 0xFF

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a transaction with a broken signature")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a transaction with a broken signature")
	}

	if !errors.Is(err, transaction.ErrInvalidSignature) {
		t.Fatalf("Execute() error = %v, want %v", err, transaction.ErrInvalidSignature)
	}
}

func TestExecuteRejectsARecipientBalanceOverflow(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	sender := signed.Transaction.Sender

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		sender:                       {Balance: 1_000_000, Nonce: 7},
		signed.Transaction.Recipient: {Balance: math.MaxUint64 - 5, Nonce: 0},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a transaction that overflows the recipient")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a transaction that overflows the recipient")
	}

	if !errors.Is(err, ErrRecipientBalanceOverflow) {
		t.Fatalf("Execute() error = %v, want %v", err, ErrRecipientBalanceOverflow)
	}

	// The sender was not charged.
	senderState, exists := store.account(sender)
	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState.Balance != 1_000_000 || senderState.Nonce != 7 {
		t.Fatalf(
			"the sender holds the state %+v, want {1000000 7}",
			senderState,
		)
	}

	commits, _ := store.commits()
	if len(commits) != 0 {
		t.Fatalf("the store holds %d commits, want 0", len(commits))
	}
}

func TestExecuteReportsACommitFailure(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})
	store.setCommitError(errCommit)

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err == nil {
		t.Fatal("Execute() accepted a failing commit")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a failing commit")
	}

	if !errors.Is(err, errCommit) {
		t.Fatalf("Execute() error = %v, want %v", err, errCommit)
	}
}

func TestExecuteChangesNothingWhenItFails(t *testing.T) {
	key := testPrivateKey(t, 1)

	expiredTx := baseTransaction(testChainID)
	expiredTx.ExpirationHeight = 50

	expiredSigned := signTransaction(t, key, expiredTx)

	wrongNonceTx := baseTransaction(testChainID)
	wrongNonceTx.Nonce = 8

	wrongNonceSigned := signTransaction(t, key, wrongNonceTx)

	wrongChainSigned := signTransaction(t, key, baseTransaction("pqchain-testnet"))

	brokenSigned := signTransaction(t, key, baseTransaction(testChainID))
	brokenSigned.Signature[0] ^= 0xFF

	signed := signTransaction(t, key, baseTransaction(testChainID))

	sender := signed.Transaction.Sender

	cases := []struct {
		name    string
		signed  *transaction.SignedTransaction
		balance uint64
	}{
		{name: "expired", signed: &expiredSigned, balance: 1_000_000},
		{name: "wrong nonce", signed: &wrongNonceSigned, balance: 1_000_000},
		{name: "wrong chain", signed: &wrongChainSigned, balance: 1_000_000},
		{name: "broken signature", signed: &brokenSigned, balance: 1_000_000},
		{name: "low balance", signed: &signed, balance: 1},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			store := newTestStore(100, map[transaction.Address]state.AccountState{
				sender: {Balance: testCase.balance, Nonce: 7},
			})

			executor := newTestExecutor(t, store)

			result, err := executor.Execute(testCase.signed)
			if err == nil {
				t.Fatal("Execute() accepted the transaction")
			}

			if result != nil {
				t.Fatal("Execute() returned a result for a failed execution")
			}

			commits, _ := store.commits()
			if len(commits) != 0 {
				t.Fatalf("the store holds %d commits, want 0", len(commits))
			}

			senderState, exists := store.account(sender)
			if !exists {
				t.Fatal("the sender is missing")
			}

			if senderState.Balance != testCase.balance || senderState.Nonce != 7 {
				t.Fatalf(
					"the sender holds the state %+v, want {%d 7}",
					senderState,
					testCase.balance,
				)
			}
		})
	}
}

func TestExecuteRunsOneOfTwoConcurrentTransactionsOfTheSameSender(t *testing.T) {
	key := testPrivateKey(t, 1)

	first := signTransaction(t, key, baseTransaction(testChainID))

	secondTx := baseTransaction(testChainID)
	secondTx.Amount = 2000

	second := signTransaction(t, key, secondTx)

	sender := first.Transaction.Sender

	store, err := state.NewMemoryStore(100, map[transaction.Address]state.AccountState{
		sender: {Balance: 1_000_000, Nonce: 7},
	})
	if err != nil {
		t.Fatalf("NewMemoryStore() error = %v", err)
	}

	executor := newTestExecutor(t, store)

	transactions := []*transaction.SignedTransaction{&first, &second}

	start := make(chan struct{})
	results := make(chan error, len(transactions))

	var group sync.WaitGroup

	for _, tx := range transactions {
		group.Add(1)

		go func(tx *transaction.SignedTransaction) {
			defer group.Done()

			<-start

			_, err := executor.Execute(tx)

			results <- err
		}(tx)
	}

	close(start)
	group.Wait()
	close(results)

	successes := 0
	failures := 0

	for err := range results {
		if err == nil {
			successes++

			continue
		}

		failures++

		if !errors.Is(err, txpolicy.ErrNonceMismatch) &&
			!errors.Is(err, state.ErrAccountStateConflict) {
			t.Fatalf(
				"Execute() error = %v, want a nonce or a state conflict",
				err,
			)
		}
	}

	if successes != 1 {
		t.Fatalf("%d executions succeeded, want 1", successes)
	}

	if failures != 1 {
		t.Fatalf("%d executions failed, want 1", failures)
	}

	// The store holds exactly one execution, no partial state.
	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	senderState, exists, err := snapshot.Account(sender)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState.Nonce != 8 {
		t.Fatalf("the nonce of the sender = %d, want 8", senderState.Nonce)
	}

	if senderState.Balance != 1_000_000-1010 &&
		senderState.Balance != 1_000_000-2010 {
		t.Fatalf(
			"the balance of the sender = %d, want %d or %d",
			senderState.Balance,
			uint64(1_000_000-1010),
			uint64(1_000_000-2010),
		)
	}
}

func TestExecuteSupportsConcurrentExecutions(t *testing.T) {
	const goroutines = 4

	senders := make([]transaction.Address, goroutines)
	signed := make([]transaction.SignedTransaction, goroutines)

	accounts := make(map[transaction.Address]state.AccountState, goroutines)

	for i := 0; i < goroutines; i++ {
		key := testPrivateKey(t, byte(i+1))

		tx := baseTransaction(testChainID)

		// Every transaction pays another recipient, so that the
		// transactions touch different accounts of the chain.
		tx.Recipient[0] = byte(0x80 + i)

		signed[i] = signTransaction(t, key, tx)

		senders[i] = signed[i].Transaction.Sender

		accounts[senders[i]] = state.AccountState{Balance: 1_000_000, Nonce: 7}
	}

	store, err := state.NewMemoryStore(100, accounts)
	if err != nil {
		t.Fatalf("NewMemoryStore() error = %v", err)
	}

	executor := newTestExecutor(t, store)

	start := make(chan struct{})
	failures := make(chan string, goroutines)

	var group sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		group.Add(1)

		go func(index int) {
			defer group.Done()

			<-start

			if _, err := executor.Execute(&signed[index]); err != nil {
				failures <- err.Error()
			}
		}(i)
	}

	close(start)
	group.Wait()
	close(failures)

	for message := range failures {
		t.Fatal(message)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	for i := 0; i < goroutines; i++ {
		account, exists, err := snapshot.Account(senders[i])
		if err != nil {
			t.Fatalf("Account() error = %v", err)
		}

		if !exists {
			t.Fatal("the sender is missing")
		}

		if account.Balance != 1_000_000-1010 || account.Nonce != 8 {
			t.Fatalf(
				"the sender holds the state %+v, want {998990 8}",
				account,
			)
		}
	}
}

func TestExecuteAtHeightRejectsATransactionThatExpiresAtTheSnapshotHeight(t *testing.T) {
	key := testPrivateKey(t, 1)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 100

	signed := signTransaction(t, key, tx)

	accounts := map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	}

	// The snapshot stands at the height 100 and the transaction expires
	// at the height 100, it is not expired for the snapshot.
	store := newTestStore(100, accounts)
	executor := newTestExecutor(t, store)

	result, err := executor.Execute(&signed)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	// The transaction is expired for the validation height 101.
	other := newTestStore(100, accounts)
	otherExecutor := newTestExecutor(t, other)

	result, err = otherExecutor.ExecuteAtHeight(&signed, 101)
	if err == nil {
		t.Fatal("ExecuteAtHeight() accepted an expired transaction")
	}

	if result != nil {
		t.Fatal("ExecuteAtHeight() returned a result for an expired transaction")
	}

	if !errors.Is(err, txpolicy.ErrExpiredTransaction) {
		t.Fatalf("ExecuteAtHeight() error = %v, want %v", err, txpolicy.ErrExpiredTransaction)
	}
}

func TestExecuteAtHeightAcceptsATransactionThatExpiresAtTheValidationHeight(t *testing.T) {
	key := testPrivateKey(t, 1)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 101

	signed := signTransaction(t, key, tx)

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.ExecuteAtHeight(&signed, 101)
	if err != nil {
		t.Fatalf("ExecuteAtHeight() error = %v", err)
	}

	if result == nil {
		t.Fatal("ExecuteAtHeight() returned no result")
	}
}

func TestExecuteAtHeightKeepsTheHeightOfTheSnapshot(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	store := newTestStore(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.ExecuteAtHeight(&signed, 101)
	if err != nil {
		t.Fatalf("ExecuteAtHeight() error = %v", err)
	}

	if result == nil {
		t.Fatal("ExecuteAtHeight() returned no result")
	}

	if result.SnapshotHeight != 100 {
		t.Fatalf("the snapshot height = %d, want 100", result.SnapshotHeight)
	}

	// The commit uses the height of the snapshot, never the validation
	// height.
	commits, heights := store.commits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	if heights[0] != 100 {
		t.Fatalf("the committed height = %d, want 100", heights[0])
	}
}
