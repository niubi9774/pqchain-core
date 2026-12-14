package blockexecution

import (
	"bytes"
	"errors"
	"math"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
	"github.com/pqchain/pqchain/state"
	"github.com/pqchain/pqchain/txpolicy"
)

// testChainID is the chain identifier of the test transactions.
const testChainID = "pqchain-mainnet"

// testPrivateKey returns the deterministic ML-DSA-65 private key of the
// given seed marker. The seed buffer is cleared once the key is derived.
func testPrivateKey(t *testing.T, marker byte) *mldsa.PrivateKey {
	t.Helper()

	seed := make([]byte, 32)

	for i := range seed {
		seed[i] = byte(i) + marker
	}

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
		Version:          transaction.ProtocolVersion,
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

// newTestExecutor returns an executor that uses the given block store and a
// validator for the test chain.
func newTestExecutor(t *testing.T, store state.BlockStore) *Executor {
	t.Helper()

	executor, err := NewExecutor(store, newTestValidator(t))
	if err != nil {
		t.Fatalf("NewExecutor() error = %v", err)
	}

	return executor
}

// snapshotBarrier holds the goroutines until every goroutine took its
// snapshot.
type snapshotBarrier struct {
	mu      sync.Mutex
	target  int
	waiting int
	release chan struct{}
}

// newSnapshotBarrier returns a barrier that releases the goroutines once
// the given number of goroutines reached it.
func newSnapshotBarrier(target int) *snapshotBarrier {
	return &snapshotBarrier{
		target:  target,
		release: make(chan struct{}),
	}
}

// arrive waits until every goroutine reached the barrier.
func (b *snapshotBarrier) arrive() {
	b.mu.Lock()

	b.waiting++

	if b.waiting >= b.target {
		close(b.release)
	}

	b.mu.Unlock()

	<-b.release
}

// testBlockStore is a block store used by the tests.
//
// The store holds a real memory store. It records the commits of the blocks
// that succeeded, and it can fail on demand.
type testBlockStore struct {
	mu          sync.Mutex
	inner       *state.MemoryStore
	commits     [][]state.AccountUpdate
	heights     []uint64
	blockCalls  int
	commitErr   error
	snapshotErr error
	nilSnapshot bool
	barrier     *snapshotBarrier
}

// newTestBlockStore returns a block store that holds the given accounts at
// the given height.
func newTestBlockStore(
	t *testing.T,
	height uint64,
	accounts map[transaction.Address]state.AccountState,
) *testBlockStore {
	t.Helper()

	inner, err := state.NewMemoryStore(height, accounts)
	if err != nil {
		t.Fatalf("NewMemoryStore() error = %v", err)
	}

	return &testBlockStore{inner: inner}
}

// The test store implements the block store interface.
var _ state.BlockStore = (*testBlockStore)(nil)

// Snapshot returns a read only view of the state of the chain.
func (s *testBlockStore) Snapshot() (state.Snapshot, error) {
	s.mu.Lock()

	if s.snapshotErr != nil {
		err := s.snapshotErr
		s.mu.Unlock()

		return nil, err
	}

	if s.nilSnapshot {
		s.mu.Unlock()

		return nil, nil
	}

	barrier := s.barrier
	s.mu.Unlock()

	snapshot, err := s.inner.Snapshot()
	if err != nil {
		return nil, err
	}

	if barrier != nil {
		barrier.arrive()
	}

	return snapshot, nil
}

// Commit applies the given updates to the state of the chain.
func (s *testBlockStore) Commit(
	expectedHeight uint64,
	updates []state.AccountUpdate,
) error {
	return s.inner.Commit(expectedHeight, updates)
}

// CommitBlock applies the given updates to the state of the chain and
// advances the height of the chain by one.
func (s *testBlockStore) CommitBlock(
	expectedHeight uint64,
	updates []state.AccountUpdate,
) error {
	// Every call is counted, the commit succeeds or it fails.
	s.mu.Lock()
	s.blockCalls++
	err := s.commitErr
	s.mu.Unlock()

	if err != nil {
		return err
	}

	if err := s.inner.CommitBlock(expectedHeight, updates); err != nil {
		return err
	}

	copied := make([]state.AccountUpdate, len(updates))
	copy(copied, updates)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.commits = append(s.commits, copied)
	s.heights = append(s.heights, expectedHeight)

	return nil
}

// blockCommitCalls returns the number of calls of CommitBlock. The calls
// that failed are counted too.
func (s *testBlockStore) blockCommitCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.blockCalls
}

// setCommitError makes every commit of a block fail with the given error.
func (s *testBlockStore) setCommitError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.commitErr = err
}

// setSnapshotError makes every snapshot of the store fail with the given
// error.
func (s *testBlockStore) setSnapshotError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.snapshotErr = err
}

// setNilSnapshot makes the store return no snapshot and no error.
func (s *testBlockStore) setNilSnapshot() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.nilSnapshot = true
}

// recordedCommits returns the recorded commits of the blocks.
func (s *testBlockStore) recordedCommits() ([][]state.AccountUpdate, []uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.commits, s.heights
}

// account returns the state of the account of the given address.
func (s *testBlockStore) account(
	address transaction.Address,
) (state.AccountState, bool) {
	snapshot, err := s.inner.Snapshot()
	if err != nil {
		return state.AccountState{}, false
	}

	account, ok, err := snapshot.Account(address)
	if err != nil {
		return state.AccountState{}, false
	}

	return account, ok
}

// height returns the height of the store.
func (s *testBlockStore) height() uint64 {
	snapshot, err := s.inner.Snapshot()
	if err != nil {
		return 0
	}

	return snapshot.Height()
}

func TestNewExecutorRejectsANilBlockStore(t *testing.T) {
	executor, err := NewExecutor(nil, newTestValidator(t))
	if err == nil {
		t.Fatal("NewExecutor() accepted a nil block store")
	}

	if executor != nil {
		t.Fatal("NewExecutor() returned an executor for a nil block store")
	}

	if !errors.Is(err, ErrNilBlockStore) {
		t.Fatalf("NewExecutor() error = %v, want %v", err, ErrNilBlockStore)
	}
}

func TestNewExecutorRejectsANilValidator(t *testing.T) {
	executor, err := NewExecutor(newTestBlockStore(t, 100, nil), nil)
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

func TestBlockExecutorRejectsANilExecutor(t *testing.T) {
	var executor *Executor

	result, err := executor.Execute(nil)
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

func TestBlockExecutorRejectsANilTransaction(t *testing.T) {
	store := newTestBlockStore(t, 100, nil)
	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{nil})
	if err == nil {
		t.Fatal("Execute() accepted a nil transaction")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a nil transaction")
	}

	if !errors.Is(err, transaction.ErrNilTransaction) {
		t.Fatalf("Execute() error = %v, want %v", err, transaction.ErrNilTransaction)
	}

	commits, _ := store.recordedCommits()
	if len(commits) != 0 {
		t.Fatalf("the store holds %d commits, want 0", len(commits))
	}
}

func TestBlockExecutorRejectsANilSnapshot(t *testing.T) {
	store := newTestBlockStore(t, 100, nil)
	store.setNilSnapshot()

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(nil)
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

func TestBlockExecutorReportsASnapshotError(t *testing.T) {
	store := newTestBlockStore(t, 100, nil)
	store.setSnapshotError(errors.New("the state snapshot is unavailable"))

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(nil)
	if err == nil {
		t.Fatal("Execute() accepted a failing snapshot")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a failing snapshot")
	}

	if !errors.Is(err, ErrSnapshotRead) {
		t.Fatalf("Execute() error = %v, want %v", err, ErrSnapshotRead)
	}
}

func TestBlockExecutorExecutesASingleTransaction(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	sender := signed.Transaction.Sender
	recipient := signed.Transaction.Recipient

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&signed})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	if result.Height != 101 {
		t.Fatalf("the height = %d, want 101", result.Height)
	}

	if len(result.Transactions) != 1 {
		t.Fatalf("the result holds %d transactions, want 1", len(result.Transactions))
	}

	// The sender lost the amount and the fee, its nonce advanced.
	senderState, exists := store.account(sender)
	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState != (state.AccountState{Balance: 1_000_000 - 1010, Nonce: 8}) {
		t.Fatalf(
			"the sender holds the state %+v, want %+v",
			senderState,
			state.AccountState{Balance: 1_000_000 - 1010, Nonce: 8},
		)
	}

	// The recipient received the amount.
	recipientState, exists := store.account(recipient)
	if !exists {
		t.Fatal("the recipient is missing")
	}

	if recipientState != (state.AccountState{Balance: 1000, Nonce: 0}) {
		t.Fatalf(
			"the recipient holds the state %+v, want %+v",
			recipientState,
			state.AccountState{Balance: 1000, Nonce: 0},
		)
	}

	// The height of the chain advanced by one.
	if store.height() != 101 {
		t.Fatalf("the height of the store = %d, want 101", store.height())
	}

	// The block was committed exactly once.
	commits, heights := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	if heights[0] != 100 {
		t.Fatalf("the committed height = %d, want 100", heights[0])
	}
}

func TestBlockExecutorExecutesSeveralIndependentTransactions(t *testing.T) {
	firstKey := testPrivateKey(t, 1)
	secondKey := testPrivateKey(t, 2)

	first := signTransaction(t, firstKey, baseTransaction(testChainID))
	second := signTransaction(t, secondKey, baseTransaction(testChainID))

	firstSender := first.Transaction.Sender
	secondSender := second.Transaction.Sender

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		firstSender:  {Balance: 1_000_000, Nonce: 7},
		secondSender: {Balance: 2_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&first, &second})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	if len(result.Transactions) != 2 {
		t.Fatalf("the result holds %d transactions, want 2", len(result.Transactions))
	}

	// The results keep the order of the transactions.
	firstID, err := first.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	secondID, err := second.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if result.Transactions[0].ID != firstID {
		t.Fatalf("the first result holds the wrong transaction")
	}

	if result.Transactions[1].ID != secondID {
		t.Fatalf("the second result holds the wrong transaction")
	}

	firstState, exists := store.account(firstSender)
	if !exists {
		t.Fatal("the first sender is missing")
	}

	if firstState != (state.AccountState{Balance: 1_000_000 - 1010, Nonce: 8}) {
		t.Fatalf("the first sender holds the state %+v", firstState)
	}

	secondState, exists := store.account(secondSender)
	if !exists {
		t.Fatal("the second sender is missing")
	}

	if secondState != (state.AccountState{Balance: 2_000_000 - 1010, Nonce: 8}) {
		t.Fatalf("the second sender holds the state %+v", secondState)
	}

	if store.height() != 101 {
		t.Fatalf("the height of the store = %d, want 101", store.height())
	}
}

func TestBlockExecutorExecutesAReceiveFollowedByASpend(t *testing.T) {
	senderKey := testPrivateKey(t, 1)
	middleKey := testPrivateKey(t, 2)
	receiverKey := testPrivateKey(t, 3)

	middleAddress, err := transaction.AddressFromPublicKey(middleKey.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	receiverAddress, err := transaction.AddressFromPublicKey(receiverKey.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	receive := baseTransaction(testChainID)
	receive.Recipient = middleAddress
	receiveSigned := signTransaction(t, senderKey, receive)

	spend := baseTransaction(testChainID)
	spend.Nonce = 0
	spend.Recipient = receiverAddress
	spendSigned := signTransaction(t, middleKey, spend)

	senderAddress := receiveSigned.Transaction.Sender

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		senderAddress: {Balance: 1_000_000, Nonce: 7},
		middleAddress: {Balance: 500, Nonce: 0},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{
		&receiveSigned,
		&spendSigned,
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	// The sender paid the amount and the fee.
	senderState, exists := store.account(senderAddress)
	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState != (state.AccountState{Balance: 1_000_000 - 1010, Nonce: 8}) {
		t.Fatalf("the sender holds the state %+v", senderState)
	}

	// The middle account received the amount and paid it again.
	middleState, exists := store.account(middleAddress)
	if !exists {
		t.Fatal("the middle account is missing")
	}

	if middleState != (state.AccountState{Balance: 500 + 1000 - 1010, Nonce: 1}) {
		t.Fatalf("the middle account holds the state %+v", middleState)
	}

	// The receiver holds the amount.
	receiverState, exists := store.account(receiverAddress)
	if !exists {
		t.Fatal("the receiver is missing")
	}

	if receiverState != (state.AccountState{Balance: 1000, Nonce: 0}) {
		t.Fatalf("the receiver holds the state %+v", receiverState)
	}

	// The update of the middle account holds the state of the beginning of
	// the block and not the state in the middle of the block.
	commits, _ := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	var found bool

	for _, update := range commits[0] {
		if update.Address != middleAddress {
			continue
		}

		found = true

		if !update.ExpectedExists {
			t.Fatal("the middle account is expected to exist")
		}

		if update.Expected != (state.AccountState{Balance: 500, Nonce: 0}) {
			t.Fatalf("the expected state of the middle account is %+v", update.Expected)
		}

		if update.Next != (state.AccountState{Balance: 500 + 1000 - 1010, Nonce: 1}) {
			t.Fatalf("the next state of the middle account is %+v", update.Next)
		}
	}

	if !found {
		t.Fatal("the commit holds no update for the middle account")
	}
}

func TestBlockExecutorReceivesTwiceOnTheSameAccount(t *testing.T) {
	firstKey := testPrivateKey(t, 1)
	secondKey := testPrivateKey(t, 2)

	receiverKey := testPrivateKey(t, 3)

	receiverAddress, err := transaction.AddressFromPublicKey(receiverKey.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	firstTx := baseTransaction(testChainID)
	firstTx.Recipient = receiverAddress
	first := signTransaction(t, firstKey, firstTx)

	secondTx := baseTransaction(testChainID)
	secondTx.Recipient = receiverAddress
	second := signTransaction(t, secondKey, secondTx)

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		first.Transaction.Sender:  {Balance: 1_000_000, Nonce: 7},
		second.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
		receiverAddress:           {Balance: 500, Nonce: 4},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&first, &second})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	receiverState, exists := store.account(receiverAddress)
	if !exists {
		t.Fatal("the receiver is missing")
	}

	if receiverState != (state.AccountState{Balance: 500 + 2000, Nonce: 4}) {
		t.Fatalf("the receiver holds the state %+v", receiverState)
	}

	// The block holds one update for the receiver only.
	commits, _ := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	count := 0

	for _, update := range commits[0] {
		if update.Address != receiverAddress {
			continue
		}

		count++

		if update.Expected != (state.AccountState{Balance: 500, Nonce: 4}) {
			t.Fatalf("the expected state of the receiver is %+v", update.Expected)
		}

		if update.Next != (state.AccountState{Balance: 500 + 2000, Nonce: 4}) {
			t.Fatalf("the next state of the receiver is %+v", update.Next)
		}
	}

	if count != 1 {
		t.Fatalf("the commit holds %d updates for the receiver, want 1", count)
	}
}

func TestBlockExecutorSendsSeveralTimesFromTheSameAccount(t *testing.T) {
	key := testPrivateKey(t, 1)
	receiverKey := testPrivateKey(t, 2)

	receiverAddress, err := transaction.AddressFromPublicKey(receiverKey.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	firstTx := baseTransaction(testChainID)
	firstTx.Recipient = receiverAddress
	first := signTransaction(t, key, firstTx)

	secondTx := baseTransaction(testChainID)
	secondTx.Nonce = 8
	secondTx.Recipient = receiverAddress
	second := signTransaction(t, key, secondTx)

	senderAddress := first.Transaction.Sender

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		senderAddress: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&first, &second})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	// The nonce of the sender advanced twice.
	senderState, exists := store.account(senderAddress)
	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState != (state.AccountState{Balance: 1_000_000 - 2020, Nonce: 9}) {
		t.Fatalf("the sender holds the state %+v", senderState)
	}

	// The block holds one update for the sender only.
	commits, _ := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	count := 0

	for _, update := range commits[0] {
		if update.Address != senderAddress {
			continue
		}

		count++

		if update.Expected != (state.AccountState{Balance: 1_000_000, Nonce: 7}) {
			t.Fatalf("the expected state of the sender is %+v", update.Expected)
		}

		if update.Next != (state.AccountState{Balance: 1_000_000 - 2020, Nonce: 9}) {
			t.Fatalf("the next state of the sender is %+v", update.Next)
		}
	}

	if count != 1 {
		t.Fatalf("the commit holds %d updates for the sender, want 1", count)
	}
}

func TestBlockExecutorExecutesASelfTransfer(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signSelfTransaction(t, key, baseTransaction(testChainID))

	sender := signed.Transaction.Sender

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&signed})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	// Only the fee was burned.
	senderState, exists := store.account(sender)
	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState != (state.AccountState{Balance: 1_000_000 - 10, Nonce: 8}) {
		t.Fatalf("the sender holds the state %+v", senderState)
	}

	// The block holds one update only.
	commits, _ := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	if len(commits[0]) != 1 {
		t.Fatalf("the commit holds %d updates, want 1", len(commits[0]))
	}

	if commits[0][0].Address != sender {
		t.Fatalf("the committed address = %x, want %x", commits[0][0].Address, sender)
	}
}

func TestBlockExecutorCreatesANewAccount(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	recipient := signed.Transaction.Recipient

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&signed})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	if !result.Transactions[0].RecipientCreated {
		t.Fatal("the result reports no created recipient")
	}

	recipientState, exists := store.account(recipient)
	if !exists {
		t.Fatal("the recipient is missing")
	}

	if recipientState != (state.AccountState{Balance: 1000, Nonce: 0}) {
		t.Fatalf("the recipient holds the state %+v", recipientState)
	}

	// The update of the new account expects a missing account.
	commits, _ := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	for _, update := range commits[0] {
		if update.Address != recipient {
			continue
		}

		if update.ExpectedExists {
			t.Fatal("the recipient is expected to exist")
		}

		if update.Expected != (state.AccountState{}) {
			t.Fatalf("the expected state of the recipient is %+v", update.Expected)
		}

		return
	}

	t.Fatal("the commit holds no update for the recipient")
}

func TestBlockExecutorCreatesAnAccountThatSpendsLater(t *testing.T) {
	senderKey := testPrivateKey(t, 1)
	newKey := testPrivateKey(t, 2)
	receiverKey := testPrivateKey(t, 3)

	newAddress, err := transaction.AddressFromPublicKey(newKey.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	receiverAddress, err := transaction.AddressFromPublicKey(receiverKey.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	receiveTx := baseTransaction(testChainID)
	receiveTx.Amount = 5000
	receiveTx.Recipient = newAddress
	receive := signTransaction(t, senderKey, receiveTx)

	spendTx := baseTransaction(testChainID)
	spendTx.Nonce = 0
	spendTx.Recipient = receiverAddress
	spend := signTransaction(t, newKey, spendTx)

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		receive.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&receive, &spend})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	newState, exists := store.account(newAddress)
	if !exists {
		t.Fatal("the new account is missing")
	}

	if newState != (state.AccountState{Balance: 5000 - 1010, Nonce: 1}) {
		t.Fatalf("the new account holds the state %+v", newState)
	}

	// The update of the new account expects a missing account, the state
	// of the beginning of the block.
	commits, _ := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	for _, update := range commits[0] {
		if update.Address != newAddress {
			continue
		}

		if update.ExpectedExists {
			t.Fatal("the new account is expected to exist")
		}

		if update.Expected != (state.AccountState{}) {
			t.Fatalf("the expected state of the new account is %+v", update.Expected)
		}

		if update.Next != (state.AccountState{Balance: 5000 - 1010, Nonce: 1}) {
			t.Fatalf("the next state of the new account is %+v", update.Next)
		}

		return
	}

	t.Fatal("the commit holds no update for the new account")
}

func TestBlockExecutorHoldsOneUpdatePerAddress(t *testing.T) {
	firstKey := testPrivateKey(t, 1)
	secondKey := testPrivateKey(t, 2)

	receiverKey := testPrivateKey(t, 3)

	receiverAddress, err := transaction.AddressFromPublicKey(receiverKey.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	firstTx := baseTransaction(testChainID)
	firstTx.Recipient = receiverAddress
	first := signTransaction(t, firstKey, firstTx)

	secondTx := baseTransaction(testChainID)
	secondTx.Recipient = receiverAddress
	second := signTransaction(t, secondKey, secondTx)

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		first.Transaction.Sender:  {Balance: 1_000_000, Nonce: 7},
		second.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	if _, err := executor.Execute([]*transaction.SignedTransaction{&first, &second}); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	commits, _ := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	seen := make(map[transaction.Address]struct{}, len(commits[0]))

	for _, update := range commits[0] {
		if _, ok := seen[update.Address]; ok {
			t.Fatalf("the commit holds the address %x twice", update.Address)
		}

		seen[update.Address] = struct{}{}
	}

	// The two senders and the receiver.
	if len(seen) != 3 {
		t.Fatalf("the commit holds %d addresses, want 3", len(seen))
	}
}

func TestBlockExecutorSortsTheUpdatesByAddress(t *testing.T) {
	firstKey := testPrivateKey(t, 1)
	secondKey := testPrivateKey(t, 2)

	first := signTransaction(t, firstKey, baseTransaction(testChainID))
	second := signTransaction(t, secondKey, baseTransaction(testChainID))

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		first.Transaction.Sender:  {Balance: 1_000_000, Nonce: 7},
		second.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	if _, err := executor.Execute([]*transaction.SignedTransaction{&first, &second}); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	commits, _ := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	for i := 1; i < len(commits[0]); i++ {
		previous := commits[0][i-1].Address
		current := commits[0][i].Address

		if bytes.Compare(previous[:], current[:]) >= 0 {
			t.Fatalf(
				"the address %x does not follow the address %x",
				current,
				previous,
			)
		}
	}
}

func TestBlockExecutorDoesNotCommitWhenATransactionFails(t *testing.T) {
	key := testPrivateKey(t, 1)

	validTx := baseTransaction(testChainID)
	valid := signTransaction(t, key, validTx)

	expiredTx := baseTransaction(testChainID)
	expiredTx.ExpirationHeight = 100
	expired := signTransaction(t, key, expiredTx)

	sender := valid.Transaction.Sender

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&valid, &expired})
	if err == nil {
		t.Fatal("Execute() accepted a block with an expired transaction")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a failed block")
	}

	if !errors.Is(err, txpolicy.ErrExpiredTransaction) {
		t.Fatalf("Execute() error = %v, want %v", err, txpolicy.ErrExpiredTransaction)
	}

	// The block was not committed.
	commits, _ := store.recordedCommits()
	if len(commits) != 0 {
		t.Fatalf("the store holds %d commits, want 0", len(commits))
	}

	// The state of the chain did not change.
	senderState, exists := store.account(sender)
	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState != (state.AccountState{Balance: 1_000_000, Nonce: 7}) {
		t.Fatalf("the sender holds the state %+v", senderState)
	}

	if store.height() != 100 {
		t.Fatalf("the height of the store = %d, want 100", store.height())
	}
}

func TestBlockExecutorExecutesAnEmptyBlock(t *testing.T) {
	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		transaction.Address{0x01}: {Balance: 500, Nonce: 3},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute(nil)
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	if result.Height != 101 {
		t.Fatalf("the height = %d, want 101", result.Height)
	}

	if len(result.Transactions) != 0 {
		t.Fatalf("the result holds %d transactions, want 0", len(result.Transactions))
	}

	// The empty block advanced the height of the chain.
	if store.height() != 101 {
		t.Fatalf("the height of the store = %d, want 101", store.height())
	}

	commits, heights := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	if len(commits[0]) != 0 {
		t.Fatalf("the commit holds %d updates, want 0", len(commits[0]))
	}

	if heights[0] != 100 {
		t.Fatalf("the committed height = %d, want 100", heights[0])
	}
}

func TestBlockExecutorReportsACommitFailure(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	sender := signed.Transaction.Sender

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		sender: {Balance: 1_000_000, Nonce: 7},
	})

	store.setCommitError(errors.New("the state commit failed"))

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&signed})
	if err == nil {
		t.Fatal("Execute() accepted a failing commit")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for a failing commit")
	}

	// The state of the chain did not change.
	senderState, exists := store.account(sender)
	if !exists {
		t.Fatal("the sender is missing")
	}

	if senderState != (state.AccountState{Balance: 1_000_000, Nonce: 7}) {
		t.Fatalf("the sender holds the state %+v", senderState)
	}

	if store.height() != 100 {
		t.Fatalf("the height of the store = %d, want 100", store.height())
	}

	// The block was committed once, the commit of the block failed.
	if calls := store.blockCommitCalls(); calls != 1 {
		t.Fatalf("the store was asked to commit %d blocks, want 1", calls)
	}
}

func TestBlockExecutorRejectsTheGreatestHeight(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	store := newTestBlockStore(t, math.MaxUint64, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&signed})
	if err == nil {
		t.Fatal("Execute() accepted the greatest height")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for the greatest height")
	}

	if !errors.Is(err, state.ErrHeightOverflow) {
		t.Fatalf("Execute() error = %v, want %v", err, state.ErrHeightOverflow)
	}

	commits, _ := store.recordedCommits()
	if len(commits) != 0 {
		t.Fatalf("the store holds %d commits, want 0", len(commits))
	}
}

func TestBlockExecutorRejectsATransactionThatExpiresAtTheCurrentHeight(t *testing.T) {
	key := testPrivateKey(t, 1)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 100

	signed := signTransaction(t, key, tx)

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&signed})
	if err == nil {
		t.Fatal("Execute() accepted a transaction that expires at the current height")
	}

	if result != nil {
		t.Fatal("Execute() returned a result for an expired transaction")
	}

	if !errors.Is(err, txpolicy.ErrExpiredTransaction) {
		t.Fatalf("Execute() error = %v, want %v", err, txpolicy.ErrExpiredTransaction)
	}

	commits, _ := store.recordedCommits()
	if len(commits) != 0 {
		t.Fatalf("the store holds %d commits, want 0", len(commits))
	}
}

func TestBlockExecutorAcceptsATransactionThatExpiresAtTheCandidateHeight(t *testing.T) {
	key := testPrivateKey(t, 1)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 101

	signed := signTransaction(t, key, tx)

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	executor := newTestExecutor(t, store)

	result, err := executor.Execute([]*transaction.SignedTransaction{&signed})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	if result == nil {
		t.Fatal("Execute() returned no result")
	}

	if store.height() != 101 {
		t.Fatalf("the height of the store = %d, want 101", store.height())
	}
}

func TestBlockExecutorCommitsABlockOnlyOnce(t *testing.T) {
	key := testPrivateKey(t, 1)
	signed := signTransaction(t, key, baseTransaction(testChainID))

	store := newTestBlockStore(t, 100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	// Both goroutines take their snapshot before either of them commits.
	store.barrier = newSnapshotBarrier(2)

	executor := newTestExecutor(t, store)

	const goroutines = 2

	start := make(chan struct{})
	results := make(chan error, goroutines)

	var group sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		group.Add(1)

		go func() {
			defer group.Done()

			<-start

			_, err := executor.Execute([]*transaction.SignedTransaction{&signed})

			results <- err
		}()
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

		if !errors.Is(err, state.ErrHeightConflict) {
			t.Fatalf("Execute() error = %v, want a height conflict", err)
		}
	}

	if successes != 1 {
		t.Fatalf("%d blocks succeeded, want 1", successes)
	}

	if failures != 1 {
		t.Fatalf("%d blocks failed, want 1", failures)
	}

	// The block was committed exactly once.
	commits, _ := store.recordedCommits()
	if len(commits) != 1 {
		t.Fatalf("the store holds %d commits, want 1", len(commits))
	}

	// Both goroutines held the same snapshot and both of them committed
	// the block. One commit succeeded, the other one failed because the
	// height of the chain had advanced.
	if calls := store.blockCommitCalls(); calls != 2 {
		t.Fatalf("the store was asked to commit %d blocks, want 2", calls)
	}

	if store.height() != 101 {
		t.Fatalf("the height of the store = %d, want 101", store.height())
	}
}

// newTestOverlay returns an overlay that holds the given accounts at the
// given height.
func newTestOverlay(
	t *testing.T,
	height uint64,
	accounts map[transaction.Address]state.AccountState,
) *overlay {
	t.Helper()

	store, err := state.NewMemoryStore(height, accounts)
	if err != nil {
		t.Fatalf("NewMemoryStore() error = %v", err)
	}

	snapshot, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	return newOverlay(snapshot, height)
}

func TestOverlayReadsTheUntouchedAccountsFromTheBase(t *testing.T) {
	address := transaction.Address{0x01}

	overlay := newTestOverlay(t, 100, map[transaction.Address]state.AccountState{
		address: {Balance: 500, Nonce: 3},
	})

	view, err := overlay.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	if view.Height() != 100 {
		t.Fatalf("the height of the view = %d, want 100", view.Height())
	}

	account, exists, err := view.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account != (state.AccountState{Balance: 500, Nonce: 3}) {
		t.Fatalf("the account holds the state %+v", account)
	}

	// The overlay holds no account of its own, the block touched none.
	if len(overlay.updates()) != 0 {
		t.Fatalf("the overlay holds %d updates, want 0", len(overlay.updates()))
	}
}

func TestOverlayDoesNotChangeAnEarlierSnapshot(t *testing.T) {
	address := transaction.Address{0x01}

	overlay := newTestOverlay(t, 100, map[transaction.Address]state.AccountState{
		address: {Balance: 500, Nonce: 3},
	})

	first, err := overlay.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	err = overlay.Commit(100, []state.AccountUpdate{
		{
			Address:        address,
			Expected:       state.AccountState{Balance: 500, Nonce: 3},
			ExpectedExists: true,
			Next:           state.AccountState{Balance: 400, Nonce: 4},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	// The earlier snapshot still holds the state of the beginning.
	account, exists, err := first.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account != (state.AccountState{Balance: 500, Nonce: 3}) {
		t.Fatalf("the account holds the state %+v", account)
	}

	// A new snapshot holds the new state.
	second, err := overlay.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	account, exists, err = second.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account != (state.AccountState{Balance: 400, Nonce: 4}) {
		t.Fatalf("the account holds the state %+v", account)
	}
}

func TestOverlayComparesTheExpectedStateWithTheCurrentState(t *testing.T) {
	address := transaction.Address{0x01}

	overlay := newTestOverlay(t, 100, map[transaction.Address]state.AccountState{
		address: {Balance: 500, Nonce: 0},
	})

	// The first update of the block.
	err := overlay.Commit(100, []state.AccountUpdate{
		{
			Address:        address,
			Expected:       state.AccountState{Balance: 500, Nonce: 0},
			ExpectedExists: true,
			Next:           state.AccountState{Balance: 1500, Nonce: 0},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	// The second update of the block expects the current state of the
	// account and not the state at the beginning of the block.
	err = overlay.Commit(100, []state.AccountUpdate{
		{
			Address:        address,
			Expected:       state.AccountState{Balance: 1500, Nonce: 0},
			ExpectedExists: true,
			Next:           state.AccountState{Balance: 490, Nonce: 1},
		},
	})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	// The update of the block holds the state at the beginning of the
	// block.
	updates := overlay.updates()
	if len(updates) != 1 {
		t.Fatalf("the overlay holds %d updates, want 1", len(updates))
	}

	if updates[0].Expected != (state.AccountState{Balance: 500, Nonce: 0}) {
		t.Fatalf("the expected state is %+v", updates[0].Expected)
	}

	if updates[0].Next != (state.AccountState{Balance: 490, Nonce: 1}) {
		t.Fatalf("the next state is %+v", updates[0].Next)
	}
}

func TestOverlayCommitRejectsAnEmptyCommit(t *testing.T) {
	overlay := newTestOverlay(t, 100, nil)

	err := overlay.Commit(100, nil)
	if err == nil {
		t.Fatal("Commit() accepted an empty commit")
	}

	if !errors.Is(err, state.ErrEmptyCommit) {
		t.Fatalf("Commit() error = %v, want %v", err, state.ErrEmptyCommit)
	}
}

func TestOverlayCommitRejectsAnInvalidUpdate(t *testing.T) {
	address := transaction.Address{0x01}

	overlay := newTestOverlay(t, 100, map[transaction.Address]state.AccountState{
		address: {Balance: 500, Nonce: 3},
	})

	cases := []struct {
		name   string
		update state.AccountUpdate
		target error
	}{
		{
			name: "zero address",
			update: state.AccountUpdate{
				Address:        transaction.Address{},
				ExpectedExists: false,
				Next:           state.AccountState{Balance: 10},
			},
			target: state.ErrInvalidAccountAddress,
		},
		{
			name: "expected state of a missing account",
			update: state.AccountUpdate{
				Address:        address,
				Expected:       state.AccountState{Balance: 500, Nonce: 3},
				ExpectedExists: false,
				Next:           state.AccountState{Balance: 10},
			},
			target: state.ErrInvalidAccountUpdate,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := overlay.Commit(100, []state.AccountUpdate{testCase.update})
			if err == nil {
				t.Fatal("Commit() accepted an invalid update")
			}

			if !errors.Is(err, testCase.target) {
				t.Fatalf("Commit() error = %v, want %v", err, testCase.target)
			}
		})
	}
}

func TestOverlayCommitRejectsADuplicateAddress(t *testing.T) {
	address := transaction.Address{0x01}

	overlay := newTestOverlay(t, 100, map[transaction.Address]state.AccountState{
		address: {Balance: 500, Nonce: 3},
	})

	err := overlay.Commit(100, []state.AccountUpdate{
		{
			Address:        address,
			Expected:       state.AccountState{Balance: 500, Nonce: 3},
			ExpectedExists: true,
			Next:           state.AccountState{Balance: 400, Nonce: 4},
		},
		{
			Address:        address,
			Expected:       state.AccountState{Balance: 500, Nonce: 3},
			ExpectedExists: true,
			Next:           state.AccountState{Balance: 300, Nonce: 5},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted the same address twice")
	}

	if !errors.Is(err, state.ErrDuplicateAccountUpdate) {
		t.Fatalf("Commit() error = %v, want %v", err, state.ErrDuplicateAccountUpdate)
	}
}

func TestOverlayCommitRejectsAHeightConflict(t *testing.T) {
	address := transaction.Address{0x01}

	overlay := newTestOverlay(t, 100, map[transaction.Address]state.AccountState{
		address: {Balance: 500, Nonce: 3},
	})

	err := overlay.Commit(99, []state.AccountUpdate{
		{
			Address:        address,
			Expected:       state.AccountState{Balance: 500, Nonce: 3},
			ExpectedExists: true,
			Next:           state.AccountState{Balance: 400, Nonce: 4},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a wrong height")
	}

	if !errors.Is(err, state.ErrHeightConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, state.ErrHeightConflict)
	}
}

func TestOverlayCommitRejectsAStateConflictWithoutAnyChange(t *testing.T) {
	first := transaction.Address{0x01}
	second := transaction.Address{0x02}

	overlay := newTestOverlay(t, 100, map[transaction.Address]state.AccountState{
		first:  {Balance: 500, Nonce: 3},
		second: {Balance: 700, Nonce: 1},
	})

	// The first update of the commit is correct, the second one expects
	// a state the account does not hold.
	err := overlay.Commit(100, []state.AccountUpdate{
		{
			Address:        first,
			Expected:       state.AccountState{Balance: 500, Nonce: 3},
			ExpectedExists: true,
			Next:           state.AccountState{Balance: 400, Nonce: 4},
		},
		{
			Address:        second,
			Expected:       state.AccountState{Balance: 999, Nonce: 1},
			ExpectedExists: true,
			Next:           state.AccountState{Balance: 600, Nonce: 2},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted a wrong expected state")
	}

	if !errors.Is(err, state.ErrAccountStateConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, state.ErrAccountStateConflict)
	}

	// The first account was not changed.
	view, err := overlay.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	account, exists, err := view.Account(first)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the first account is missing")
	}

	if account != (state.AccountState{Balance: 500, Nonce: 3}) {
		t.Fatalf("the first account holds the state %+v", account)
	}

	// The second account was not changed either.
	account, exists, err = view.Account(second)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the second account is missing")
	}

	if account != (state.AccountState{Balance: 700, Nonce: 1}) {
		t.Fatalf("the second account holds the state %+v", account)
	}

	// The overlay holds no update of the failed commit.
	if len(overlay.updates()) != 0 {
		t.Fatalf("the overlay holds %d updates, want 0", len(overlay.updates()))
	}
}

func TestOverlayRejectsAnUpdateOfAnExistingAccountThatExpectsAMissingAccount(t *testing.T) {
	address := transaction.Address{0x01}

	overlay := newTestOverlay(t, 100, map[transaction.Address]state.AccountState{
		address: {Balance: 500, Nonce: 3},
	})

	// The account exists, the update expects a missing account.
	err := overlay.Commit(100, []state.AccountUpdate{
		{
			Address:        address,
			Expected:       state.AccountState{},
			ExpectedExists: false,
			Next:           state.AccountState{Balance: 400, Nonce: 4},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted an update that expects a missing account")
	}

	if !errors.Is(err, state.ErrAccountStateConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, state.ErrAccountStateConflict)
	}

	// The state of the overlay did not change.
	view, err := overlay.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	account, exists, err := view.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account is missing")
	}

	if account != (state.AccountState{Balance: 500, Nonce: 3}) {
		t.Fatalf("the account holds the state %+v", account)
	}

	// The overlay holds no update of the failed commit.
	if len(overlay.updates()) != 0 {
		t.Fatalf("the overlay holds %d updates, want 0", len(overlay.updates()))
	}
}

func TestOverlayRejectsAnUpdateOfAMissingAccountThatExpectsAnExistingAccount(t *testing.T) {
	address := transaction.Address{0x01}

	overlay := newTestOverlay(t, 100, nil)

	// The account does not exist, the update expects an existing account.
	err := overlay.Commit(100, []state.AccountUpdate{
		{
			Address:        address,
			Expected:       state.AccountState{},
			ExpectedExists: true,
			Next:           state.AccountState{Balance: 400, Nonce: 4},
		},
	})
	if err == nil {
		t.Fatal("Commit() accepted an update that expects an existing account")
	}

	if !errors.Is(err, state.ErrAccountStateConflict) {
		t.Fatalf("Commit() error = %v, want %v", err, state.ErrAccountStateConflict)
	}

	// The account was not created.
	view, err := overlay.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error = %v", err)
	}

	account, exists, err := view.Account(address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if exists {
		t.Fatalf("the account holds the state %+v", account)
	}

	// The overlay holds no update of the failed commit.
	if len(overlay.updates()) != 0 {
		t.Fatalf("the overlay holds %d updates, want 0", len(overlay.updates()))
	}
}
