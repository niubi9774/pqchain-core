package txpolicy

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
	"github.com/pqchain/pqchain/crypto/txvalidation"
	"github.com/pqchain/pqchain/state"
)

// testChainID is the chain identifier of the test vectors.
const testChainID = "pqchain-mainnet"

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

// errSnapshotRead is the read error the test snapshot can return.
var errSnapshotRead = errors.New("the state snapshot is unavailable")

// memorySnapshot is a read only in memory snapshot used by the tests.
//
// The implementation guards its map with a mutex. It copies the map it
// receives, and it never exposes the map nor a reference to it.
type memorySnapshot struct {
	mu           sync.Mutex
	height       uint64
	accounts     map[transaction.Address]state.AccountState
	readErr      error
	heightCalls  int
	accountCalls int
}

// newMemorySnapshot returns a snapshot that holds a copy of the given
// accounts. The caller cannot change the snapshot through the map it
// passes.
func newMemorySnapshot(
	height uint64,
	accounts map[transaction.Address]state.AccountState,
) *memorySnapshot {
	copied := make(map[transaction.Address]state.AccountState, len(accounts))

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
) (state.AccountState, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.accountCalls++

	if m.readErr != nil {
		return state.AccountState{}, false, m.readErr
	}

	account, ok := m.accounts[address]

	return account, ok, nil
}

// Height returns the block height of the snapshot.
func (m *memorySnapshot) Height() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.heightCalls++

	return m.height
}

// setReadError makes every read of the snapshot fail with the given error.
func (m *memorySnapshot) setReadError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.readErr = err
}

// calls returns the number of reads of the height and of the accounts.
func (m *memorySnapshot) calls() (int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.heightCalls, m.accountCalls
}

// accountsCopy returns a copy of the accounts of the snapshot.
func (m *memorySnapshot) accountsCopy() map[transaction.Address]state.AccountState {
	m.mu.Lock()
	defer m.mu.Unlock()

	copied := make(map[transaction.Address]state.AccountState, len(m.accounts))

	for address, account := range m.accounts {
		copied[address] = account
	}

	return copied
}

// The in memory snapshot implements the state interface.
var _ state.Snapshot = (*memorySnapshot)(nil)

// scenario holds the pieces of a validation that succeeds.
type scenario struct {
	validator *Validator
	key       *mldsa.PrivateKey
	signed    transaction.SignedTransaction
	address   transaction.Address
	snapshot  *memorySnapshot
}

// newScenario returns a scenario that passes the validation.
func newScenario(t *testing.T) *scenario {
	t.Helper()

	key := testPrivateKey(t, 1)

	validator, err := NewValidator(Config{
		ChainID:    testChainID,
		MinimumFee: 10,
	})
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	signed := signTransaction(t, key, baseTransaction(testChainID))

	address := signed.Transaction.Sender

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		address: {Balance: 1_000_000, Nonce: 7},
	})

	return &scenario{
		validator: validator,
		key:       key,
		signed:    signed,
		address:   address,
		snapshot:  snapshot,
	}
}

func TestNewValidatorAcceptsAValidConfiguration(t *testing.T) {
	validator, err := NewValidator(Config{
		ChainID:    testChainID,
		MinimumFee: 10,
	})
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	if validator == nil {
		t.Fatal("NewValidator() returned a nil validator")
	}
}

func TestNewValidatorRejectsAnInvalidChainID(t *testing.T) {
	chainIDs := map[string]string{
		"empty":        "",
		"too long":     strings.Repeat("a", 65),
		"uppercase":    "PQChain-Mainnet",
		"space":        "pqchain mainnet",
		"leading dash": "-pqchain",
	}

	for name, chainID := range chainIDs {
		t.Run(name, func(t *testing.T) {
			validator, err := NewValidator(Config{
				ChainID:    chainID,
				MinimumFee: 10,
			})
			if err == nil {
				t.Fatalf("NewValidator() accepted the chain ID %q", chainID)
			}

			if validator != nil {
				t.Fatalf("NewValidator() returned a validator for %q", chainID)
			}

			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("NewValidator() error = %v, want %v", err, ErrInvalidConfig)
			}

			// The error of the transaction validation package is kept.
			if !errors.Is(err, txvalidation.ErrInvalidConfig) {
				t.Fatalf(
					"NewValidator() error = %v, want %v",
					err,
					txvalidation.ErrInvalidConfig,
				)
			}
		})
	}
}

func TestNewValidatorAcceptsAZeroMinimumFee(t *testing.T) {
	validator, err := NewValidator(Config{
		ChainID:    testChainID,
		MinimumFee: 0,
	})
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	if validator == nil {
		t.Fatal("NewValidator() returned a nil validator")
	}
}

func TestNewValidatorAcceptsANonZeroMinimumFee(t *testing.T) {
	validator, err := NewValidator(Config{
		ChainID:    testChainID,
		MinimumFee: 1_000,
	})
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	if validator == nil {
		t.Fatal("NewValidator() returned a nil validator")
	}
}

func TestNewValidatorCopiesTheConfiguration(t *testing.T) {
	config := Config{
		ChainID:    testChainID,
		MinimumFee: 10,
	}

	validator, err := NewValidator(config)
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	config.ChainID = "pqchain-testnet"
	config.MinimumFee = 999

	if validator.minimumFee != 10 {
		t.Fatalf("the minimum fee = %d, want 10", validator.minimumFee)
	}

	// The validator still accepts the chain of the original configuration
	// and still rejects the chain of the changed configuration.
	key := testPrivateKey(t, 1)

	signed := signTransaction(t, key, baseTransaction(testChainID))

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1_000_000, Nonce: 7},
	})

	if _, err := validator.Validate(&signed, snapshot); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	other := signTransaction(t, key, baseTransaction("pqchain-testnet"))

	if _, err := validator.Validate(&other, snapshot); !errors.Is(err, txvalidation.ErrChainIDMismatch) {
		t.Fatalf(
			"Validate() error = %v, want %v",
			err,
			txvalidation.ErrChainIDMismatch,
		)
	}
}

func TestValidateRejectsANilValidator(t *testing.T) {
	var validator *Validator

	sc := newScenario(t)

	result, err := validator.Validate(&sc.signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a nil validator")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrNilValidator) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrNilValidator)
	}
}

func TestValidateRejectsANilTransaction(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.Validate(nil, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a nil transaction")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrNilTransaction) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrNilTransaction)
	}
}

func TestValidateRejectsANilSnapshot(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.Validate(&sc.signed, nil)
	if err == nil {
		t.Fatal("Validate() accepted a nil snapshot")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrNilSnapshot) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrNilSnapshot)
	}
}

func TestValidateRejectsAWrongSignature(t *testing.T) {
	sc := newScenario(t)

	for i := range sc.signed.Signature {
		sc.signed.Signature[i] = 0x01
	}

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a wrong signature")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrInvalidSignature) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrInvalidSignature)
	}
}

func TestValidateReportsAnAddressMismatch(t *testing.T) {
	sc := newScenario(t)

	for i := range sc.signed.Transaction.Sender {
		sc.signed.Transaction.Sender[i] = 0x11
	}

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a transaction with a wrong sender")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrPublicKeyAddressMismatch) {
		t.Fatalf(
			"Validate() error = %v, want %v",
			err,
			transaction.ErrPublicKeyAddressMismatch,
		)
	}
}

func TestValidateRejectsAChainIDMismatch(t *testing.T) {
	sc := newScenario(t)

	other := signTransaction(t, sc.key, baseTransaction("pqchain-testnet"))

	result, err := sc.validator.Validate(&other, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a transaction of another chain")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, txvalidation.ErrChainIDMismatch) {
		t.Fatalf(
			"Validate() error = %v, want %v",
			err,
			txvalidation.ErrChainIDMismatch,
		)
	}
}

func TestValidateRejectsAnInvalidStructure(t *testing.T) {
	sc := newScenario(t)

	sc.signed.Transaction.Amount = 0

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted an invalid transaction")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrInvalidAmount) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrInvalidAmount)
	}
}

func TestValidateChecksTheStaticValidationBeforeTheState(t *testing.T) {
	sc := newScenario(t)

	for i := range sc.signed.Signature {
		sc.signed.Signature[i] = 0x01
	}

	if _, err := sc.validator.Validate(&sc.signed, sc.snapshot); err == nil {
		t.Fatal("Validate() accepted a wrong signature")
	}

	heightCalls, accountCalls := sc.snapshot.calls()

	if heightCalls != 0 {
		t.Fatalf("the height was read %d times, want 0", heightCalls)
	}

	if accountCalls != 0 {
		t.Fatalf("the accounts were read %d times, want 0", accountCalls)
	}
}

func TestValidateRejectsAMissingSenderAccount(t *testing.T) {
	sc := newScenario(t)

	empty := newMemorySnapshot(100, nil)

	result, err := sc.validator.Validate(&sc.signed, empty)
	if err == nil {
		t.Fatal("Validate() accepted a transaction of an unknown account")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrSenderAccountNotFound) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrSenderAccountNotFound)
	}
}

func TestValidateRejectsAZeroBalance(t *testing.T) {
	sc := newScenario(t)

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: 0, Nonce: 7},
	})

	result, err := sc.validator.Validate(&sc.signed, snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a transaction of an empty account")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrInsufficientBalance)
	}
}

func TestValidateReadsTheSenderAccount(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}

	account, exists, err := sc.snapshot.Account(sc.address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account of the sender is missing")
	}

	if account.Balance != 1_000_000 || account.Nonce != 7 {
		t.Fatalf("the account holds the state %+v, want {1000000 7}", account)
	}
}

func TestValidateReportsASnapshotReadError(t *testing.T) {
	sc := newScenario(t)

	sc.snapshot.setReadError(errSnapshotRead)

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a snapshot that cannot be read")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrSnapshotRead) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrSnapshotRead)
	}

	if !errors.Is(err, errSnapshotRead) {
		t.Fatalf("Validate() error = %v, want %v", err, errSnapshotRead)
	}
}

func TestValidateReadsTheHeightAndTheAccountOfTheSameSnapshot(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	heightCalls, accountCalls := sc.snapshot.calls()

	if heightCalls != 1 {
		t.Fatalf("the height was read %d times, want 1", heightCalls)
	}

	if accountCalls != 1 {
		t.Fatalf("the accounts were read %d times, want 1", accountCalls)
	}

	if result.SnapshotHeight != sc.snapshot.Height() {
		t.Fatalf(
			"the height = %d, want %d",
			result.SnapshotHeight,
			sc.snapshot.Height(),
		)
	}
}

func TestValidateAcceptsTheMatchingNonce(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}
}

func TestValidateRejectsANonceBelowTheExpectedValue(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Nonce = 6

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.Validate(&signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a nonce below the expected value")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrNonceMismatch)
	}
}

func TestValidateRejectsANonceAboveTheExpectedValue(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Nonce = 8

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.Validate(&signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a nonce above the expected value")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrNonceMismatch)
	}
}

func TestValidateRejectsAnExhaustedNonce(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Nonce = ^uint64(0)

	signed := signTransaction(t, sc.key, tx)

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: 1_000_000, Nonce: ^uint64(0)},
	})

	result, err := sc.validator.Validate(&signed, snapshot)
	if err == nil {
		t.Fatal("Validate() accepted an exhausted nonce")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrNonceExhausted) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrNonceExhausted)
	}
}

func TestValidateReportsTheExhaustedNonceAfterTheNonceEqualityCheck(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Nonce = ^uint64(0)

	signed := signTransaction(t, sc.key, tx)

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: 1_000_000, Nonce: ^uint64(0)},
	})

	_, err := sc.validator.Validate(&signed, snapshot)
	if err == nil {
		t.Fatal("Validate() accepted an exhausted nonce")
	}

	if !errors.Is(err, ErrNonceExhausted) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrNonceExhausted)
	}

	if errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("Validate() error = %v, want no %v", err, ErrNonceMismatch)
	}
}

func TestValidateRejectsAnExpiredTransaction(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 99

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.Validate(&signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted an expired transaction")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrExpiredTransaction) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrExpiredTransaction)
	}
}

func TestValidateAcceptsATransactionExpiringAtTheCurrentHeight(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 100

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.Validate(&signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}
}

func TestValidateAcceptsATransactionExpiringAfterTheCurrentHeight(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 101

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.Validate(&signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}
}

func TestValidateAcceptsTheMinimumFee(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Fee = 10

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.Validate(&signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}
}

func TestValidateAcceptsAFeeAboveTheMinimumFee(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Fee = 100

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.Validate(&signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}
}

func TestValidateRejectsAFeeBelowTheMinimumFee(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Fee = 9

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.Validate(&signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a fee below the minimum")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrFeeBelowMinimum) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrFeeBelowMinimum)
	}
}

func TestValidateAcceptsAZeroFeeWithAZeroMinimumFee(t *testing.T) {
	key := testPrivateKey(t, 1)

	validator, err := NewValidator(Config{
		ChainID:    testChainID,
		MinimumFee: 0,
	})
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	tx := baseTransaction(testChainID)
	tx.Fee = 0

	signed := signTransaction(t, key, tx)

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		signed.Transaction.Sender: {Balance: 1000, Nonce: 7},
	})

	result, err := validator.Validate(&signed, snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}
}

func TestValidateAcceptsTheExactBalance(t *testing.T) {
	sc := newScenario(t)

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: 1010, Nonce: 7},
	})

	result, err := sc.validator.Validate(&sc.signed, snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}
}

func TestValidateRejectsAnInsufficientBalance(t *testing.T) {
	sc := newScenario(t)

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: 1009, Nonce: 7},
	})

	result, err := sc.validator.Validate(&sc.signed, snapshot)
	if err == nil {
		t.Fatal("Validate() accepted an insufficient balance")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrInsufficientBalance)
	}
}

func TestValidateAcceptsAnAmountCloseToTheMaximum(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Amount = ^uint64(0) - 10
	tx.Fee = 10

	signed := signTransaction(t, sc.key, tx)

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: ^uint64(0), Nonce: 7},
	})

	result, err := sc.validator.Validate(&signed, snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}
}

func TestValidateRejectsAnAmountFeeOverflow(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Amount = ^uint64(0)
	tx.Fee = 10

	signed := signTransaction(t, sc.key, tx)

	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: ^uint64(0), Nonce: 7},
	})

	result, err := sc.validator.Validate(&signed, snapshot)
	if err == nil {
		t.Fatal("Validate() accepted an amount and a fee that overflow")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrAmountFeeOverflow) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrAmountFeeOverflow)
	}
}

func TestValidateRejectsAnOverflowBeforeTheBalanceCheck(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Amount = ^uint64(0)
	tx.Fee = 10

	signed := signTransaction(t, sc.key, tx)

	// The balance is too small for the wrapped sum of the amount and the
	// fee. The overflow must be reported first.
	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: 5, Nonce: 7},
	})

	_, err := sc.validator.Validate(&signed, snapshot)
	if err == nil {
		t.Fatal("Validate() accepted an amount and a fee that overflow")
	}

	if !errors.Is(err, ErrAmountFeeOverflow) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrAmountFeeOverflow)
	}

	if errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("Validate() error = %v, want no %v", err, ErrInsufficientBalance)
	}
}

func TestValidateChecksTheFeeBeforeTheBalance(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Fee = 1

	signed := signTransaction(t, sc.key, tx)

	// The balance is too small. The fee must be reported first.
	snapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: 5, Nonce: 7},
	})

	_, err := sc.validator.Validate(&signed, snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a fee below the minimum")
	}

	if !errors.Is(err, ErrFeeBelowMinimum) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrFeeBelowMinimum)
	}

	if errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("Validate() error = %v, want no %v", err, ErrInsufficientBalance)
	}
}

func TestValidateReturnsTheIdentifierOfTheTransaction(t *testing.T) {
	sc := newScenario(t)

	id, err := sc.signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result.ID != id {
		t.Fatalf("Validate() returned the identifier %x, want %x", result.ID, id)
	}
}

func TestValidateReturnsTheHeightOfTheSnapshot(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result.SnapshotHeight != 100 {
		t.Fatalf("the height = %d, want 100", result.SnapshotHeight)
	}
}

func TestValidateDoesNotModifyTheTransaction(t *testing.T) {
	sc := newScenario(t)

	before := sc.signed

	if _, err := sc.validator.Validate(&sc.signed, sc.snapshot); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if !reflect.DeepEqual(sc.signed, before) {
		t.Fatalf("Validate() changed the transaction: %+v, want %+v", sc.signed, before)
	}
}

func TestValidateDoesNotModifyTheSnapshot(t *testing.T) {
	sc := newScenario(t)

	before := sc.snapshot.accountsCopy()

	if _, err := sc.validator.Validate(&sc.signed, sc.snapshot); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	after := sc.snapshot.accountsCopy()

	if !reflect.DeepEqual(before, after) {
		t.Fatalf("Validate() changed the snapshot: %+v, want %+v", after, before)
	}
}

func TestValidateIsStable(t *testing.T) {
	sc := newScenario(t)

	first, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	for i := 0; i < 3; i++ {
		result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
		if err != nil {
			t.Fatalf("Validate() error = %v", err)
		}

		if result.ID != first.ID {
			t.Fatalf(
				"Validate() returned the identifier %x, want %x",
				result.ID,
				first.ID,
			)
		}

		if result.SnapshotHeight != first.SnapshotHeight {
			t.Fatalf(
				"Validate() returned the height %d, want %d",
				result.SnapshotHeight,
				first.SnapshotHeight,
			)
		}
	}
}

func TestValidateSupportsConcurrentCalls(t *testing.T) {
	sc := newScenario(t)

	want, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	const goroutines = 8
	const iterations = 25

	failures := make(chan string, goroutines*iterations)

	var group sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		group.Add(1)

		go func() {
			defer group.Done()

			for j := 0; j < iterations; j++ {
				result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
				if err != nil {
					failures <- err.Error()
					return
				}

				if result.ID != want.ID {
					failures <- "Validate() returned a wrong identifier"
					return
				}

				if result.SnapshotHeight != want.SnapshotHeight {
					failures <- "Validate() returned a wrong height"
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

func TestEveryErrorIsRecognizedByErrorsIs(t *testing.T) {
	sc := newScenario(t)

	otherChain := signTransaction(t, sc.key, baseTransaction("pqchain-testnet"))

	wrongNonce := baseTransaction(testChainID)
	wrongNonce.Nonce = 6

	nonceSigned := signTransaction(t, sc.key, wrongNonce)

	lowFee := baseTransaction(testChainID)
	lowFee.Fee = 1

	lowFeeSigned := signTransaction(t, sc.key, lowFee)

	overflow := baseTransaction(testChainID)
	overflow.Amount = ^uint64(0)
	overflow.Fee = 10

	overflowSigned := signTransaction(t, sc.key, overflow)

	expired := baseTransaction(testChainID)
	expired.ExpirationHeight = 1

	expiredSigned := signTransaction(t, sc.key, expired)

	emptySnapshot := newMemorySnapshot(100, nil)

	poorSnapshot := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: 1, Nonce: 7},
	})

	brokenSnapshot := newMemorySnapshot(100, nil)
	brokenSnapshot.setReadError(errSnapshotRead)

	broken := signTransaction(t, sc.key, baseTransaction(testChainID))
	for i := range broken.Signature {
		broken.Signature[i] = 0x01
	}

	cases := []struct {
		name   string
		tx     *transaction.SignedTransaction
		snap   state.Snapshot
		target error
	}{
		{
			name:   "nil transaction",
			tx:     nil,
			snap:   sc.snapshot,
			target: transaction.ErrNilTransaction,
		},
		{
			name:   "nil snapshot",
			tx:     &sc.signed,
			snap:   nil,
			target: ErrNilSnapshot,
		},
		{
			name:   "wrong signature",
			tx:     &broken,
			snap:   sc.snapshot,
			target: transaction.ErrInvalidSignature,
		},
		{
			name:   "chain identifier",
			tx:     &otherChain,
			snap:   sc.snapshot,
			target: txvalidation.ErrChainIDMismatch,
		},
		{
			name:   "expired",
			tx:     &expiredSigned,
			snap:   sc.snapshot,
			target: ErrExpiredTransaction,
		},
		{
			name:   "missing account",
			tx:     &sc.signed,
			snap:   emptySnapshot,
			target: ErrSenderAccountNotFound,
		},
		{
			name:   "snapshot read",
			tx:     &sc.signed,
			snap:   brokenSnapshot,
			target: ErrSnapshotRead,
		},
		{
			name:   "nonce",
			tx:     &nonceSigned,
			snap:   sc.snapshot,
			target: ErrNonceMismatch,
		},
		{
			name:   "fee",
			tx:     &lowFeeSigned,
			snap:   sc.snapshot,
			target: ErrFeeBelowMinimum,
		},
		{
			name:   "overflow",
			tx:     &overflowSigned,
			snap:   sc.snapshot,
			target: ErrAmountFeeOverflow,
		},
		{
			name:   "balance",
			tx:     &sc.signed,
			snap:   poorSnapshot,
			target: ErrInsufficientBalance,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := sc.validator.Validate(testCase.tx, testCase.snap)
			if err == nil {
				t.Fatal("Validate() accepted an invalid transaction")
			}

			if !errors.Is(err, testCase.target) {
				t.Fatalf("Validate() error = %v, want %v", err, testCase.target)
			}
		})
	}
}

func TestValidateKeepsTheSnapshotReadErrorChain(t *testing.T) {
	sc := newScenario(t)

	sc.snapshot.setReadError(errSnapshotRead)

	_, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err == nil {
		t.Fatal("Validate() accepted a snapshot that cannot be read")
	}

	if !errors.Is(err, ErrSnapshotRead) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrSnapshotRead)
	}

	if !errors.Is(err, errSnapshotRead) {
		t.Fatalf("Validate() error = %v, want %v", err, errSnapshotRead)
	}
}

func TestValidateIsNotAnExecution(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result.ID == (transaction.TransactionID{}) {
		t.Fatal("the identifier of the transaction is the zero identifier")
	}

	// The transaction is not executed. The account of the sender still
	// holds the same balance and the same nonce.
	account, exists, err := sc.snapshot.Account(sc.address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account of the sender is missing")
	}

	if account.Balance != 1_000_000 {
		t.Fatalf("the balance = %d, want 1000000", account.Balance)
	}

	if account.Nonce != 7 {
		t.Fatalf("the nonce = %d, want 7", account.Nonce)
	}
}

func TestValidateDoesNotChangeTheAccountState(t *testing.T) {
	sc := newScenario(t)

	before, exists, err := sc.snapshot.Account(sc.address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account of the sender is missing")
	}

	if _, err := sc.validator.Validate(&sc.signed, sc.snapshot); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	after, exists, err := sc.snapshot.Account(sc.address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account of the sender is missing")
	}

	if after != before {
		t.Fatalf("the account holds the state %+v, want %+v", after, before)
	}
}

func TestValidateAtHeightRejectsATransactionExpiringBeforeTheValidationHeight(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 100

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 101)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted an expired transaction")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrExpiredTransaction) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, ErrExpiredTransaction)
	}
}

func TestValidateAtHeightAcceptsATransactionExpiringAtTheValidationHeight(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 101

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 101)
	if err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	if result == nil {
		t.Fatal("ValidateAtHeight() returned a nil result")
	}
}

func TestValidateAtHeightAcceptsATransactionExpiringAfterTheValidationHeight(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 102

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 101)
	if err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	if result == nil {
		t.Fatal("ValidateAtHeight() returned a nil result")
	}
}

func TestValidateAtHeightAcceptsATransactionAtTheZeroValidationHeight(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 0)
	if err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	if result == nil {
		t.Fatal("ValidateAtHeight() returned a nil result")
	}
}

func TestValidateAtHeightRejectsAZeroExpirationHeightBeforeTheExpirationCheck(t *testing.T) {
	sc := newScenario(t)

	// A transaction without an expiration height is not a valid
	// transaction. The static validation rejects it, it never reaches
	// the expiration check, at the height zero and at every other
	// height.
	invalid := sc.signed
	invalid.Transaction.ExpirationHeight = 0

	result, err := sc.validator.ValidateAtHeight(&invalid, sc.snapshot, 0)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a transaction without an expiration height")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() result = %v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrInvalidExpiration) {
		t.Fatalf(
			"ValidateAtHeight() error = %v, want %v",
			err,
			transaction.ErrInvalidExpiration,
		)
	}

	if errors.Is(err, ErrExpiredTransaction) {
		t.Fatalf(
			"ValidateAtHeight() error = %v, want not %v",
			err,
			ErrExpiredTransaction,
		)
	}

	heightCalls, accountCalls := sc.snapshot.calls()
	if heightCalls != 0 {
		t.Fatalf("the height was read %d times, want 0", heightCalls)
	}

	if accountCalls != 0 {
		t.Fatalf("the accounts were read %d times, want 0", accountCalls)
	}
}
func TestValidateAtHeightAcceptsTheGreatestValidationHeight(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = math.MaxUint64

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, math.MaxUint64)
	if err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	if result == nil {
		t.Fatal("ValidateAtHeight() returned a nil result")
	}
}

func TestValidateAtHeightUsesTheValidationHeightAndNotTheSnapshotHeight(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 500

	signed := signTransaction(t, sc.key, tx)

	// The height of the snapshot is 100, the transaction is not expired at
	// that height.
	if _, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 100); err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	// The transaction is expired at the validation height, even though the
	// height of the snapshot is lower.
	result, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 501)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted an expired transaction")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrExpiredTransaction) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, ErrExpiredTransaction)
	}
}

func TestValidateAtHeightReturnsTheHeightOfTheSnapshot(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 101)
	if err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	if result.SnapshotHeight != 100 {
		t.Fatalf("the height = %d, want 100", result.SnapshotHeight)
	}
}

func TestValidateAtHeightMatchesValidateAtTheHeightOfTheSnapshot(t *testing.T) {
	sc := newScenario(t)

	want, err := sc.validator.Validate(&sc.signed, sc.snapshot)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	got, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 100)
	if err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	if got.ID != want.ID {
		t.Fatalf(
			"the identifier = %x, want %x",
			got.ID,
			want.ID,
		)
	}

	if got.SnapshotHeight != want.SnapshotHeight {
		t.Fatalf(
			"the height = %d, want %d",
			got.SnapshotHeight,
			want.SnapshotHeight,
		)
	}
}

func TestValidateStillUsesTheHeightOfTheSnapshot(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 99

	signed := signTransaction(t, sc.key, tx)

	// The height of the snapshot is 100, the transaction is expired.
	if _, err := sc.validator.Validate(&signed, sc.snapshot); !errors.Is(
		err,
		ErrExpiredTransaction,
	) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrExpiredTransaction)
	}

	// The transaction is not expired at the validation height.
	if _, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 98); err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}
}

func TestValidateAtHeightKeepsTheStaticErrorChain(t *testing.T) {
	sc := newScenario(t)

	broken := signTransaction(t, sc.key, baseTransaction(testChainID))
	for i := range broken.Signature {
		broken.Signature[i] = 0x01
	}

	_, err := sc.validator.ValidateAtHeight(&broken, sc.snapshot, 100)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a transaction with a wrong signature")
	}

	if !errors.Is(err, transaction.ErrInvalidSignature) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, transaction.ErrInvalidSignature)
	}
}

func TestValidateAtHeightKeepsTheSnapshotReadErrorChain(t *testing.T) {
	sc := newScenario(t)

	sc.snapshot.setReadError(errSnapshotRead)

	_, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 100)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a snapshot that cannot be read")
	}

	if !errors.Is(err, ErrSnapshotRead) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, ErrSnapshotRead)
	}

	if !errors.Is(err, errSnapshotRead) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, errSnapshotRead)
	}
}

func TestValidateAtHeightChecksTheStaticValidationBeforeTheState(t *testing.T) {
	sc := newScenario(t)

	broken := signTransaction(t, sc.key, baseTransaction(testChainID))
	for i := range broken.Signature {
		broken.Signature[i] = 0x01
	}

	if _, err := sc.validator.ValidateAtHeight(&broken, sc.snapshot, 100); err == nil {
		t.Fatal("ValidateAtHeight() accepted a transaction with a wrong signature")
	}

	heightCalls, accountCalls := sc.snapshot.calls()

	if heightCalls != 0 {
		t.Fatalf("the height was read %d times, want 0", heightCalls)
	}

	if accountCalls != 0 {
		t.Fatalf("the accounts were read %d times, want 0", accountCalls)
	}
}

func TestValidateAtHeightReadsTheHeightAndTheAccountOnce(t *testing.T) {
	sc := newScenario(t)

	if _, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 101); err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	heightCalls, accountCalls := sc.snapshot.calls()

	if heightCalls != 1 {
		t.Fatalf("the height was read %d times, want 1", heightCalls)
	}

	if accountCalls != 1 {
		t.Fatalf("the accounts were read %d times, want 1", accountCalls)
	}
}

func TestValidateAtHeightDoesNotReadTheAccountOfAnExpiredTransaction(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.ExpirationHeight = 100

	signed := signTransaction(t, sc.key, tx)

	if _, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 101); err == nil {
		t.Fatal("ValidateAtHeight() accepted an expired transaction")
	}

	heightCalls, accountCalls := sc.snapshot.calls()

	if heightCalls != 1 {
		t.Fatalf("the height was read %d times, want 1", heightCalls)
	}

	if accountCalls != 0 {
		t.Fatalf("the accounts were read %d times, want 0", accountCalls)
	}
}

func TestValidateAtHeightDoesNotModifyTheTransaction(t *testing.T) {
	sc := newScenario(t)

	before := sc.signed

	if _, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 101); err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	if !reflect.DeepEqual(sc.signed, before) {
		t.Fatalf(
			"ValidateAtHeight() changed the transaction: %+v, want %+v",
			sc.signed,
			before,
		)
	}
}

func TestValidateAtHeightDoesNotModifyTheSnapshot(t *testing.T) {
	sc := newScenario(t)

	before := sc.snapshot.accountsCopy()

	if _, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 101); err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	after := sc.snapshot.accountsCopy()

	if !reflect.DeepEqual(before, after) {
		t.Fatalf(
			"ValidateAtHeight() changed the snapshot: %+v, want %+v",
			after,
			before,
		)
	}
}

func TestValidateAtHeightDoesNotChangeTheAccountState(t *testing.T) {
	sc := newScenario(t)

	before, exists, err := sc.snapshot.Account(sc.address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account of the sender is missing")
	}

	if _, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 101); err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	after, exists, err := sc.snapshot.Account(sc.address)
	if err != nil {
		t.Fatalf("Account() error = %v", err)
	}

	if !exists {
		t.Fatal("the account of the sender is missing")
	}

	if after != before {
		t.Fatalf("the account holds the state %+v, want %+v", after, before)
	}
}

func TestValidateAtHeightRejectsANilValidator(t *testing.T) {
	sc := newScenario(t)

	var validator *Validator

	result, err := validator.ValidateAtHeight(&sc.signed, sc.snapshot, 100)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a nil validator")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrNilValidator) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, ErrNilValidator)
	}
}

func TestValidateAtHeightRejectsANilTransaction(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.ValidateAtHeight(nil, sc.snapshot, 100)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a nil transaction")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrNilTransaction) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, transaction.ErrNilTransaction)
	}
}

func TestValidateAtHeightRejectsANilSnapshot(t *testing.T) {
	sc := newScenario(t)

	result, err := sc.validator.ValidateAtHeight(&sc.signed, nil, 100)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a nil snapshot")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrNilSnapshot) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, ErrNilSnapshot)
	}
}

func TestValidateAtHeightRejectsAWrongNonce(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Nonce = 6

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 100)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a transaction with a wrong nonce")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, ErrNonceMismatch)
	}
}

func TestValidateAtHeightRejectsAFeeBelowTheMinimum(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Fee = 1

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 100)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a transaction with a low fee")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrFeeBelowMinimum) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, ErrFeeBelowMinimum)
	}
}

func TestValidateAtHeightRejectsAnAmountFeeOverflow(t *testing.T) {
	sc := newScenario(t)

	tx := baseTransaction(testChainID)
	tx.Amount = ^uint64(0)
	tx.Fee = 10

	signed := signTransaction(t, sc.key, tx)

	result, err := sc.validator.ValidateAtHeight(&signed, sc.snapshot, 100)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a transaction that overflows")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrAmountFeeOverflow) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, ErrAmountFeeOverflow)
	}
}

func TestValidateAtHeightRejectsAnInsufficientBalance(t *testing.T) {
	sc := newScenario(t)

	poor := newMemorySnapshot(100, map[transaction.Address]state.AccountState{
		sc.address: {Balance: 1, Nonce: 7},
	})

	result, err := sc.validator.ValidateAtHeight(&sc.signed, poor, 100)
	if err == nil {
		t.Fatal("ValidateAtHeight() accepted a transaction with a low balance")
	}

	if result != nil {
		t.Fatalf("ValidateAtHeight() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("ValidateAtHeight() error = %v, want %v", err, ErrInsufficientBalance)
	}
}

func TestValidateAtHeightSupportsConcurrentCalls(t *testing.T) {
	sc := newScenario(t)

	want, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 101)
	if err != nil {
		t.Fatalf("ValidateAtHeight() error = %v", err)
	}

	const goroutines = 8
	const iterations = 25

	failures := make(chan string, goroutines*iterations)

	var group sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		group.Add(1)

		go func() {
			defer group.Done()

			for j := 0; j < iterations; j++ {
				result, err := sc.validator.ValidateAtHeight(&sc.signed, sc.snapshot, 101)
				if err != nil {
					failures <- err.Error()
					return
				}

				if result.ID != want.ID {
					failures <- "ValidateAtHeight() returned a wrong identifier"
					return
				}

				if result.SnapshotHeight != want.SnapshotHeight {
					failures <- "ValidateAtHeight() returned a wrong height"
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
