package txvalidation

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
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

// testTransaction returns a valid transaction of the given chain.
func testTransaction(chainID string) transaction.Transaction {
	tx := transaction.Transaction{
		Version:          transaction.TxFormatVersion,
		ChainID:          chainID,
		Nonce:            7,
		Amount:           1000,
		Fee:              10,
		ExpirationHeight: 500,
	}

	for i := range tx.Sender {
		tx.Sender[i] = byte(i + 1)
	}

	for i := range tx.Recipient {
		tx.Recipient[i] = byte(0x40 + i + 1)
	}

	return tx
}

// signedTestTransaction returns a transaction of the given chain that is
// signed by the given key in the transaction domain.
func signedTestTransaction(
	t *testing.T,
	key *mldsa.PrivateKey,
	chainID string,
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

	tx := testTransaction(chainID)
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

// testValidator returns a validator that accepts the test chain.
func testValidator(t *testing.T) *Validator {
	t.Helper()

	validator, err := NewValidator(Config{ChainID: testChainID})
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	return validator
}

func TestNewValidatorAcceptsValidChainIDs(t *testing.T) {
	chainIDs := []string{
		"a",
		"z",
		"0",
		"9",
		"pqchain-mainnet",
		"pqchain_test",
		"pqchain.test",
		"pqchain-mainnet-1",
		"a0",
		strings.Repeat("a", 64),
	}

	for _, chainID := range chainIDs {
		t.Run(chainID, func(t *testing.T) {
			validator, err := NewValidator(Config{ChainID: chainID})
			if err != nil {
				t.Fatalf("NewValidator() error = %v", err)
			}

			if validator == nil {
				t.Fatal("NewValidator() returned a nil validator")
			}

			if validator.chainID != chainID {
				t.Fatalf("the chain ID = %q, want %q", validator.chainID, chainID)
			}
		})
	}
}

func TestNewValidatorRejectsInvalidChainIDs(t *testing.T) {
	chainIDs := map[string]string{
		"empty":             "",
		"too long":          strings.Repeat("a", 65),
		"far too long":      strings.Repeat("a", 1024),
		"leading dash":      "-pqchain",
		"leading dot":       ".pqchain",
		"leading under":     "_pqchain",
		"uppercase":         "PQChain-Mainnet",
		"mixed case":        "pqChain",
		"space":             "pqchain mainnet",
		"tab":               "pqchain\tmainnet",
		"newline":           "pqchain\n",
		"slash":             "pqchain/mainnet",
		"at sign":           "pqchain@mainnet",
		"non ascii":         "pqchain-maiñnet",
		"emoji":             "pqchain-😀",
		"nul character":     "pqchain\x00",
		"plus sign":         "pqchain+mainnet",
		"colon":             "pqchain:mainnet",
		"percent":           "pqchain%mainnet",
		"bracket":           "pqchain[mainnet]",
		"only a dash":       "-",
		"only a dot":        ".",
		"only a underscore": "_",
	}

	for name, chainID := range chainIDs {
		t.Run(name, func(t *testing.T) {
			validator, err := NewValidator(Config{ChainID: chainID})
			if err == nil {
				t.Fatalf("NewValidator() accepted the chain ID %q", chainID)
			}

			if validator != nil {
				t.Fatalf("NewValidator() returned a validator for %q", chainID)
			}

			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("NewValidator() error = %v, want %v", err, ErrInvalidConfig)
			}
		})
	}
}

func TestNewValidatorKeepsTheConfigurationImmutable(t *testing.T) {
	config := Config{ChainID: testChainID}

	validator, err := NewValidator(config)
	if err != nil {
		t.Fatalf("NewValidator() error = %v", err)
	}

	config.ChainID = "pqchain-testnet"

	if validator.chainID != testChainID {
		t.Fatalf("the chain ID = %q, want %q", validator.chainID, testChainID)
	}

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	if _, err := validator.Validate(&signed); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	other := signedTestTransaction(t, testPrivateKey(t, 1), "pqchain-testnet")

	if _, err := validator.Validate(&other); err == nil {
		t.Fatal("Validate() accepted a transaction of another chain")
	}
}

func TestValidateRejectsANilValidator(t *testing.T) {
	var validator *Validator

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	result, err := validator.Validate(&signed)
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
	validator := testValidator(t)

	result, err := validator.Validate(nil)
	if err == nil {
		t.Fatal("Validate() accepted a nil transaction")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrNilTransaction) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrNilTransaction)
	}

	if errors.Is(err, ErrNilValidator) {
		t.Fatalf("Validate() error = %v, want no %v", err, ErrNilValidator)
	}
}

func TestValidateRejectsAnInvalidStructure(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*transaction.SignedTransaction)
		target error
	}{
		{
			name: "version",
			mutate: func(signed *transaction.SignedTransaction) {
				signed.Transaction.Version = 2
			},
			target: transaction.ErrInvalidVersion,
		},
		{
			name: "chain identifier",
			mutate: func(signed *transaction.SignedTransaction) {
				signed.Transaction.ChainID = "PQChain"
			},
			target: transaction.ErrInvalidChainID,
		},
		{
			name: "sender",
			mutate: func(signed *transaction.SignedTransaction) {
				for i := range signed.Transaction.Sender {
					signed.Transaction.Sender[i] = 0
				}
			},
			target: transaction.ErrInvalidAddress,
		},
		{
			name: "recipient",
			mutate: func(signed *transaction.SignedTransaction) {
				for i := range signed.Transaction.Recipient {
					signed.Transaction.Recipient[i] = 0
				}
			},
			target: transaction.ErrInvalidAddress,
		},
		{
			name: "amount",
			mutate: func(signed *transaction.SignedTransaction) {
				signed.Transaction.Amount = 0
			},
			target: transaction.ErrInvalidAmount,
		},
		{
			name: "expiration",
			mutate: func(signed *transaction.SignedTransaction) {
				signed.Transaction.ExpirationHeight = 0
			},
			target: transaction.ErrInvalidExpiration,
		},
	}

	validator := testValidator(t)

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

			testCase.mutate(&signed)

			result, err := validator.Validate(&signed)
			if err == nil {
				t.Fatal("Validate() accepted an invalid transaction")
			}

			if result != nil {
				t.Fatalf("Validate() returned a result %+v, want nil", result)
			}

			if !errors.Is(err, testCase.target) {
				t.Fatalf("Validate() error = %v, want %v", err, testCase.target)
			}
		})
	}
}

func TestValidateRejectsAnInvalidPublicKey(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	for i := range signed.PublicKey {
		signed.PublicKey[i] = 0
	}

	validator := testValidator(t)

	result, err := validator.Validate(&signed)
	if err == nil {
		t.Fatal("Validate() accepted a zero public key")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrInvalidPublicKey) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrInvalidPublicKey)
	}
}

func TestValidateRejectsAnInvalidSignature(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	for i := range signed.Signature {
		signed.Signature[i] = 0
	}

	validator := testValidator(t)

	result, err := validator.Validate(&signed)
	if err == nil {
		t.Fatal("Validate() accepted a zero signature")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrInvalidSignature) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrInvalidSignature)
	}
}

func TestValidateRejectsAChainIDMismatch(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), "pqchain-testnet")

	result, err := validator.Validate(&signed)
	if err == nil {
		t.Fatal("Validate() accepted a transaction of another chain")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrChainIDMismatch) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrChainIDMismatch)
	}
}

func TestValidateChecksTheChainIDBeforeTheSignature(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), "pqchain-testnet")

	// The signature does not belong to the transaction any more. The chain
	// identifier must be reported first.
	for i := range signed.Signature {
		signed.Signature[i] = 0x01
	}

	result, err := validator.Validate(&signed)
	if err == nil {
		t.Fatal("Validate() accepted a transaction of another chain")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, ErrChainIDMismatch) {
		t.Fatalf("Validate() error = %v, want %v", err, ErrChainIDMismatch)
	}

	if errors.Is(err, transaction.ErrInvalidSignature) {
		t.Fatalf("Validate() error = %v, want no %v", err, transaction.ErrInvalidSignature)
	}
}

func TestValidateRejectsAWrongSignature(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	for i := range signed.Signature {
		signed.Signature[i] = 0x01
	}

	result, err := validator.Validate(&signed)
	if err == nil {
		t.Fatal("Validate() accepted a wrong signature")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrInvalidSignature) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrInvalidSignature)
	}

	if errors.Is(err, ErrChainIDMismatch) {
		t.Fatalf("Validate() error = %v, want no %v", err, ErrChainIDMismatch)
	}
}

func TestValidateReportsAnAddressMismatch(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	// The sender no longer matches the address of the public key.
	for i := range signed.Transaction.Sender {
		signed.Transaction.Sender[i] = 0x11
	}

	result, err := validator.Validate(&signed)
	if err == nil {
		t.Fatal("Validate() accepted a transaction with a wrong sender")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrPublicKeyAddressMismatch) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrPublicKeyAddressMismatch)
	}
}

func TestValidateAcceptsAValidTransaction(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	result, err := validator.Validate(&signed)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result == nil {
		t.Fatal("Validate() returned a nil result")
	}

	if result.ID == (transaction.TransactionID{}) {
		t.Fatal("Validate() returned the zero identifier")
	}
}

func TestValidateReturnsTheIdentifierOfTheTransaction(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	result, err := validator.Validate(&signed)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if result.ID != id {
		t.Fatalf("Validate() returned the identifier %x, want %x", result.ID, id)
	}
}

func TestValidateDoesNotModifyTheTransaction(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	before := signed

	if _, err := validator.Validate(&signed); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if !reflect.DeepEqual(signed, before) {
		t.Fatalf("Validate() changed the transaction: %+v, want %+v", signed, before)
	}
}

func TestValidateIsStable(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	first, err := validator.Validate(&signed)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	for i := 0; i < 3; i++ {
		result, err := validator.Validate(&signed)
		if err != nil {
			t.Fatalf("Validate() error = %v", err)
		}

		if result.ID != first.ID {
			t.Fatalf("Validate() returned the identifier %x, want %x", result.ID, first.ID)
		}
	}
}

func TestValidateReturnsDifferentIdentifiersForDifferentTransactions(t *testing.T) {
	validator := testValidator(t)

	first := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)
	second := signedTestTransaction(t, testPrivateKey(t, 2), testChainID)

	firstResult, err := validator.Validate(&first)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	secondResult, err := validator.Validate(&second)
	if err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	if firstResult.ID == secondResult.ID {
		t.Fatalf("Validate() returned the identifier %x for two transactions", firstResult.ID)
	}
}

func TestValidateSupportsConcurrentCalls(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)
	other := signedTestTransaction(t, testPrivateKey(t, 1), "pqchain-testnet")

	want, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	const goroutines = 8
	const iterations = 25

	failures := make(chan error, goroutines*iterations)

	var group sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		group.Add(1)

		go func() {
			defer group.Done()

			for j := 0; j < iterations; j++ {
				result, err := validator.Validate(&signed)
				if err != nil {
					failures <- fmt.Errorf("Validate() error = %w", err)
					return
				}

				if result.ID != want {
					failures <- fmt.Errorf(
						"Validate() returned the identifier %x, want %x",
						result.ID,
						want,
					)
					return
				}

				if _, err := validator.Validate(&other); !errors.Is(err, ErrChainIDMismatch) {
					failures <- fmt.Errorf(
						"Validate() error = %v, want %v",
						err,
						ErrChainIDMismatch,
					)
					return
				}
			}
		}()
	}

	group.Wait()
	close(failures)

	for err := range failures {
		t.Fatal(err)
	}

	if validator.chainID != testChainID {
		t.Fatalf("the chain ID = %q, want %q", validator.chainID, testChainID)
	}
}

func TestValidateRejectsAStructurallyValidTransactionWithABrokenSignature(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	for i := range signed.Signature {
		signed.Signature[i] = 0x01
	}

	if err := signed.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	result, err := validator.Validate(&signed)
	if err == nil {
		t.Fatal("Validate() accepted a transaction with a broken signature")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrInvalidSignature) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrInvalidSignature)
	}
}

func TestValidateDoesNotTreatAnIdentifierAsASignatureCheck(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), testChainID)

	for i := range signed.Signature {
		signed.Signature[i] = 0x01
	}

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if id == (transaction.TransactionID{}) {
		t.Fatal("the identifier of the transaction is the zero identifier")
	}

	result, err := validator.Validate(&signed)
	if err == nil {
		t.Fatal("Validate() accepted a transaction with a broken signature")
	}

	if !errors.Is(err, transaction.ErrInvalidSignature) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrInvalidSignature)
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}
}

func TestValidateChecksTheStructureBeforeTheChainID(t *testing.T) {
	validator := testValidator(t)

	signed := signedTestTransaction(t, testPrivateKey(t, 1), "pqchain-testnet")

	// The structure is broken and the chain identifier is wrong. The
	// structure must be reported first.
	signed.Transaction.Amount = 0

	result, err := validator.Validate(&signed)
	if err == nil {
		t.Fatal("Validate() accepted an invalid transaction")
	}

	if result != nil {
		t.Fatalf("Validate() returned a result %+v, want nil", result)
	}

	if !errors.Is(err, transaction.ErrInvalidAmount) {
		t.Fatalf("Validate() error = %v, want %v", err, transaction.ErrInvalidAmount)
	}

	if errors.Is(err, ErrChainIDMismatch) {
		t.Fatalf("Validate() error = %v, want no %v", err, ErrChainIDMismatch)
	}
}
