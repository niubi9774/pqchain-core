// Package txvalidation implements the validation of a transaction before a
// node accepts it.
//
// The package checks the structure of a signed transaction, the chain
// identifier of the transaction, the ML-DSA signature of its sender, and it
// returns the canonical identifier of a successfully validated transaction.
//
// The package performs no consensus check. A transaction that passes the
// validation is well formed and authentic, it is neither a valid transaction
// of a live chain nor an executable one. The package holds no account, no
// balance, and no nonce state.
package txvalidation

import (
	"errors"
	"fmt"

	"github.com/pqchain/pqchain/crypto/transaction"
)

// Config holds the configuration of a validator.
type Config struct {
	// ChainID is the chain identifier the validator accepts.
	ChainID string
}

// Result holds the outcome of a successful validation.
type Result struct {
	// ID is the canonical identifier of the validated transaction.
	ID transaction.TransactionID
}

// Validator validates the signed transactions of a single chain.
//
// The configuration of a validator never changes after its creation. A
// validator holds no mutable state, and it may be used by several
// goroutines at the same time.
type Validator struct {
	// chainID is the chain identifier the validator accepts. The field is
	// only written by NewValidator.
	chainID string
}

// NewValidator creates a validator for the given configuration.
//
// The chain identifier of the configuration must be well formed. It is 1 to
// 64 bytes long, it only holds the lowercase ASCII letters, the digits,
// the dots, the underscores, and the dashes, and it starts with a lowercase
// letter or a digit.
//
// The configuration is copied. The caller cannot change the validator
// afterwards.
func NewValidator(config Config) (*Validator, error) {
	if err := validateChainID(config.ChainID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	return &Validator{chainID: config.ChainID}, nil
}

// Validate checks a signed transaction before a node accepts it.
//
// The checks run in a fixed order. The structure of the transaction comes
// first, the chain identifier comes second, the ML-DSA signature of the
// sender comes third, and the canonical identifier of the transaction is
// computed last.
//
// The transaction is not modified. The method touches no account, no
// balance, and no nonce state. It never unlocks a key and it never reaches
// a wallet or a key manager.
//
// The method may be called by several goroutines at the same time.
func (v *Validator) Validate(
	tx *transaction.SignedTransaction,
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

	if err := tx.Validate(); err != nil {
		return nil, fmt.Errorf("txvalidation: %w", err)
	}

	if tx.Transaction.ChainID != v.chainID {
		return nil, fmt.Errorf(
			"%w: the transaction chain ID is %q, want %q",
			ErrChainIDMismatch,
			tx.Transaction.ChainID,
			v.chainID,
		)
	}

	if err := tx.Verify(); err != nil {
		return nil, fmt.Errorf("txvalidation: %w", err)
	}

	id, err := tx.ID()
	if err != nil {
		return nil, fmt.Errorf("txvalidation: %w", err)
	}

	return &Result{ID: id}, nil
}

// validateChainID checks the format of a chain identifier.
//
// The rules are the rules of the transaction protocol. The helper checks
// the format on its own, it never builds a transaction to do so.
func validateChainID(chainID string) error {
	if len(chainID) == 0 {
		return errors.New("the chain ID is empty")
	}

	if len(chainID) > transaction.MaxChainIDSize {
		return fmt.Errorf(
			"the chain ID is %d bytes long, at most %d are allowed",
			len(chainID),
			transaction.MaxChainIDSize,
		)
	}

	for i := 0; i < len(chainID); i++ {
		if !isChainIDCharacter(chainID[i]) {
			return fmt.Errorf(
				"the chain ID holds the invalid character %q",
				chainID[i],
			)
		}
	}

	if !isChainIDFirstCharacter(chainID[0]) {
		return fmt.Errorf(
			"the chain ID starts with the invalid character %q",
			chainID[0],
		)
	}

	return nil
}

// isChainIDCharacter reports whether c may appear in a chain identifier.
func isChainIDCharacter(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z':
		return true
	case c >= '0' && c <= '9':
		return true
	case c == '.' || c == '_' || c == '-':
		return true
	default:
		return false
	}
}

// isChainIDFirstCharacter reports whether c may start a chain identifier.
func isChainIDFirstCharacter(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z':
		return true
	case c >= '0' && c <= '9':
		return true
	default:
		return false
	}
}
