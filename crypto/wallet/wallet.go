package wallet

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pqchain/pqchain/crypto/account"
	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/keymanager"
	"github.com/pqchain/pqchain/crypto/keystore"
	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
)

const (
	FormatName        = "pqchain-wallet"
	FileFormatVersion = 1
	IDSize            = 16
	MaxFileSize       = 4096
)

// Metadata contains public wallet metadata only.
type Metadata struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	ID        string `json:"id"`
	CreatedAt string `json:"created_at"`
}

// Validate checks canonical wallet metadata.
func (m *Metadata) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil metadata", ErrInvalidWallet)
	}
	if m.Format != FormatName {
		return fmt.Errorf("%w: invalid format", ErrInvalidWallet)
	}
	if m.Version != FileFormatVersion {
		return fmt.Errorf("%w: %w", ErrInvalidWallet, ErrUnsupportedVersion)
	}
	if err := validateID(m.ID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidWallet, err)
	}
	if m.CreatedAt == "" {
		return fmt.Errorf("%w: missing creation time", ErrInvalidWallet)
	}

	t, err := time.Parse(time.RFC3339Nano, m.CreatedAt)
	if err != nil {
		return fmt.Errorf("%w: invalid creation time", ErrInvalidWallet)
	}
	if t.Location() != time.UTC || t.Format(time.RFC3339Nano) != m.CreatedAt {
		return fmt.Errorf("%w: non-canonical creation time", ErrInvalidWallet)
	}
	return nil
}

func validateID(id string) error {
	if len(id) != IDSize*2 {
		return ErrInvalidID
	}
	decoded, err := hex.DecodeString(id)
	if err != nil {
		return ErrInvalidID
	}
	if hex.EncodeToString(decoded) != id {
		return ErrInvalidID
	}
	return nil
}

// Wallet represents one opened wallet.
//
// A Wallet must not be copied after first use.
type Wallet struct {
	mu       sync.RWMutex
	manager  *Manager
	dir      string
	metadata Metadata
	accounts *account.Manager
	keys     *keymanager.Manager
	closed   bool
}

// ID returns the immutable wallet identifier.
func (w *Wallet) ID() string {
	if w == nil {
		return ""
	}
	return w.metadata.ID
}

// CreatedAt returns the canonical UTC creation timestamp.
func (w *Wallet) CreatedAt() string {
	if w == nil {
		return ""
	}
	return w.metadata.CreatedAt
}

// CreateAccount creates an account in this wallet.
func (w *Wallet) CreateAccount() (*account.Account, error) {
	if w == nil {
		return nil, ErrWalletClosed
	}
	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil {
		return nil, ErrWalletClosed
	}
	return w.accounts.Create()
}

// GetAccount retrieves an account by ID.
func (w *Wallet) GetAccount(id string) (*account.Account, error) {
	if w == nil {
		return nil, ErrWalletClosed
	}
	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil {
		return nil, ErrWalletClosed
	}
	return w.accounts.Get(id)
}

// ListAccounts returns accounts in deterministic ID order.
func (w *Wallet) ListAccounts() ([]*account.Account, error) {
	if w == nil {
		return nil, ErrWalletClosed
	}
	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil {
		return nil, ErrWalletClosed
	}
	return w.accounts.List()
}

// DeleteAccount deletes account metadata only.
//
// An account that still references a key cannot be deleted. The key
// references must be removed explicitly before the account is deleted. No key
// file is ever deleted and no key association is removed automatically.
func (w *Wallet) DeleteAccount(id string) error {
	if w == nil {
		return ErrWalletClosed
	}
	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil {
		return ErrWalletClosed
	}

	a, err := w.accounts.Get(id)
	if err != nil {
		return err
	}

	if a.Keys.Transaction != "" ||
		a.Keys.Contract != "" ||
		a.Keys.KeyRotation != "" {
		return fmt.Errorf("%w: account %s", ErrAccountHasKeys, id)
	}

	return w.accounts.Delete(id)
}

// CreateKey creates a key for an account and associates it with the account.
//
// The purpose must be the transaction, contract, or key rotation purpose.
// The consensus purpose and every unknown purpose are rejected. The account
// must exist and must not already have a key for the purpose.
//
// The new key remains locked. The caller must call UnlockKey before the key
// can be used for signing.
//
// A key file is never deleted: when the association fails after the key was
// created, the key file stays in the wallet and no account references it.
func (w *Wallet) CreateKey(
	accountID string,
	purpose keystore.Purpose,
	passphrase []byte,
) (string, error) {
	if w == nil {
		return "", ErrWalletClosed
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return "", ErrWalletClosed
	}

	// The purpose is checked before the account and before a key exists.
	refs := account.KeyReferences{}
	ref, err := purposeReference(&refs, purpose)
	if err != nil {
		return "", err
	}

	a, err := w.accounts.Get(accountID)
	if err != nil {
		return "", fmt.Errorf("wallet: read account: %w", err)
	}

	refs = a.Keys
	ref, err = purposeReference(&refs, purpose)
	if err != nil {
		return "", err
	}
	if *ref != "" {
		return "", fmt.Errorf("%w: account %s", ErrKeyAlreadyAssociated, accountID)
	}

	keyID, err := w.keys.Create(purpose, passphrase)
	if err != nil {
		return "", fmt.Errorf("wallet: create key: %w", err)
	}

	// The stored key must really have the requested purpose.
	created, err := w.keys.Purpose(keyID)
	if err != nil {
		return "", fmt.Errorf("wallet: verify key purpose: %w", err)
	}
	if created != purpose {
		return "", fmt.Errorf(
			"%w: stored %s, requested %s",
			ErrKeyPurposeMismatch,
			created,
			purpose,
		)
	}

	*ref = keyID

	if _, err := w.accounts.UpdateKeys(a.ID, refs); err != nil {
		return "", fmt.Errorf("wallet: associate key: %w", err)
	}

	return keyID, nil
}

// UnlockKey unlocks the key that an account associates with a purpose.
//
// The account must exist and must have a key for the purpose, and that key
// must have the requested purpose. The passphrase must be the one that was
// used to create the key.
func (w *Wallet) UnlockKey(
	accountID string,
	purpose keystore.Purpose,
	passphrase []byte,
) error {
	if w == nil {
		return ErrWalletClosed
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return ErrWalletClosed
	}

	keyID, err := w.associatedKeyID(accountID, purpose)
	if err != nil {
		return err
	}

	if err := w.keys.Unlock(keyID, passphrase); err != nil {
		return fmt.Errorf("wallet: unlock key: %w", err)
	}

	return nil
}

// LockKey locks the key that an account associates with a purpose.
//
// The encrypted key file is kept. Only the in-memory key is destroyed.
func (w *Wallet) LockKey(accountID string, purpose keystore.Purpose) error {
	if w == nil {
		return ErrWalletClosed
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return ErrWalletClosed
	}

	keyID, err := w.associatedKeyID(accountID, purpose)
	if err != nil {
		return err
	}

	if err := w.keys.Lock(keyID); err != nil {
		return fmt.Errorf("wallet: lock key: %w", err)
	}

	return nil
}

// SignTransaction signs message with the transaction key of an account.
//
// The account must exist and must reference a key for the transaction
// purpose. The stored key must really have the transaction purpose. The key
// must be unlocked: the wallet never unlocks a key itself and never asks for
// a passphrase.
//
// The signature always uses the transaction domain. The caller cannot select
// another domain.
//
// The account and the key file of the wallet are never modified.
func (w *Wallet) SignTransaction(
	accountID string,
	message []byte,
) ([]byte, error) {
	if w == nil {
		return nil, ErrWalletClosed
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return nil, ErrWalletClosed
	}

	keyID, err := w.associatedKeyID(accountID, keystore.PurposeTransaction)
	if err != nil {
		return nil, fmt.Errorf("wallet: resolve transaction key: %w", err)
	}

	signature, err := w.keys.Sign(keyID, message, domain.Transaction)
	if err != nil {
		return nil, fmt.Errorf("wallet: sign transaction: %w", err)
	}

	return signature, nil
}

// SignTransactionData signs a transaction with the transaction key of an
// account.
//
// The account must exist and must reference a key for the transaction
// purpose. The stored key must really have the transaction purpose. The key
// must be unlocked: the wallet never unlocks a key itself and never asks for
// a passphrase.
//
// The sender of the transaction must be the address that belongs to the
// account key. The address is derived from the public key of that key, and
// the check happens before the transaction is signed.
//
// The signature always uses the transaction domain. The signed transaction is
// verified before it is returned.
//
// The transaction, the account file, and the key file of the wallet are never
// modified.
func (w *Wallet) SignTransactionData(
	accountID string,
	tx *transaction.Transaction,
) (*transaction.SignedTransaction, error) {
	if w == nil {
		return nil, ErrWalletClosed
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return nil, ErrWalletClosed
	}

	if tx == nil {
		return nil, fmt.Errorf(
			"wallet: sign transaction data: %w",
			transaction.ErrNilTransaction,
		)
	}

	preimage, err := tx.SigningPreimage()
	if err != nil {
		return nil, fmt.Errorf("wallet: signing preimage: %w", err)
	}

	keyID, err := w.associatedKeyID(accountID, keystore.PurposeTransaction)
	if err != nil {
		return nil, fmt.Errorf("wallet: resolve transaction key: %w", err)
	}

	publicKey, err := w.keys.PublicKey(keyID)
	if err != nil {
		return nil, fmt.Errorf("wallet: read public key: %w", err)
	}

	address, err := transaction.AddressFromPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("wallet: derive sender address: %w", err)
	}

	if address != tx.Sender {
		return nil, fmt.Errorf(
			"%w: the sender of the transaction is not the address of the account key",
			ErrTransactionSenderMismatch,
		)
	}

	signature, err := w.keys.Sign(keyID, preimage, domain.Transaction)
	if err != nil {
		return nil, fmt.Errorf("wallet: sign transaction: %w", err)
	}

	signed := &transaction.SignedTransaction{Transaction: *tx}
	copy(signed.PublicKey[:], publicKey)
	copy(signed.Signature[:], signature)

	if err := signed.Verify(); err != nil {
		return nil, fmt.Errorf("wallet: verify signed transaction: %w", err)
	}

	return signed, nil
}

// IsKeyUnlocked reports whether the key that an account associates with a
// purpose is currently unlocked.
func (w *Wallet) IsKeyUnlocked(accountID string, purpose keystore.Purpose) (bool, error) {
	if w == nil {
		return false, ErrWalletClosed
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return false, ErrWalletClosed
	}

	keyID, err := w.associatedKeyID(accountID, purpose)
	if err != nil {
		return false, err
	}

	unlocked, err := w.keys.IsUnlocked(keyID)
	if err != nil {
		return false, fmt.Errorf("wallet: read key state: %w", err)
	}

	return unlocked, nil
}

// KeyParameterSet returns the parameter set identity of the key that an
// account associates with a purpose.
//
// The account must exist and must reference a key for the purpose, and the
// stored key must have the requested purpose. Only the transaction, contract,
// and key rotation purposes can be associated with an account.
//
// The identity names the algorithm of the key. It is not an authorisation: a
// caller that acts on the identity must still ask the protocol whether the
// parameter set is allowed.
//
// The identity of an unlocked key is read from the private key material that
// the key holds, so it is the identity of the key material itself. A locked
// key holds no decrypted key material, so the identity is then the algorithm
// declaration of the keystore file of the key. The result is therefore the
// declaration of the file and not an identity that was measured from
// decrypted key material when the key is locked.
//
// The function never decrypts a keystore file, it never unlocks a key, and it
// never exports key material. The account, the key file of the wallet, and the
// lock state of the key are never modified.
//
// The method may be called by several goroutines at the same time.
func (w *Wallet) KeyParameterSet(
	accountID string,
	purpose keystore.Purpose,
) (mldsa.ParameterSet, error) {
	if w == nil {
		return mldsa.ParameterSetUnknown, ErrWalletClosed
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return mldsa.ParameterSetUnknown, ErrWalletClosed
	}

	// The account, the purpose, and the association are resolved with the
	// mechanism of the wallet. The key manager is the only source of the
	// identity of a key.
	keyID, err := w.associatedKeyID(accountID, purpose)
	if err != nil {
		return mldsa.ParameterSetUnknown, err
	}

	parameterSet, err := w.keys.ParameterSet(keyID)
	if err != nil {
		return mldsa.ParameterSetUnknown, fmt.Errorf(
			"wallet: read key parameter set: %w",
			err,
		)
	}

	// The key manager never reports an unregistered parameter set without an
	// error. The check keeps the wallet fail closed if that ever changes.
	if !parameterSet.Valid() {
		return mldsa.ParameterSetUnknown, fmt.Errorf(
			"%w: the key %s reports no parameter set",
			mldsa.ErrUnknownParameterSet,
			keyID,
		)
	}

	return parameterSet, nil
}

// BackupKey copies the encrypted key file of an account key into backupDir.
//
// The account must exist and must reference a key for the purpose. The
// purpose of the stored key must match the requested purpose. Only the
// transaction, contract, and key rotation purposes are supported.
//
// The backup is a copy of the encrypted keystore file. The private key is
// never decrypted, no passphrase is requested, the lock state of the key
// does not change, and neither the account nor the key file of the wallet
// is modified.
//
// The backup directory must exist, must be an ordinary directory, and must
// have the permissions 0700. An existing backup file is never overwritten.
func (w *Wallet) BackupKey(
	accountID string,
	purpose keystore.Purpose,
	backupDir string,
) error {
	if w == nil {
		return ErrWalletClosed
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return ErrWalletClosed
	}

	// Only the supported purposes can be associated with an account.
	var supported account.KeyReferences
	if _, err := purposeReference(&supported, purpose); err != nil {
		return err
	}

	keyID, err := w.associatedKeyID(accountID, purpose)
	if err != nil {
		return err
	}

	if err := w.keys.Backup(keyID, backupDir); err != nil {
		return fmt.Errorf("wallet: backup key: %w", err)
	}

	return nil
}

// RestoreKey restores a backed up key file and associates it with an account.
//
// The purpose must be the transaction, contract, or key rotation purpose.
// The account must exist and must not reference a key for the purpose yet.
// The restored key must not be referenced by any other account of the
// wallet.
//
// The backup file is validated before the key file of the wallet is written:
// the identifier, the purpose, and the file format must match. The restored
// key stays locked and no passphrase is requested.
//
// The account reference is written after the key file has been restored. When
// the key file was restored but the account reference could not be written,
// the restored key file is kept: the wallet then holds a key file that no
// account references, which AuditKeys reports.
func (w *Wallet) RestoreKey(
	accountID string,
	purpose keystore.Purpose,
	backupDir string,
	keyID string,
) error {
	if w == nil {
		return ErrWalletClosed
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return ErrWalletClosed
	}

	// Only the supported purposes can be associated with an account.
	var supported account.KeyReferences
	if _, err := purposeReference(&supported, purpose); err != nil {
		return err
	}

	a, err := w.accounts.Get(accountID)
	if err != nil {
		return fmt.Errorf("wallet: read account: %w", err)
	}

	updated := a.Keys
	ref, err := purposeReference(&updated, purpose)
	if err != nil {
		return err
	}

	// The account slot of the purpose must still be free.
	if *ref != "" {
		return fmt.Errorf("%w: account %s", ErrKeyAlreadyAssociated, accountID)
	}

	// The key must not be referenced by any account of the wallet.
	accounts, err := w.accounts.List()
	if err != nil {
		return fmt.Errorf("wallet: list accounts: %w", err)
	}

	for _, other := range accounts {
		for _, otherRef := range accountKeyReferences(other) {
			if otherRef == "" || otherRef != keyID {
				continue
			}

			return fmt.Errorf(
				"%w: key %s is referenced by account %s",
				ErrKeyAlreadyAssociated,
				keyID,
				other.ID,
			)
		}
	}

	if err := w.keys.Restore(backupDir, keyID, purpose); err != nil {
		return fmt.Errorf("wallet: restore key: %w", err)
	}

	*ref = keyID

	if _, err := w.accounts.UpdateKeys(a.ID, updated); err != nil {
		return fmt.Errorf("wallet: associate restored key: %w", err)
	}

	return nil
}

// accountKeyReferences returns the three key references of an account.
func accountKeyReferences(a *account.Account) [3]string {
	return [3]string{
		a.Keys.Transaction,
		a.Keys.Contract,
		a.Keys.KeyRotation,
	}
}

// associatedKeyID returns the key identifier that an account associates with
// a purpose.
//
// The caller must hold w.mu.
func (w *Wallet) associatedKeyID(accountID string, purpose keystore.Purpose) (string, error) {
	a, err := w.accounts.Get(accountID)
	if err != nil {
		return "", fmt.Errorf("wallet: read account: %w", err)
	}

	refs := a.Keys
	ref, err := purposeReference(&refs, purpose)
	if err != nil {
		return "", err
	}

	keyID := *ref
	if keyID == "" {
		return "", fmt.Errorf("%w: account %s", ErrKeyNotAssociated, accountID)
	}

	// The stored key must have the purpose that the account claims.
	stored, err := w.keys.Purpose(keyID)
	if err != nil {
		return "", fmt.Errorf("wallet: read key purpose: %w", err)
	}
	if stored != purpose {
		return "", fmt.Errorf(
			"%w: account %s associates a %s key with %s",
			ErrKeyPurposeMismatch,
			accountID,
			stored,
			purpose,
		)
	}

	return keyID, nil
}

// purposeReference returns a pointer to the account key reference slot of a
// keystore purpose.
//
// Only the transaction, contract, and key rotation purposes can be
// associated with an account. The consensus purpose and every unknown
// purpose are rejected.
func purposeReference(refs *account.KeyReferences, purpose keystore.Purpose) (*string, error) {
	switch purpose {
	case keystore.PurposeTransaction:
		return &refs.Transaction, nil
	case keystore.PurposeContract:
		return &refs.Contract, nil
	case keystore.PurposeKeyRotation:
		return &refs.KeyRotation, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedKeyPurpose, purpose)
	}
}

// KeyAssociation links a key to the account and purpose that reference it.
type KeyAssociation struct {
	AccountID string           `json:"account_id"`
	Purpose   keystore.Purpose `json:"purpose"`
}

// KeyAuditEntry describes one verified key file of a wallet.
type KeyAuditEntry struct {
	ID           string           `json:"id"`
	Purpose      keystore.Purpose `json:"purpose"`
	Associations []KeyAssociation `json:"associations"`
}

// KeyAuditIssue describes one problem that a key audit found.
type KeyAuditIssue struct {
	Code      string           `json:"code"`
	KeyID     string           `json:"key_id"`
	AccountID string           `json:"account_id"`
	Purpose   keystore.Purpose `json:"purpose"`
	Detail    string           `json:"detail"`
}

// KeyAuditReport is the result of a read-only key audit.
//
// It never contains private key material, seeds, passphrases, or ciphertext.
type KeyAuditReport struct {
	WalletID string          `json:"wallet_id"`
	Keys     []KeyAuditEntry `json:"keys"`
	Issues   []KeyAuditIssue `json:"issues"`
}

// Issue codes reported by AuditKeys.
const (
	auditCodeInvalidKeyFilename   = "invalid_key_filename"
	auditCodeUnknownKeyEntry      = "unknown_key_entry"
	auditCodeUnsafeKeySymlink     = "unsafe_key_symlink"
	auditCodeUnsafeKeyType        = "unsafe_key_type"
	auditCodeUnsafeKeyPermissions = "unsafe_key_permissions"
	auditCodeInvalidKeyFile       = "invalid_key_file"
	auditCodeMissingKeyFile       = "missing_key_file"
	auditCodePurposeMismatch      = "purpose_mismatch"
	auditCodeUnassociatedKey      = "unassociated_key"
	auditCodeDuplicateAssociation = "duplicate_association"
)

// AuditKeys inspects the key references of every account of this wallet and
// the key files in the wallet key directory.
//
// The audit is read-only. It never creates, unlocks, locks, deletes, or moves
// a key, it never changes an account key reference, and it never asks for a
// passphrase. Keys that cannot be verified are reported as issues and are
// never listed as valid keys.
//
// Verifying a key file checks its structure, its stored identifier, and its
// purpose. The file is not decrypted, so the report does not prove that a key
// can be recovered with its passphrase.
//
// The report is sorted deterministically: keys by identifier, the
// associations of a key by account and purpose, and issues by code, key
// identifier, account, and purpose.
func (w *Wallet) AuditKeys() (*KeyAuditReport, error) {
	if w == nil {
		return nil, ErrWalletClosed
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.accounts == nil || w.keys == nil {
		return nil, ErrWalletClosed
	}

	report := &KeyAuditReport{
		WalletID: w.metadata.ID,
		Keys:     []KeyAuditEntry{},
		Issues:   []KeyAuditIssue{},
	}

	// The key references of every account.
	accounts, err := w.accounts.List()
	if err != nil {
		return nil, fmt.Errorf("wallet: audit accounts: %w", err)
	}

	// referenced maps a key identifier to the associations that use it.
	referenced := make(map[string][]KeyAssociation)

	for _, a := range accounts {
		slots := []struct {
			purpose keystore.Purpose
			keyID   string
		}{
			{keystore.PurposeTransaction, a.Keys.Transaction},
			{keystore.PurposeContract, a.Keys.Contract},
			{keystore.PurposeKeyRotation, a.Keys.KeyRotation},
		}

		for _, slot := range slots {
			if slot.keyID == "" {
				continue
			}

			existing := referenced[slot.keyID]
			if len(existing) > 0 {
				report.Issues = append(report.Issues, KeyAuditIssue{
					Code:      auditCodeDuplicateAssociation,
					KeyID:     slot.keyID,
					AccountID: a.ID,
					Purpose:   slot.purpose,
					Detail: fmt.Sprintf(
						"the key is already referenced by account %s for purpose %s",
						existing[0].AccountID,
						existing[0].Purpose,
					),
				})
			}

			referenced[slot.keyID] = append(existing, KeyAssociation{
				AccountID: a.ID,
				Purpose:   slot.purpose,
			})
		}
	}

	// The key files of the wallet key directory.
	keysDir := filepath.Join(w.dir, "keys")
	if err := inspectDirectory(keysDir); err != nil {
		return nil, fmt.Errorf("wallet: audit keys directory: %w", err)
	}

	entries, err := os.ReadDir(keysDir)
	if err != nil {
		return nil, fmt.Errorf("wallet: audit read keys directory: %w", err)
	}

	// present holds the key identifiers whose file exists, verified or not.
	present := make(map[string]bool)
	// verified holds the purpose of every verified key file.
	verified := make(map[string]keystore.Purpose)

	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(keysDir, name)

		if !strings.HasSuffix(name, ".pqk") {
			report.Issues = append(report.Issues, KeyAuditIssue{
				Code:   auditCodeUnknownKeyEntry,
				KeyID:  name,
				Detail: "the key directory contains an entry that is not a key file",
			})
			continue
		}

		keyID := strings.TrimSuffix(name, ".pqk")
		if err := validateID(keyID); err != nil {
			report.Issues = append(report.Issues, KeyAuditIssue{
				Code:   auditCodeInvalidKeyFilename,
				KeyID:  name,
				Detail: "the key file name is not a lowercase hexadecimal key identifier",
			})
			continue
		}

		present[keyID] = true

		info, err := os.Lstat(path)
		if err != nil {
			report.Issues = append(report.Issues, KeyAuditIssue{
				Code:   auditCodeInvalidKeyFile,
				KeyID:  keyID,
				Detail: fmt.Sprintf("the key file cannot be inspected: %v", err),
			})
			continue
		}

		if info.Mode()&os.ModeSymlink != 0 {
			report.Issues = append(report.Issues, KeyAuditIssue{
				Code:   auditCodeUnsafeKeySymlink,
				KeyID:  keyID,
				Detail: "the key file is a symbolic link",
			})
			continue
		}

		if !info.Mode().IsRegular() {
			report.Issues = append(report.Issues, KeyAuditIssue{
				Code:   auditCodeUnsafeKeyType,
				KeyID:  keyID,
				Detail: "the key file is not a regular file",
			})
			continue
		}

		if info.Mode().Perm()&0077 != 0 {
			report.Issues = append(report.Issues, KeyAuditIssue{
				Code:  auditCodeUnsafeKeyPermissions,
				KeyID: keyID,
				Detail: fmt.Sprintf(
					"the key file permissions are %04o",
					info.Mode().Perm(),
				),
			})
			continue
		}

		// The key manager and the keystore verify the file structure, the
		// stored identifier, and the purpose. The file is not decrypted.
		purpose, err := w.keys.Purpose(keyID)
		if err != nil {
			report.Issues = append(report.Issues, KeyAuditIssue{
				Code:   auditCodeInvalidKeyFile,
				KeyID:  keyID,
				Detail: fmt.Sprintf("the key file is not a valid keystore: %v", err),
			})
			continue
		}

		verified[keyID] = purpose
	}

	// The referenced keys that are missing or that have another purpose.
	for keyID, associations := range referenced {
		if !present[keyID] {
			for _, association := range associations {
				report.Issues = append(report.Issues, KeyAuditIssue{
					Code:      auditCodeMissingKeyFile,
					KeyID:     keyID,
					AccountID: association.AccountID,
					Purpose:   association.Purpose,
					Detail:    "the referenced key file does not exist",
				})
			}
			continue
		}

		actual, ok := verified[keyID]
		if !ok {
			// The file exists but did not verify. The file issue has
			// already been reported.
			continue
		}

		for _, association := range associations {
			if association.Purpose == actual {
				continue
			}

			report.Issues = append(report.Issues, KeyAuditIssue{
				Code:      auditCodePurposeMismatch,
				KeyID:     keyID,
				AccountID: association.AccountID,
				Purpose:   association.Purpose,
				Detail: fmt.Sprintf(
					"the account declares purpose %s but the key file has purpose %s",
					association.Purpose,
					actual,
				),
			})
		}
	}

	// The verified keys that no account references.
	for keyID, purpose := range verified {
		if len(referenced[keyID]) > 0 {
			continue
		}

		report.Issues = append(report.Issues, KeyAuditIssue{
			Code:    auditCodeUnassociatedKey,
			KeyID:   keyID,
			Purpose: purpose,
			Detail:  "the key file is not referenced by any account",
		})
	}

	for keyID, purpose := range verified {
		associations := referenced[keyID]
		if associations == nil {
			associations = []KeyAssociation{}
		}

		sort.SliceStable(associations, func(i, j int) bool {
			if associations[i].AccountID != associations[j].AccountID {
				return associations[i].AccountID < associations[j].AccountID
			}
			return associations[i].Purpose < associations[j].Purpose
		})

		report.Keys = append(report.Keys, KeyAuditEntry{
			ID:           keyID,
			Purpose:      purpose,
			Associations: associations,
		})
	}

	sort.SliceStable(report.Keys, func(i, j int) bool {
		return report.Keys[i].ID < report.Keys[j].ID
	})

	sort.SliceStable(report.Issues, func(i, j int) bool {
		left := report.Issues[i]
		right := report.Issues[j]

		if left.Code != right.Code {
			return left.Code < right.Code
		}
		if left.KeyID != right.KeyID {
			return left.KeyID < right.KeyID
		}
		if left.AccountID != right.AccountID {
			return left.AccountID < right.AccountID
		}
		return left.Purpose < right.Purpose
	})

	return report, nil
}

// Close closes this wallet and unregisters it from its manager.
func (w *Wallet) Close() error {
	if w == nil {
		return nil
	}

	err := w.closeInternal()
	if w.manager != nil {
		w.manager.unregister(w.metadata.ID, w)
	}
	return err
}

// closeInternal closes the account and key managers exactly once.
// It is called by Wallet.Close and Manager.Close.
func (w *Wallet) closeInternal() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}
	w.closed = true

	var closeErr error

	if w.accounts != nil {
		if err := w.accounts.Close(); err != nil {
			closeErr = errors.Join(closeErr, err)
		}
		w.accounts = nil
	}

	if w.keys != nil {
		if err := w.keys.Close(); err != nil {
			closeErr = errors.Join(closeErr, err)
		}
		w.keys = nil
	}

	return closeErr
}
