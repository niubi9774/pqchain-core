package wallet

import (
	"crypto/rand"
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
	"github.com/pqchain/pqchain/crypto/keymanager"
)

// Manager manages wallet directories.
//
// A Manager must not be copied after first use.
// Its methods are safe for concurrent use.
type Manager struct {
	opMu    sync.Mutex
	mu      sync.RWMutex
	dir     string
	wallets map[string]*Wallet
	closed  bool
}

// NewManager creates or opens a private wallet directory.
func NewManager(dir string) (*Manager, error) {
	if dir == "" {
		return nil, ErrInvalidDirectory
	}

	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve path: %w", ErrInvalidDirectory, err)
	}

	if err := os.MkdirAll(abs, 0700); err != nil {
		return nil, fmt.Errorf("%w: create directory: %w", ErrInvalidDirectory, err)
	}

	if err := inspectDirectory(abs); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDirectory, err)
	}

	return &Manager{
		dir:     abs,
		wallets: make(map[string]*Wallet),
	}, nil
}

// Create creates a new wallet and opens it.
func (m *Manager) Create() (*Wallet, error) {
	if m == nil {
		return nil, ErrManagerClosed
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		return nil, ErrManagerClosed
	}

	idBytes := make([]byte, IDSize)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("wallet: generate ID: %w", err)
	}

	id := hex.EncodeToString(idBytes)
	walletDir := filepath.Join(m.dir, id)

	if err := os.Mkdir(walletDir, 0700); err != nil {
		return nil, fmt.Errorf("wallet: create directory: %w", err)
	}

	accountsDir := filepath.Join(walletDir, "accounts")
	if err := os.Mkdir(accountsDir, 0700); err != nil {
		_ = os.Remove(walletDir)
		return nil, fmt.Errorf("wallet: create accounts directory: %w", err)
	}

	rollback := func() error {
		return rollbackCreatedWallet(walletDir, id)
	}

	am, err := account.NewManager(accountsDir)
	if err != nil {
		cleanupErr := rollback()
		return nil, errors.Join(
			fmt.Errorf("wallet: initialize accounts: %w", err),
			cleanupErr,
		)
	}

	keysDir := filepath.Join(walletDir, "keys")
	if err := createKeysDirectory(keysDir); err != nil {
		closeErr := am.Close()
		cleanupErr := rollback()
		return nil, errors.Join(
			fmt.Errorf("wallet: create keys directory: %w", err),
			closeErr,
			cleanupErr,
		)
	}

	km, err := initKeyManager(keysDir, am)
	if err != nil {
		cleanupErr := rollback()
		return nil, errors.Join(
			err,
			cleanupErr,
		)
	}

	now := time.Now().UTC()
	metadata := &Metadata{
		Format:    FormatName,
		Version:   FileFormatVersion,
		ID:        id,
		CreatedAt: now.Format(time.RFC3339Nano),
	}

	if err := saveMetadata(filepath.Join(walletDir, "wallet.pqw"), metadata); err != nil {
		keyCloseErr := km.Close()
		closeErr := am.Close()
		cleanupErr := rollback()
		return nil, errors.Join(
			fmt.Errorf("wallet: save metadata: %w", err),
			keyCloseErr,
			closeErr,
			cleanupErr,
		)
	}

	w := &Wallet{
		manager:  m,
		dir:      walletDir,
		metadata: *metadata,
		accounts: am,
		keys:     km,
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = w.closeInternal()
		return nil, ErrManagerClosed
	}
	m.wallets[id] = w
	m.mu.Unlock()

	return w, nil
}

// Open opens an existing wallet.
func (m *Manager) Open(id string) (*Wallet, error) {
	if m == nil {
		return nil, ErrManagerClosed
	}
	if err := validateID(id); err != nil {
		return nil, err
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.RLock()
	closed := m.closed
	_, exists := m.wallets[id]
	m.mu.RUnlock()

	if closed {
		return nil, ErrManagerClosed
	}
	if exists {
		return nil, ErrWalletAlreadyOpen
	}

	walletDir := filepath.Join(m.dir, id)
	if err := inspectDirectory(walletDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrWalletNotFound, err)
		}
		return nil, err
	}

	metadata, err := loadMetadata(filepath.Join(walletDir, "wallet.pqw"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: metadata missing: %w", ErrInvalidWallet, err)
		}
		return nil, fmt.Errorf("wallet: load metadata: %w", err)
	}
	if metadata.ID != id {
		return nil, fmt.Errorf("%w: wallet ID does not match directory", ErrInvalidWallet)
	}

	accountsDir := filepath.Join(walletDir, "accounts")
	if err := inspectDirectory(accountsDir); err != nil {
		return nil, fmt.Errorf("wallet: inspect accounts directory: %w", err)
	}

	am, err := account.NewManager(accountsDir)
	if err != nil {
		return nil, fmt.Errorf("wallet: open accounts: %w", err)
	}

	keysDir := filepath.Join(walletDir, "keys")
	if err := prepareKeysDirectory(keysDir); err != nil {
		closeErr := am.Close()
		return nil, errors.Join(
			fmt.Errorf("wallet: inspect keys directory: %w", err),
			closeErr,
		)
	}

	km, err := initKeyManager(keysDir, am)
	if err != nil {
		return nil, err
	}

	w := &Wallet{
		manager:  m,
		dir:      walletDir,
		metadata: *metadata,
		accounts: am,
		keys:     km,
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = w.closeInternal()
		return nil, ErrManagerClosed
	}
	if _, exists := m.wallets[id]; exists {
		m.mu.Unlock()
		_ = w.closeInternal()
		return nil, ErrWalletAlreadyOpen
	}
	m.wallets[id] = w
	m.mu.Unlock()

	return w, nil
}

// List returns wallet metadata in deterministic ID order.
// It does not open wallets.
func (m *Manager) List() ([]*Metadata, error) {
	if m == nil {
		return nil, ErrManagerClosed
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		return nil, ErrManagerClosed
	}

	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return nil, err
	}

	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		id := entry.Name()
		if validateID(id) != nil {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)

	result := make([]*Metadata, 0, len(ids))
	for _, id := range ids {
		walletDir := filepath.Join(m.dir, id)
		if err := inspectDirectory(walletDir); err != nil {
			return nil, fmt.Errorf("wallet: inspect %s: %w", id, err)
		}

		metadata, err := loadMetadata(filepath.Join(walletDir, "wallet.pqw"))
		if err != nil {
			return nil, fmt.Errorf("wallet: list %s: %w", id, err)
		}
		if metadata.ID != id {
			return nil, fmt.Errorf("%w: wallet ID does not match directory", ErrInvalidWallet)
		}

		copy := *metadata
		result = append(result, &copy)
	}

	return result, nil
}

// Delete deletes a closed wallet.
//
// Only validated wallet metadata and account files are removed.
// Unknown files and directories cause deletion to stop.
func (m *Manager) Delete(id string) error {
	if m == nil {
		return ErrManagerClosed
	}
	if err := validateID(id); err != nil {
		return err
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.RLock()
	closed := m.closed
	_, inUse := m.wallets[id]
	m.mu.RUnlock()

	if closed {
		return ErrManagerClosed
	}
	if inUse {
		return ErrWalletInUse
	}

	walletDir := filepath.Join(m.dir, id)
	if err := inspectDirectory(walletDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %w", ErrWalletNotFound, err)
		}
		return err
	}

	metadataPath := filepath.Join(walletDir, "wallet.pqw")
	metadata, err := loadMetadata(metadataPath)
	if err != nil {
		return fmt.Errorf("wallet: validate metadata before deletion: %w", err)
	}
	if metadata.ID != id {
		return ErrInvalidWallet
	}

	// The wallet directory must contain wallet.pqw, accounts, and an
	// optional keys directory. Wallets created before key management was
	// introduced have no keys directory.
	rootEntries, err := os.ReadDir(walletDir)
	if err != nil {
		return err
	}
	if len(rootEntries) < 2 || len(rootEntries) > 3 {
		return ErrUnknownWalletEntry
	}

	foundMetadata := false
	foundAccounts := false
	foundKeys := false
	for _, entry := range rootEntries {
		switch entry.Name() {
		case "wallet.pqw":
			foundMetadata = true
		case "accounts":
			foundAccounts = true
		case "keys":
			foundKeys = true
		default:
			return fmt.Errorf("%w: %s", ErrUnknownWalletEntry, entry.Name())
		}
	}
	if !foundMetadata || !foundAccounts {
		return ErrUnknownWalletEntry
	}

	keysDir := filepath.Join(walletDir, "keys")
	if foundKeys {
		if err := inspectDirectory(keysDir); err != nil {
			return fmt.Errorf("wallet: inspect keys before deletion: %w", err)
		}

		keyEntries, err := os.ReadDir(keysDir)
		if err != nil {
			return err
		}

		// Key files are never deleted. A wallet that still holds keys is
		// preserved so that its keys cannot be destroyed by accident.
		if len(keyEntries) != 0 {
			return ErrUnknownWalletEntry
		}
	}

	accountsDir := filepath.Join(walletDir, "accounts")
	if err := inspectDirectory(accountsDir); err != nil {
		return fmt.Errorf("wallet: inspect accounts before deletion: %w", err)
	}

	accountEntries, err := os.ReadDir(accountsDir)
	if err != nil {
		return err
	}

	accountIDs := make([]string, 0, len(accountEntries))
	for _, entry := range accountEntries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".pqa") {
			return fmt.Errorf("%w: %s", ErrUnknownWalletEntry, name)
		}

		accountID := strings.TrimSuffix(name, ".pqa")
		if err := validateID(accountID); err != nil {
			return fmt.Errorf("%w: %s", ErrUnknownWalletEntry, name)
		}

		path := filepath.Join(accountsDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return ErrStorageSymlink
		}
		if !info.Mode().IsRegular() {
			return ErrStorageNotRegular
		}
		if info.Mode().Perm()&0077 != 0 {
			return ErrInsecureFileMode
		}

		accountIDs = append(accountIDs, accountID)
	}
	sort.Strings(accountIDs)

	am, err := account.NewManager(accountsDir)
	if err != nil {
		return fmt.Errorf("wallet: open accounts for deletion: %w", err)
	}

	for _, accountID := range accountIDs {
		a, err := am.Get(accountID)
		if err != nil {
			_ = am.Close()
			return fmt.Errorf("wallet: validate account %s: %w", accountID, err)
		}
		if a.ID != accountID {
			_ = am.Close()
			return fmt.Errorf("%w: account ID mismatch", ErrUnknownWalletEntry)
		}
	}

	if err := deleteWalletAccounts(am, accountIDs, metadataPath, metadata); err != nil {
		_ = am.Close()
		return err
	}

	if err := am.Close(); err != nil {
		return err
	}

	// Refuse to remove the directory if anything appeared during deletion.
	remaining, err := os.ReadDir(accountsDir)
	if err != nil {
		return err
	}
	if len(remaining) != 0 {
		return ErrUnknownWalletEntry
	}

	if err := os.Remove(accountsDir); err != nil {
		return err
	}

	if foundKeys {
		if err := os.Remove(keysDir); err != nil {
			return err
		}
	}

	if err := syncDirectory(walletDir); err != nil {
		return err
	}

	if err := os.Remove(metadataPath); err != nil {
		return err
	}
	if err := syncDirectory(walletDir); err != nil {
		return err
	}

	if err := os.Remove(walletDir); err != nil {
		return err
	}
	return syncDirectory(m.dir)
}

// deleteWalletAccounts removes the account files of a wallet.
//
// The wallet metadata is revalidated before the first account is removed, so
// that a wallet whose metadata changed during the deletion keeps all of its
// accounts instead of being partially destroyed.
func deleteWalletAccounts(
	am *account.Manager,
	accountIDs []string,
	metadataPath string,
	metadata *Metadata,
) error {
	if err := revalidateMetadata(metadataPath, metadata); err != nil {
		return err
	}

	for _, accountID := range accountIDs {
		if err := am.Delete(accountID); err != nil {
			return fmt.Errorf("wallet: delete account %s: %w", accountID, err)
		}
	}

	return nil
}

// revalidateMetadata reloads the wallet metadata and verifies that it still
// matches the metadata that was validated before the deletion started.
func revalidateMetadata(metadataPath string, metadata *Metadata) error {
	current, err := loadMetadata(metadataPath)
	if err != nil {
		return err
	}
	if *current != *metadata {
		return fmt.Errorf("%w: wallet metadata changed during deletion", ErrInvalidWallet)
	}
	return nil
}

// Close closes all opened wallets and permanently closes the manager.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true

	opened := make([]*Wallet, 0, len(m.wallets))
	for _, w := range m.wallets {
		opened = append(opened, w)
	}
	m.wallets = make(map[string]*Wallet)
	m.mu.Unlock()

	var closeErr error
	for _, w := range opened {
		if err := w.closeInternal(); err != nil {
			closeErr = errors.Join(closeErr, err)
		}
	}
	return closeErr
}

// rollbackCreatedWallet removes only the known, empty structure created by Create.
// It refuses to remove unknown files or non-empty account directories.
func rollbackCreatedWallet(walletDir, id string) error {
	entries, err := os.ReadDir(walletDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	var hasAccounts, hasKeys, hasMetadata bool
	for _, entry := range entries {
		switch entry.Name() {
		case "accounts":
			hasAccounts = true
		case "keys":
			hasKeys = true
		case "wallet.pqw":
			hasMetadata = true
		default:
			return fmt.Errorf("%w: rollback found %s", ErrUnknownWalletEntry, entry.Name())
		}
	}

	accountsDir := filepath.Join(walletDir, "accounts")
	if hasAccounts {
		if err := inspectDirectory(accountsDir); err != nil {
			return err
		}
		accountEntries, err := os.ReadDir(accountsDir)
		if err != nil {
			return err
		}
		if len(accountEntries) != 0 {
			return ErrUnknownWalletEntry
		}
	}

	keysDir := filepath.Join(walletDir, "keys")
	if hasKeys {
		if err := inspectDirectory(keysDir); err != nil {
			return err
		}
		keyEntries, err := os.ReadDir(keysDir)
		if err != nil {
			return err
		}

		// A rollback never deletes key files.
		if len(keyEntries) != 0 {
			return ErrUnknownWalletEntry
		}
	}

	metadataPath := filepath.Join(walletDir, "wallet.pqw")
	if hasMetadata {
		metadata, err := loadMetadata(metadataPath)
		if err != nil {
			return fmt.Errorf("wallet: rollback metadata validation: %w", err)
		}
		if metadata.ID != id {
			return ErrInvalidWallet
		}
		if err := os.Remove(metadataPath); err != nil {
			return err
		}
	}

	if hasAccounts {
		if err := os.Remove(accountsDir); err != nil {
			return err
		}
	}

	if hasKeys {
		if err := os.Remove(keysDir); err != nil {
			return err
		}
	}

	if err := os.Remove(walletDir); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(walletDir))
}

// unregister removes a wallet only if it is still the registered instance.
func (m *Manager) unregister(id string, w *Wallet) {
	if m == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.wallets[id] == w {
		delete(m.wallets, id)
	}
}

// createKeysDirectory creates the private key manager directory of a wallet.
//
// The directory is created with mode 0700 regardless of the process umask.
func createKeysDirectory(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	return os.Chmod(dir, 0700)
}

// prepareKeysDirectory makes sure that the key manager directory of a wallet
// exists and is private.
//
// Wallets created before key management was introduced have no key
// directory. The missing directory is created empty so that such a wallet
// can be opened. No key file is ever created, read, or modified.
func prepareKeysDirectory(dir string) error {
	if _, err := os.Lstat(dir); err == nil {
		return inspectDirectory(dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	return createKeysDirectory(dir)
}

// initKeyManager initializes the key manager of a wallet directory.
//
// The account manager of the same wallet is closed when the key manager
// cannot be initialized, so that no manager stays open after a failed
// initialization. The account manager may be nil.
func initKeyManager(keysDir string, accounts *account.Manager) (*keymanager.Manager, error) {
	km, err := keymanager.NewManager(keysDir)
	if err != nil {
		var closeErr error
		if accounts != nil {
			closeErr = accounts.Close()
		}
		return nil, errors.Join(
			fmt.Errorf("wallet: initialize keys: %w", err),
			closeErr,
		)
	}

	return km, nil
}
