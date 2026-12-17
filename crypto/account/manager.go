package account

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
)

// Manager manages account metadata files.
//
// A Manager must not be copied after first use.
// Its methods are safe for concurrent use.
type Manager struct {
	mu     sync.RWMutex
	dir    string
	closed bool
}

// NewManager creates or opens an account directory.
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

	info, err := os.Lstat(abs)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect directory: %w", ErrInvalidDirectory, err)
	}

	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, ErrInvalidDirectory
	}

	if info.Mode().Perm()&0700 != 0700 || info.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalidDirectory
	}

	return &Manager{dir: abs}, nil
}

// Create generates and persists a new account.
func (m *Manager) Create() (*Account, error) {
	if m == nil {
		return nil, ErrManagerClosed
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	idBytes := make([]byte, IDSize)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("account: generate ID: %w", err)
	}

	now := time.Now().UTC()
	a := &Account{
		Format:    FormatName,
		Version:   FileFormatVersion,
		ID:        hex.EncodeToString(idBytes),
		CreatedAt: now.Format(time.RFC3339Nano),
	}

	if err := a.Validate(); err != nil {
		return nil, err
	}

	if err := saveAccount(m.accountPath(a.ID), a); err != nil {
		return nil, fmt.Errorf("account: save: %w", err)
	}

	return a.Clone(), nil
}

// Get loads and validates an account by ID.
func (m *Manager) Get(id string) (*Account, error) {
	if m == nil {
		return nil, ErrManagerClosed
	}

	if err := validateID(id); err != nil {
		return nil, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	a, err := loadAccount(m.accountPath(id))
	if err != nil {
		return nil, err
	}

	if a.ID != id {
		return nil, fmt.Errorf("%w: stored ID does not match requested ID", ErrInvalidAccount)
	}

	return a.Clone(), nil
}

// List returns all valid accounts in deterministic ID order.
func (m *Manager) List() ([]*Account, error) {
	if m == nil {
		return nil, ErrManagerClosed
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return nil, err
	}

	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".pqa") {
			continue
		}

		id := strings.TrimSuffix(name, ".pqa")
		if err := validateID(id); err != nil {
			return nil, fmt.Errorf("%w: invalid account filename %q", ErrInvalidAccount, name)
		}
		ids = append(ids, id)
	}

	sort.Strings(ids)

	accounts := make([]*Account, 0, len(ids))
	for _, id := range ids {
		a, err := loadAccount(m.accountPath(id))
		if err != nil {
			return nil, fmt.Errorf("account: list %s: %w", id, err)
		}
		if a.ID != id {
			return nil, fmt.Errorf("%w: stored ID does not match filename", ErrInvalidAccount)
		}
		accounts = append(accounts, a.Clone())
	}

	return accounts, nil
}

// UpdateKeys replaces the key associations of an existing account.
//
// It only records references to keys that are managed elsewhere: it never
// creates, deletes, or unlocks a key. Every other field of the account,
// including its format, version, ID, and creation time, is preserved.
func (m *Manager) UpdateKeys(id string, refs KeyReferences) (*Account, error) {
	if m == nil {
		return nil, ErrManagerClosed
	}

	if err := validateID(id); err != nil {
		return nil, err
	}

	if err := validateKeyReferences(&refs); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAccount, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	a, err := loadAccount(m.accountPath(id))
	if err != nil {
		return nil, err
	}

	if a.ID != id {
		return nil, fmt.Errorf("%w: stored ID does not match requested ID", ErrInvalidAccount)
	}

	updated := a.Clone()
	updated.Keys = refs

	if err := replaceAccount(m.accountPath(id), updated); err != nil {
		return nil, fmt.Errorf("account: replace: %w", err)
	}

	return updated.Clone(), nil
}

// Delete removes account metadata only.
// It never deletes or modifies Key Manager files.
func (m *Manager) Delete(id string) error {
	if m == nil {
		return ErrManagerClosed
	}

	if err := validateID(id); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return ErrManagerClosed
	}

	a, err := loadAccount(m.accountPath(id))
	if err != nil {
		return err
	}

	if a.ID != id {
		return ErrInvalidAccount
	}

	return deleteAccountFile(m.accountPath(id))
}

// Close permanently closes the manager.
// It is safe to call more than once.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.closed = true
	return nil
}

func (m *Manager) accountPath(id string) string {
	return filepath.Join(m.dir, id+".pqa")
}

// IsNotExist reports whether an account lookup failed because the file is absent.
func IsNotExist(err error) bool {
	return errors.Is(err, ErrAccountNotFound)
}
