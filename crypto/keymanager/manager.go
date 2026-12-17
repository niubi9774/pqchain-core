package keymanager

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/keystore"
	"github.com/pqchain/pqchain/crypto/mldsa"
)

// saveKeystore saves a keystore file.
//
// It is a variable so that the tests can inject a failure. The production
// behaviour is unchanged.
var saveKeystore = keystore.Save

// Manager manages purpose-restricted keys backed by PQChain keystore files.
//
// A Manager must not be copied after first use. Its methods are safe for
// concurrent use.
//
// Newly created keys remain locked. Unlock must be called explicitly before
// a key can be used for signing.
//
// The manager directory must be trusted and must not be modified by
// untrusted processes while the manager is in use.
type Manager struct {
	opMu sync.Mutex
	mu   sync.RWMutex

	dir    string
	keys   map[string]*keystore.Key
	closed bool
}

// NewManager creates a manager backed by dir.
//
// If dir does not exist, it is created with permission 0700. An existing
// directory must be an ordinary directory and must not grant group or
// other-user permissions. The final directory component must not be a
// symbolic link.
//
// Parent-directory trust and path-substitution protection are the
// responsibility of the application.
func NewManager(dir string) (*Manager, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: empty path", ErrInvalidDirectory)
	}

	cleanDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve path: %w", ErrInvalidDirectory, err)
	}

	if err := os.MkdirAll(cleanDir, 0700); err != nil {
		return nil, fmt.Errorf("%w: create directory: %w", ErrInvalidDirectory, err)
	}

	info, err := os.Lstat(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect directory: %w", ErrInvalidDirectory, err)
	}

	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, ErrInvalidDirectory
	}

	if info.Mode().Perm()&0700 != 0700 ||
		info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("%w: directory permissions must exclude group and other users", ErrInvalidDirectory)
	}

	return &Manager{
		dir:  cleanDir,
		keys: make(map[string]*keystore.Key),
	}, nil
}

// Create generates a new ML-DSA-65 key for purpose and saves it as an
// encrypted keystore file.
//
// The returned identifier is the lowercase hexadecimal encoding of the
// keystore's 16-byte random ID.
//
// The key remains locked after creation. The caller must call Unlock before
// signing with it.
//
// The caller's passphrase is never modified.
func (m *Manager) Create(
	purpose keystore.Purpose,
	passphrase []byte,
) (string, error) {
	if m == nil {
		return "", ErrManagerClosed
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()

	if closed {
		return "", ErrManagerClosed
	}

	if !purpose.Valid() {
		return "", keystore.ErrInvalidPurpose
	}

	seed := make([]byte, keystore.SeedSize)
	defer wipe(seed)

	if _, err := cryptorand.Read(seed); err != nil {
		return "", fmt.Errorf("key manager: generate seed: %w", err)
	}

	file, err := keystore.Create(purpose, seed, passphrase, nil)
	if err != nil {
		return "", fmt.Errorf("key manager: create keystore: %w", err)
	}

	id := hex.EncodeToString(file.ID)
	if _, err := decodeID(id); err != nil {
		return "", fmt.Errorf("key manager: generated invalid ID: %w", err)
	}

	if err := keystore.Save(m.keyPath(id), file); err != nil {
		return "", fmt.Errorf("key manager: save keystore: %w", err)
	}

	return id, nil
}

// Unlock loads and decrypts the keystore identified by id.
//
// A key that is already unlocked cannot be unlocked again. The stored
// keystore ID must match the requested identifier.
func (m *Manager) Unlock(id string, passphrase []byte) error {
	if m == nil {
		return ErrManagerClosed
	}

	if _, err := decodeID(id); err != nil {
		return err
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return ErrManagerClosed
	}
	if _, exists := m.keys[id]; exists {
		m.mu.RUnlock()
		return ErrKeyAlreadyUnlocked
	}
	m.mu.RUnlock()

	file, err := keystore.Load(m.keyPath(id))
	if err != nil {
		return fmt.Errorf("key manager: load keystore: %w", err)
	}

	requestedID, _ := decodeID(id)
	if !bytes.Equal(file.ID, requestedID) {
		return ErrKeyIDMismatch
	}

	key, err := keystore.Open(file, passphrase)
	if err != nil {
		return fmt.Errorf("key manager: unlock keystore: %w", err)
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		key.Destroy()
		return ErrManagerClosed
	}

	if _, exists := m.keys[id]; exists {
		m.mu.Unlock()
		key.Destroy()
		return ErrKeyAlreadyUnlocked
	}

	m.keys[id] = key
	m.mu.Unlock()

	return nil
}

// Lock destroys the in-memory key identified by id.
//
// The encrypted keystore file is not deleted.
func (m *Manager) Lock(id string) error {
	if m == nil {
		return ErrManagerClosed
	}

	if _, err := decodeID(id); err != nil {
		return err
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrManagerClosed
	}

	key, exists := m.keys[id]
	if !exists {
		m.mu.Unlock()
		return ErrKeyNotUnlocked
	}

	delete(m.keys, id)
	m.mu.Unlock()

	key.Destroy()
	return nil
}

// Sign signs message with the unlocked key identified by id.
//
// The keystore key enforces the purpose-to-domain mapping. This method
// does not weaken or bypass that restriction.
func (m *Manager) Sign(
	id string,
	message []byte,
	d domain.Domain,
) ([]byte, error) {
	if m == nil {
		return nil, ErrManagerClosed
	}

	if _, err := decodeID(id); err != nil {
		return nil, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	key, exists := m.keys[id]
	if !exists {
		return nil, ErrKeyNotUnlocked
	}

	return key.Sign(message, d)
}

// PublicKey returns the public key for id.
//
// The key may be locked. In that case the public key is read from the
// validated keystore file. The returned byte slice is independent.
func (m *Manager) PublicKey(id string) ([]byte, error) {
	if m == nil {
		return nil, ErrManagerClosed
	}

	if _, err := decodeID(id); err != nil {
		return nil, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	if key, exists := m.keys[id]; exists {
		publicKey := key.PublicKey()
		if publicKey == nil {
			return nil, ErrKeyNotUnlocked
		}
		return publicKey, nil
	}

	file, err := m.loadFileLocked(id)
	if err != nil {
		return nil, err
	}

	return append([]byte(nil), file.Key.PublicKey...), nil
}

// Purpose returns the purpose associated with id.
//
// The key may be locked. In that case the purpose is read from the
// validated keystore file.
func (m *Manager) Purpose(id string) (keystore.Purpose, error) {
	if m == nil {
		return "", ErrManagerClosed
	}

	if _, err := decodeID(id); err != nil {
		return "", err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		return "", ErrManagerClosed
	}

	if key, exists := m.keys[id]; exists {
		return key.Purpose(), nil
	}

	file, err := m.loadFileLocked(id)
	if err != nil {
		return "", err
	}

	return file.Key.Purpose, nil
}

// ParameterSet returns the parameter set identity of the key identified by
// id.
//
// The identity of an unlocked key is read from the private key material
// that the key holds. It is the identity of the key material itself. It is
// never a default value, and it is never derived from the length of a key or
// from an algorithm string.
//
// The identity of a locked key is read from the algorithm declaration of the
// keystore file of the key. A locked key holds no decrypted private key
// material, so the declaration of the file is the only source available. The
// returned identity is therefore the declaration of the file and not an
// identity that was measured from decrypted key material. A caller that
// needs the identity of the key material itself must unlock the key.
//
// The keystore file is loaded and verified with the mechanisms of the
// keystore package, and the identifier of the file is checked against the
// requested identifier. The function never decrypts a keystore file, it
// never unlocks a key, and it never exports key material.
//
// The function returns ErrKeyNotFound for a key that the manager does not
// know, and it returns an error that satisfies
// errors.Is(err, keystore.ErrUnsupportedAlgorithm) for a keystore file whose
// algorithm declaration the parameter set registry does not hold.
//
// The method may be called by several goroutines at the same time.
func (m *Manager) ParameterSet(id string) (mldsa.ParameterSet, error) {
	if m == nil {
		return mldsa.ParameterSetUnknown, ErrManagerClosed
	}

	if _, err := decodeID(id); err != nil {
		return mldsa.ParameterSetUnknown, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		return mldsa.ParameterSetUnknown, ErrManagerClosed
	}

	if key, exists := m.keys[id]; exists {
		parameterSet := key.ParameterSet()
		if !parameterSet.Valid() {
			return mldsa.ParameterSetUnknown, fmt.Errorf(
				"%w: the key material of %s reports no parameter set",
				mldsa.ErrUnknownParameterSet,
				id,
			)
		}

		return parameterSet, nil
	}

	file, err := m.loadFileLocked(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return mldsa.ParameterSetUnknown, fmt.Errorf(
				"%w: %w",
				ErrKeyNotFound,
				err,
			)
		}

		return mldsa.ParameterSetUnknown, err
	}

	parameterSet, err := mldsa.ParameterSetFromString(file.Key.Algorithm)
	if err != nil {
		return mldsa.ParameterSetUnknown, fmt.Errorf(
			"%w: %w",
			keystore.ErrUnsupportedAlgorithm,
			err,
		)
	}

	return parameterSet, nil
}

// IsUnlocked reports whether id currently has an in-memory key.
func (m *Manager) IsUnlocked(id string) (bool, error) {
	if m == nil {
		return false, ErrManagerClosed
	}

	if _, err := decodeID(id); err != nil {
		return false, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		return false, ErrManagerClosed
	}

	_, exists := m.keys[id]
	return exists, nil
}

// Close destroys all unlocked keys and permanently closes the manager.
//
// Close is idempotent. It does not delete encrypted keystore files.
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

	keys := make([]*keystore.Key, 0, len(m.keys))
	for _, key := range m.keys {
		keys = append(keys, key)
	}
	m.keys = make(map[string]*keystore.Key)
	m.mu.Unlock()

	for _, key := range keys {
		key.Destroy()
	}

	return nil
}

// Backup copies the encrypted keystore file of id into backupDir.
//
// The backup is a copy of the encrypted keystore file. The private key is
// never decrypted, the keystore file of the manager is never modified, and
// the lock state of the key does not change. A key that is currently
// unlocked is backed up from its encrypted file.
//
// The backup directory must exist, must be an ordinary directory, and must
// have the permissions 0700. Backup does not create the backup directory.
// An existing backup file is never overwritten.
func (m *Manager) Backup(id string, backupDir string) error {
	if m == nil {
		return ErrManagerClosed
	}

	if _, err := decodeID(id); err != nil {
		return err
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()

	if closed {
		return ErrManagerClosed
	}

	dir, err := validateBackupDirectory(backupDir)
	if err != nil {
		return err
	}

	file, err := keystore.Load(m.keyPath(id))
	if err != nil {
		return fmt.Errorf("key manager: load keystore: %w", err)
	}

	requestedID, _ := decodeID(id)
	if !bytes.Equal(file.ID, requestedID) {
		return ErrKeyIDMismatch
	}

	if err := keystore.Save(filepath.Join(dir, id+".pqk"), file); err != nil {
		return fmt.Errorf("key manager: save backup: %w", err)
	}

	return nil
}

// Restore writes the backup of id from backupDir back into the manager
// directory.
//
// The backup file must exist, must hold the same key identifier, and must
// hold the expected purpose. The purpose is checked before the keystore file
// of the manager is written. A keystore file that already exists is never
// overwritten.
//
// The restored key stays locked. The restored keystore file is never
// decrypted, no key is regenerated, and no key is re-encrypted. Restore does
// not create the backup directory and does not delete the backup file.
func (m *Manager) Restore(
	backupDir string,
	id string,
	expectedPurpose keystore.Purpose,
) error {
	if m == nil {
		return ErrManagerClosed
	}

	if _, err := decodeID(id); err != nil {
		return err
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()

	if closed {
		return ErrManagerClosed
	}

	dir, err := validateBackupDirectory(backupDir)
	if err != nil {
		return err
	}

	file, err := keystore.Load(filepath.Join(dir, id+".pqk"))
	if err != nil {
		return fmt.Errorf("key manager: load backup: %w", err)
	}

	requestedID, _ := decodeID(id)
	if !bytes.Equal(file.ID, requestedID) {
		return ErrKeyIDMismatch
	}

	if file.Key.Purpose != expectedPurpose {
		return fmt.Errorf(
			"%w: backup holds %s, expected %s",
			keystore.ErrPurposeMismatch,
			file.Key.Purpose,
			expectedPurpose,
		)
	}

	if err := saveKeystore(m.keyPath(id), file); err != nil {
		if errors.Is(err, keystore.ErrPublished) {
			// The destination file was published even though the save
			// reported an error. The restored key must not stay
			// unlocked.
			m.destroyKey(id)
		}

		return fmt.Errorf("key manager: save restored keystore: %w", err)
	}

	// A restored key must be locked. An in-memory key of the same
	// identifier is destroyed.
	m.destroyKey(id)

	return nil
}

// destroyKey destroys the in-memory key of id, if that key is unlocked.
//
// The caller must hold the operation lock of the manager.
func (m *Manager) destroyKey(id string) {
	m.mu.Lock()
	key, unlocked := m.keys[id]
	if unlocked {
		delete(m.keys, id)
	}
	m.mu.Unlock()

	if unlocked {
		key.Destroy()
	}
}

// validateBackupDirectory checks that a backup directory is safe to use.
//
// The directory must exist, must not be a symbolic link, must be an ordinary
// directory, and must have the permissions 0700. The directory is never
// created.
func validateBackupDirectory(dir string) (string, error) {
	if dir == "" {
		return "", fmt.Errorf("%w: empty path", ErrInvalidBackupDirectory)
	}

	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("%w: resolve path: %w", ErrInvalidBackupDirectory, err)
	}

	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("%w: inspect directory: %w", ErrInvalidBackupDirectory, err)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: path is a symbolic link", ErrInvalidBackupDirectory)
	}

	if !info.IsDir() {
		return "", fmt.Errorf("%w: path is not a directory", ErrInvalidBackupDirectory)
	}

	if info.Mode().Perm() != 0700 {
		return "", fmt.Errorf(
			"%w: directory permissions must be 0700",
			ErrInvalidBackupDirectory,
		)
	}

	return abs, nil
}

func (m *Manager) keyPath(id string) string {
	return filepath.Join(m.dir, id+".pqk")
}

// loadFileLocked loads and verifies a keystore file.
//
// The caller must hold m.mu for reading or writing.
func (m *Manager) loadFileLocked(id string) (*keystore.File, error) {
	file, err := keystore.Load(m.keyPath(id))
	if err != nil {
		return nil, fmt.Errorf("key manager: load public metadata: %w", err)
	}

	requestedID, _ := decodeID(id)
	if !bytes.Equal(file.ID, requestedID) {
		return nil, ErrKeyIDMismatch
	}

	return file, nil
}

func decodeID(id string) ([]byte, error) {
	if len(id) != keystore.IDSize*2 {
		return nil, ErrInvalidID
	}

	decoded, err := hex.DecodeString(id)
	if err != nil {
		return nil, ErrInvalidID
	}

	if hex.EncodeToString(decoded) != id {
		return nil, ErrInvalidID
	}

	return decoded, nil
}
