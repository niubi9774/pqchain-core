package keymanager

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/keystore"
	"github.com/pqchain/pqchain/crypto/mldsa"
)

var testPassphrase = []byte("key-manager-v1-test-passphrase")

func newTestManager(t *testing.T) *Manager {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "keys")
	manager, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	return manager
}

func createTestKey(t *testing.T, manager *Manager) string {
	t.Helper()

	id, err := manager.Create(keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	return id
}

func TestManagerLifecycle(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)

	if len(id) != keystore.IDSize*2 {
		t.Fatalf("ID length = %d, want %d", len(id), keystore.IDSize*2)
	}

	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("newly created key must remain locked")
	}

	purpose, err := manager.Purpose(id)
	if err != nil {
		t.Fatalf("Purpose() error = %v", err)
	}
	if purpose != keystore.PurposeTransaction {
		t.Fatalf("Purpose() = %q, want %q", purpose, keystore.PurposeTransaction)
	}

	publicKey, err := manager.PublicKey(id)
	if err != nil {
		t.Fatalf("PublicKey() error = %v", err)
	}
	if len(publicKey) != keystore.PublicKeySize {
		t.Fatalf("public key length = %d, want %d", len(publicKey), keystore.PublicKeySize)
	}

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	if err := manager.Unlock(id, testPassphrase); !errors.Is(err, ErrKeyAlreadyUnlocked) {
		t.Fatalf("second Unlock() error = %v, want ErrKeyAlreadyUnlocked", err)
	}

	unlocked, err = manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if !unlocked {
		t.Fatal("key should be unlocked")
	}

	message := []byte("PQChain key manager lifecycle test")
	signature, err := manager.Sign(id, message, domain.Transaction)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}

	pk, err := mldsa.NewPublicKey(publicKey)
	if err != nil {
		t.Fatalf("NewPublicKey() error = %v", err)
	}
	if err := pk.Verify(message, signature, domain.Transaction); err != nil {
		t.Fatalf("public key verification failed: %v", err)
	}

	if _, err := manager.Sign(id, message, domain.Contract); !errors.Is(err, keystore.ErrPurposeMismatch) {
		t.Fatalf("wrong-domain Sign() error = %v, want ErrPurposeMismatch", err)
	}

	if err := manager.Lock(id); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}

	if err := manager.Lock(id); !errors.Is(err, ErrKeyNotUnlocked) {
		t.Fatalf("second Lock() error = %v, want ErrKeyNotUnlocked", err)
	}

	if _, err := manager.Sign(id, message, domain.Transaction); !errors.Is(err, ErrKeyNotUnlocked) {
		t.Fatalf("Sign() after Lock error = %v, want ErrKeyNotUnlocked", err)
	}

	unlocked, err = manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("key should be locked")
	}

	// Lock must not delete the encrypted keystore file.
	if _, err := os.Stat(filepath.Join(manager.dir, id+".pqk")); err != nil {
		t.Fatalf("keystore file missing after Lock(): %v", err)
	}

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() after Lock() error = %v", err)
	}

	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if err := manager.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}

	if _, err := manager.Sign(id, message, domain.Transaction); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Sign() after Close error = %v, want ErrManagerClosed", err)
	}
}

func TestManagerRejectsWrongPassphrase(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)

	err := manager.Unlock(id, []byte("incorrect-passphrase"))
	if !errors.Is(err, keystore.ErrDecryptFailed) {
		t.Fatalf("Unlock() error = %v, want ErrDecryptFailed", err)
	}

	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("key must remain locked after failed unlock")
	}
}

func TestManagerRejectsInvalidPurpose(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	_, err := manager.Create(keystore.Purpose("invalid"), testPassphrase)
	if !errors.Is(err, keystore.ErrInvalidPurpose) {
		t.Fatalf("Create() error = %v, want ErrInvalidPurpose", err)
	}
}

func TestManagerRejectsInvalidIDs(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	invalidIDs := []string{
		"",
		"00",
		"0000000000000000000000000000000g",
		"0000000000000000000000000000000A",
		"../00000000000000000000000000000000",
	}

	for _, id := range invalidIDs {
		t.Run(id, func(t *testing.T) {
			if _, err := manager.IsUnlocked(id); !errors.Is(err, ErrInvalidID) {
				t.Fatalf("IsUnlocked(%q) error = %v, want ErrInvalidID", id, err)
			}

			if err := manager.Unlock(id, testPassphrase); !errors.Is(err, ErrInvalidID) {
				t.Fatalf("Unlock(%q) error = %v, want ErrInvalidID", id, err)
			}
		})
	}
}

func TestManagerRejectsSymlinkDirectory(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	link := filepath.Join(root, "link")

	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if _, err := NewManager(link); !errors.Is(err, ErrInvalidDirectory) {
		t.Fatalf("NewManager() error = %v, want ErrInvalidDirectory", err)
	}
}

func TestManagerConcurrentSignAndClose(t *testing.T) {
	manager := newTestManager(t)
	id := createTestKey(t, manager)

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	const workers = 8

	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()

			message := []byte{byte(index)}
			_, err := manager.Sign(id, message, domain.Transaction)
			if err != nil && !errors.Is(err, ErrManagerClosed) {
				errs <- err
			}
		}(i)
	}

	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent Sign() returned unexpected error: %v", err)
	}
}

func TestManagerRejectsOperationsAfterClose(t *testing.T) {
	manager := newTestManager(t)

	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if _, err := manager.Create(keystore.PurposeTransaction, testPassphrase); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Create() error = %v, want ErrManagerClosed", err)
	}

	if err := manager.Unlock("00000000000000000000000000000000", testPassphrase); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Unlock() error = %v, want ErrManagerClosed", err)
	}
}

func TestManagerConcurrentUnlock(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)

	const workers = 8

	start := make(chan struct{})
	errs := make(chan error, workers)

	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start
			errs <- manager.Unlock(id, testPassphrase)
		}()
	}

	close(start)
	wg.Wait()
	close(errs)

	successes := 0
	alreadyUnlocked := 0

	for err := range errs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrKeyAlreadyUnlocked):
			alreadyUnlocked++
		default:
			t.Errorf("concurrent Unlock() returned unexpected error: %v", err)
		}
	}

	if successes != 1 {
		t.Fatalf("successful unlocks = %d, want 1", successes)
	}

	if alreadyUnlocked != workers-1 {
		t.Fatalf(
			"already-unlocked errors = %d, want %d",
			alreadyUnlocked,
			workers-1,
		)
	}

	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if !unlocked {
		t.Fatal("key should be unlocked after concurrent Unlock")
	}
}

func TestManagerUnlockRejectsIDMismatch(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	idA := createTestKey(t, manager)

	idB, err := manager.Create(keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if idA == idB {
		t.Fatal("the two keystores must have distinct identifiers")
	}

	// Replace the file that belongs to idB with the content of the
	// keystore stored under idA. The stored keystore ID then no longer
	// matches the requested identifier.
	pathB := filepath.Join(manager.dir, idB+".pqk")
	if err := os.Remove(pathB); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(filepath.Join(manager.dir, idA+".pqk"))
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(pathB, content, 0600); err != nil {
		t.Fatal(err)
	}

	err = manager.Unlock(idB, testPassphrase)
	if !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("Unlock() error = %v, want ErrKeyIDMismatch", err)
	}

	unlocked, err := manager.IsUnlocked(idB)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("key must remain locked after an ID mismatch")
	}
}

func TestManagerUnlockMissingFile(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := "0123456789abcdef0123456789abcdef"

	if _, err := os.Stat(filepath.Join(manager.dir, id+".pqk")); err == nil {
		t.Fatal("test precondition failed: the keystore file already exists")
	}

	err := manager.Unlock(id, testPassphrase)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Unlock() error = %v, want os.ErrNotExist", err)
	}
}

func TestManagerPurposeIsolation(t *testing.T) {
	cases := []struct {
		purpose keystore.Purpose
		domain  domain.Domain
	}{
		{keystore.PurposeTransaction, domain.Transaction},
		{keystore.PurposeContract, domain.Contract},
		{keystore.PurposeConsensus, domain.Consensus},
		{keystore.PurposeKeyRotation, domain.KeyRotate},
	}

	allDomains := []domain.Domain{
		domain.Transaction,
		domain.Contract,
		domain.Consensus,
		domain.KeyRotate,
	}

	for _, tc := range cases {
		t.Run(string(tc.purpose), func(t *testing.T) {
			manager := newTestManager(t)
			defer manager.Close()

			id, err := manager.Create(tc.purpose, testPassphrase)
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}

			publicKey, err := manager.PublicKey(id)
			if err != nil {
				t.Fatalf("PublicKey() error = %v", err)
			}

			if err := manager.Unlock(id, testPassphrase); err != nil {
				t.Fatalf("Unlock() error = %v", err)
			}

			purpose, err := manager.Purpose(id)
			if err != nil {
				t.Fatalf("Purpose() error = %v", err)
			}
			if purpose != tc.purpose {
				t.Fatalf(
					"Purpose() = %q, want %q",
					purpose,
					tc.purpose,
				)
			}

			message := []byte("PQChain key manager purpose isolation")
			signature, err := manager.Sign(id, message, tc.domain)
			if err != nil {
				t.Fatalf("Sign() error = %v", err)
			}

			pk, err := mldsa.NewPublicKey(publicKey)
			if err != nil {
				t.Fatalf("NewPublicKey() error = %v", err)
			}

			if err := pk.Verify(
				message,
				signature,
				tc.domain,
			); err != nil {
				t.Fatalf("public key verification failed: %v", err)
			}

			for _, other := range allDomains {
				if other == tc.domain {
					continue
				}

				if _, err := manager.Sign(id, message, other); !errors.Is(
					err,
					keystore.ErrPurposeMismatch,
				) {
					t.Fatalf(
						"Sign() with domain %q error = %v, want ErrPurposeMismatch",
						other,
						err,
					)
				}
			}
		})
	}
}

func TestManagerRejectsInsecureDirectoryPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "insecure")

	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}

	// Confirm that the filesystem actually stores the requested mode bits
	// before relying on the manager's permission check.
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode().Perm() != 0755 {
		t.Fatalf(
			"filesystem does not honour mode bits: perm = %04o, want 0755",
			info.Mode().Perm(),
		)
	}

	if _, err := NewManager(dir); !errors.Is(err, ErrInvalidDirectory) {
		t.Fatalf("NewManager() error = %v, want ErrInvalidDirectory", err)
	}
}

// ---------------------------------------------------------------------------
// Key backup and restore.
// ---------------------------------------------------------------------------

// newTestBackupDir creates a secure backup directory.
func newTestBackupDir(t *testing.T) string {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "backup")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf(
			"filesystem does not honour mode bits: perm = %04o, want 0700",
			info.Mode().Perm(),
		)
	}

	return dir
}

// readTestFile reads a file and fails when it cannot be read.
func readTestFile(t *testing.T, path string) []byte {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", path, err)
	}

	return data
}

func TestManagerBackupCreatesBackupFile(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	backupPath := filepath.Join(backupDir, id+".pqk")

	backup := readTestFile(t, backupPath)
	original := readTestFile(t, filepath.Join(manager.dir, id+".pqk"))

	if !bytes.Equal(backup, original) {
		t.Fatal("the backup file differs from the original keystore file")
	}

	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("backup file permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestManagerBackupUnlockedKey(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if !unlocked {
		t.Fatal("the backup changed the lock state of the key")
	}

	backup := readTestFile(t, filepath.Join(backupDir, id+".pqk"))
	original := readTestFile(t, filepath.Join(manager.dir, id+".pqk"))

	if !bytes.Equal(backup, original) {
		t.Fatal("the backup of an unlocked key is not the encrypted file")
	}
}

func TestManagerBackupKeepsOriginalFile(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	path := filepath.Join(manager.dir, id+".pqk")
	before := readTestFile(t, path)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	beforeTime := info.ModTime()

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	after := readTestFile(t, path)
	if !bytes.Equal(before, after) {
		t.Fatal("the backup changed the original keystore file")
	}

	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(beforeTime) {
		t.Fatal("the backup changed the modification time of the original file")
	}
}

func TestManagerBackupRejectsExistingBackup(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	backupPath := filepath.Join(backupDir, id+".pqk")
	before := readTestFile(t, backupPath)

	err := manager.Backup(id, backupDir)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("Backup() error = %v, want os.ErrExist", err)
	}

	after := readTestFile(t, backupPath)
	if !bytes.Equal(before, after) {
		t.Fatal("the rejected backup changed the existing backup file")
	}
}

func TestManagerBackupRejectsInvalidBackupDirectory(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)

	t.Run("empty path", func(t *testing.T) {
		if err := manager.Backup(id, ""); !errors.Is(err, ErrInvalidBackupDirectory) {
			t.Fatalf("Backup() error = %v, want ErrInvalidBackupDirectory", err)
		}
	})

	t.Run("missing directory", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing")
		if err := manager.Backup(id, missing); !errors.Is(err, ErrInvalidBackupDirectory) {
			t.Fatalf("Backup() error = %v, want ErrInvalidBackupDirectory", err)
		}
	})

	t.Run("symbolic link", func(t *testing.T) {
		target := newTestBackupDir(t)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		err := manager.Backup(id, link)
		if !errors.Is(err, ErrInvalidBackupDirectory) {
			t.Fatalf("Backup() error = %v, want ErrInvalidBackupDirectory", err)
		}
		if !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("Backup() error = %v, want a symbolic link error", err)
		}
	})

	t.Run("not a directory", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		err := manager.Backup(id, file)
		if !errors.Is(err, ErrInvalidBackupDirectory) {
			t.Fatalf("Backup() error = %v, want ErrInvalidBackupDirectory", err)
		}
		if !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("Backup() error = %v, want a not-a-directory error", err)
		}
	})

	t.Run("insecure permissions", func(t *testing.T) {
		insecure := filepath.Join(t.TempDir(), "insecure")
		if err := os.Mkdir(insecure, 0755); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(insecure)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0755 {
			t.Fatalf(
				"filesystem does not honour mode bits: perm = %04o, want 0755",
				info.Mode().Perm(),
			)
		}
		if err := manager.Backup(id, insecure); !errors.Is(err, ErrInvalidBackupDirectory) {
			t.Fatalf("Backup() error = %v, want ErrInvalidBackupDirectory", err)
		}
	})
}

func TestManagerBackupRejectsInvalidID(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	backupDir := newTestBackupDir(t)

	invalidIDs := []string{
		"",
		"00",
		"0000000000000000000000000000000g",
		"0000000000000000000000000000000A",
	}

	for _, id := range invalidIDs {
		t.Run(id, func(t *testing.T) {
			if err := manager.Backup(id, backupDir); !errors.Is(err, ErrInvalidID) {
				t.Fatalf("Backup() error = %v, want ErrInvalidID", err)
			}
		})
	}
}

func TestManagerBackupMissingKeyFile(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	backupDir := newTestBackupDir(t)

	id := "0123456789abcdef0123456789abcdef"
	if _, err := os.Stat(filepath.Join(manager.dir, id+".pqk")); err == nil {
		t.Fatal("test precondition failed: the keystore file already exists")
	}

	if err := manager.Backup(id, backupDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Backup() error = %v, want os.ErrNotExist", err)
	}
}

func TestManagerRestoreRestoresKeyFile(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	if err := os.Remove(filepath.Join(manager.dir, id+".pqk")); err != nil {
		t.Fatal(err)
	}

	if err := manager.Restore(backupDir, id, keystore.PurposeTransaction); err != nil {
		t.Fatalf("Restore() error = %v", err)
	}

	restored := readTestFile(t, filepath.Join(manager.dir, id+".pqk"))
	backup := readTestFile(t, filepath.Join(backupDir, id+".pqk"))

	if !bytes.Equal(restored, backup) {
		t.Fatal("the restored file differs from the backup file")
	}

	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("the restored key must stay locked")
	}

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	if err := manager.Lock(id); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}

	err = manager.Unlock(id, []byte("incorrect-passphrase"))
	if !errors.Is(err, keystore.ErrDecryptFailed) {
		t.Fatalf("Unlock() error = %v, want ErrDecryptFailed", err)
	}
}

func TestManagerRestoreKeepsBackupFile(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	backup := readTestFile(t, filepath.Join(backupDir, id+".pqk"))

	if err := os.Remove(filepath.Join(manager.dir, id+".pqk")); err != nil {
		t.Fatal(err)
	}

	if err := manager.Restore(backupDir, id, keystore.PurposeTransaction); err != nil {
		t.Fatalf("Restore() error = %v", err)
	}

	after := readTestFile(t, filepath.Join(backupDir, id+".pqk"))
	if !bytes.Equal(backup, after) {
		t.Fatal("the restore changed the backup file")
	}
}

func TestManagerRestoreRejectsPurposeMismatch(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	if err := os.Remove(filepath.Join(manager.dir, id+".pqk")); err != nil {
		t.Fatal(err)
	}

	err := manager.Restore(backupDir, id, keystore.PurposeContract)
	if !errors.Is(err, keystore.ErrPurposeMismatch) {
		t.Fatalf("Restore() error = %v, want ErrPurposeMismatch", err)
	}

	if _, err := os.Stat(filepath.Join(manager.dir, id+".pqk")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the rejected restore created a key file: %v", err)
	}
}

func TestManagerRestoreRejectsExistingKeyFile(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	before := readTestFile(t, filepath.Join(manager.dir, id+".pqk"))

	err := manager.Restore(backupDir, id, keystore.PurposeTransaction)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("Restore() error = %v, want os.ErrExist", err)
	}

	after := readTestFile(t, filepath.Join(manager.dir, id+".pqk"))
	if !bytes.Equal(before, after) {
		t.Fatal("the rejected restore changed the existing key file")
	}
}

func TestManagerRestoreRejectsIDMismatch(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	idA := createTestKey(t, manager)

	idB, err := manager.Create(keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	backupDir := newTestBackupDir(t)

	if err := manager.Backup(idA, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	// The backup of another key is stored under the identifier of this key.
	content := readTestFile(t, filepath.Join(backupDir, idA+".pqk"))
	if err := os.WriteFile(filepath.Join(backupDir, idB+".pqk"), content, 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(manager.dir, idB+".pqk")); err != nil {
		t.Fatal(err)
	}

	err = manager.Restore(backupDir, idB, keystore.PurposeTransaction)
	if !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("Restore() error = %v, want ErrKeyIDMismatch", err)
	}

	if _, err := os.Stat(filepath.Join(manager.dir, idB+".pqk")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the rejected restore created a key file: %v", err)
	}
}

func TestManagerRestoreRejectsCorruptBackup(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := os.WriteFile(
		filepath.Join(backupDir, id+".pqk"),
		[]byte("not a keystore"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(manager.dir, id+".pqk")); err != nil {
		t.Fatal(err)
	}

	if err := manager.Restore(backupDir, id, keystore.PurposeTransaction); err == nil {
		t.Fatal("Restore() succeeded with a corrupt backup file")
	}

	if _, err := os.Stat(filepath.Join(manager.dir, id+".pqk")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the rejected restore created a key file: %v", err)
	}
}

func TestManagerBackupAndRestoreRejectClosedManager(t *testing.T) {
	manager := newTestManager(t)

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if err := manager.Backup(id, backupDir); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Backup() error = %v, want ErrManagerClosed", err)
	}

	err := manager.Restore(backupDir, id, keystore.PurposeTransaction)
	if !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Restore() error = %v, want ErrManagerClosed", err)
	}
}

func TestManagerBackupRejectsIDMismatch(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	idA := createTestKey(t, manager)

	idB, err := manager.Create(keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// The file that belongs to idB holds the keystore of idA.
	pathB := filepath.Join(manager.dir, idB+".pqk")
	if err := os.Remove(pathB); err != nil {
		t.Fatal(err)
	}

	content := readTestFile(t, filepath.Join(manager.dir, idA+".pqk"))
	if err := os.WriteFile(pathB, content, 0600); err != nil {
		t.Fatal(err)
	}

	backupDir := newTestBackupDir(t)

	err = manager.Backup(idB, backupDir)
	if !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("Backup() error = %v, want ErrKeyIDMismatch", err)
	}

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("the rejected backup wrote %d files", len(entries))
	}
}

func TestManagerRestoreLocksUnlockedKey(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	if err := os.Remove(filepath.Join(manager.dir, id+".pqk")); err != nil {
		t.Fatal(err)
	}

	if err := manager.Restore(backupDir, id, keystore.PurposeTransaction); err != nil {
		t.Fatalf("Restore() error = %v", err)
	}

	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("the restored key must be locked")
	}
}

// ---------------------------------------------------------------------------
// Published destinations.
// ---------------------------------------------------------------------------

func TestManagerRestoreDestroysUnlockedKeyOnPublishedError(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	// The key file is removed, the restore publishes it again.
	if err := os.Remove(filepath.Join(manager.dir, id+".pqk")); err != nil {
		t.Fatal(err)
	}

	publishedErr := errors.New("injected publish failure")

	original := saveKeystore
	saveKeystore = func(path string, file *keystore.File) error {
		// The destination is published, the save reports an error.
		if err := os.WriteFile(path, []byte("published"), 0600); err != nil {
			return err
		}
		return fmt.Errorf(
			"keystore save: destination published: %w: %w",
			keystore.ErrPublished,
			publishedErr,
		)
	}
	defer func() {
		saveKeystore = original
	}()

	err := manager.Restore(backupDir, id, keystore.PurposeTransaction)
	if err == nil {
		t.Fatal("Restore() succeeded although the save reported an error")
	}
	if !errors.Is(err, keystore.ErrPublished) {
		t.Fatalf("Restore() error = %v, want ErrPublished", err)
	}
	if !errors.Is(err, publishedErr) {
		t.Fatalf("Restore() error = %v, want the injected error", err)
	}

	// The destination file was published.
	if _, err := os.Stat(filepath.Join(manager.dir, id+".pqk")); err != nil {
		t.Fatalf("the restored key file is missing: %v", err)
	}

	// The in-memory key must not stay unlocked.
	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("the in-memory key was not destroyed after a published restore")
	}
}

func TestManagerRestoreKeepsUnlockedKeyOnOrdinaryError(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)
	backupDir := newTestBackupDir(t)

	if err := manager.Backup(id, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	saveErr := errors.New("injected save failure")

	original := saveKeystore
	saveKeystore = func(path string, file *keystore.File) error {
		// Nothing is published, the save fails before the destination
		// exists.
		return saveErr
	}
	defer func() {
		saveKeystore = original
	}()

	err := manager.Restore(backupDir, id, keystore.PurposeTransaction)
	if err == nil {
		t.Fatal("Restore() succeeded although the save failed")
	}
	if !errors.Is(err, saveErr) {
		t.Fatalf("Restore() error = %v, want the injected error", err)
	}
	if errors.Is(err, keystore.ErrPublished) {
		t.Fatalf("Restore() error = %v, must not report a published destination", err)
	}

	// The in-memory key must be kept, nothing was published.
	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if !unlocked {
		t.Fatal("the in-memory key was destroyed although nothing was published")
	}

	if _, err := manager.Sign(id, []byte("message"), domain.Transaction); err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
}

// TestManagerParameterSetReportsTheKeyIdentity checks that the manager
// reports the parameter set of a key, and that the report of an unlocked key
// and the report of a locked key agree.
//
// An unlocked key reports the identity of its key material. A locked key has
// no decrypted key material, so it reports the declaration of its keystore
// file.
func TestManagerParameterSetReportsTheKeyIdentity(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)

	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("test precondition failed: the key is already unlocked")
	}

	// The report of a locked key is the declaration of the keystore file.
	locked, err := manager.ParameterSet(id)
	if err != nil {
		t.Fatalf("ParameterSet() on a locked key error = %v", err)
	}

	if locked != mldsa.ParameterSetMLDSA65 {
		t.Fatalf(
			"the locked parameter set is 0x%02x, want 0x%02x",
			uint8(locked),
			uint8(mldsa.ParameterSetMLDSA65),
		)
	}

	if !locked.Valid() {
		t.Fatal("the reported parameter set is not valid")
	}

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	// The report of an unlocked key is the identity of its key material.
	current, err := manager.ParameterSet(id)
	if err != nil {
		t.Fatalf("ParameterSet() on an unlocked key error = %v", err)
	}

	if current != locked {
		t.Fatalf(
			"the unlocked parameter set is 0x%02x and the locked one is 0x%02x",
			uint8(current),
			uint8(locked),
		)
	}

	if current != mldsa.ParameterSetMLDSA65 {
		t.Fatalf(
			"the unlocked parameter set is 0x%02x, want 0x%02x",
			uint8(current),
			uint8(mldsa.ParameterSetMLDSA65),
		)
	}
}

// TestManagerParameterSetRejectsUnknownKey checks that the manager reports
// a missing key and a closed manager, and that it never panics.
func TestManagerParameterSetRejectsUnknownKey(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	missing := "0123456789abcdef0123456789abcdef"

	if _, err := os.Stat(filepath.Join(manager.dir, missing+".pqk")); err == nil {
		t.Fatal("test precondition failed: the keystore file already exists")
	}

	_, err := manager.ParameterSet(missing)
	if err == nil {
		t.Fatal("ParameterSet() succeeded for a missing key")
	}

	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("ParameterSet() error = %v, want ErrKeyNotFound", err)
	}

	// The report of a missing key keeps the error chain of the keystore
	// loader, so a caller recognizes a missing file as well.
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ParameterSet() error = %v, want os.ErrNotExist", err)
	}

	if _, err := manager.ParameterSet("not-an-id"); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("ParameterSet() error = %v, want ErrInvalidID", err)
	}

	// A nil manager must not panic.
	var nilManager *Manager

	if _, err := nilManager.ParameterSet(missing); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("ParameterSet() error = %v, want ErrManagerClosed", err)
	}

	id := createTestKey(t, manager)

	// A closed manager must not report an identity.
	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if _, err := manager.ParameterSet(id); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("ParameterSet() error = %v, want ErrManagerClosed", err)
	}
}

// TestManagerParameterSetRejectsUnknownAlgorithmDeclaration checks that a
// keystore file whose algorithm declaration the parameter set registry does
// not hold is rejected.
func TestManagerParameterSetRejectsUnknownAlgorithmDeclaration(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)

	path := filepath.Join(manager.dir, id+".pqk")

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	modified := strings.Replace(
		string(content),
		`"algorithm":"ml-dsa-65"`,
		`"algorithm":"ml-dsa-87"`,
		1,
	)

	if modified == string(content) {
		t.Fatal("test precondition failed: the algorithm declaration was not found")
	}

	if err := os.WriteFile(path, []byte(modified), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	_, err = manager.ParameterSet(id)
	if err == nil {
		t.Fatal("ParameterSet() succeeded for an unknown algorithm declaration")
	}

	if !errors.Is(err, keystore.ErrUnsupportedAlgorithm) {
		t.Fatalf(
			"ParameterSet() error = %v, want keystore.ErrUnsupportedAlgorithm",
			err,
		)
	}
}

// TestManagerParameterSetDoesNotChangeTheKeyState checks that the report of
// a key neither decrypts the keystore file nor changes the state of the key.
func TestManagerParameterSetDoesNotChangeTheKeyState(t *testing.T) {
	manager := newTestManager(t)
	defer manager.Close()

	id := createTestKey(t, manager)

	path := filepath.Join(manager.dir, id+".pqk")

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	if _, err := manager.ParameterSet(id); err != nil {
		t.Fatalf("ParameterSet() error = %v", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	if !bytes.Equal(before, after) {
		t.Fatal("the report of the parameter set changed the keystore file")
	}

	// The report must not unlock the key.
	unlocked, err := manager.IsUnlocked(id)
	if err != nil {
		t.Fatalf("IsUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("the report of the parameter set unlocked the key")
	}

	if err := manager.Unlock(id, testPassphrase); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	if _, err := manager.ParameterSet(id); err != nil {
		t.Fatalf("ParameterSet() error = %v", err)
	}

	// The key must still be usable after the report.
	if _, err := manager.Sign(
		id,
		[]byte("PQChain key manager parameter set test"),
		domain.Transaction,
	); err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
}
