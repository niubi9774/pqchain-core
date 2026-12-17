package account

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// testAccountID is a well-formed but never persisted account ID.
	testAccountID = "0123456789abcdef0123456789abcdef"

	// canonicalCreatedAt is a canonical RFC3339Nano UTC timestamp.
	canonicalCreatedAt = "2026-01-01T00:00:00Z"

	// testKeyIDs are well-formed lowercase hexadecimal key IDs.
	testTransactionKeyID = "11111111111111111111111111111111"
	testContractKeyID    = "22222222222222222222222222222222"
	testRotationKeyID    = "33333333333333333333333333333333"
)

func newTestManager(t *testing.T) *Manager {
	t.Helper()

	manager, err := NewManager(filepath.Join(t.TempDir(), "accounts"))
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	t.Cleanup(func() {
		_ = manager.Close()
	})

	return manager
}

// validAccountJSON returns the canonical JSON encoding of a valid account.
func validAccountJSON(t *testing.T, id, createdAt string) []byte {
	t.Helper()

	data, err := marshalAccount(&Account{
		Format:    FormatName,
		Version:   FileFormatVersion,
		ID:        id,
		CreatedAt: createdAt,
	})
	if err != nil {
		t.Fatalf("marshalAccount() error = %v", err)
	}

	return data
}

// writeAccountFile writes raw bytes as an account file with an exact mode.
func writeAccountFile(t *testing.T, dir, id string, data []byte, perm os.FileMode) string {
	t.Helper()

	path := filepath.Join(dir, id+".pqa")

	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatal(err)
	}

	// WriteFile applies the process umask; force the exact mode so that
	// permission assertions are deterministic.
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}

	return path
}

// mutateJSON replaces the first occurrence of old and fails if it is absent.
func mutateJSON(t *testing.T, base, old, replacement string) string {
	t.Helper()

	if !strings.Contains(base, old) {
		t.Fatalf("test fixture does not contain %q", old)
	}

	return strings.Replace(base, old, replacement, 1)
}

func TestNewManagerCreatesDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "accounts")

	manager, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer manager.Close()

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}

	if !info.IsDir() {
		t.Fatal("NewManager did not create a directory")
	}

	perm := info.Mode().Perm()
	if perm&0077 != 0 {
		t.Fatalf("directory mode = %04o, want no group or other access", perm)
	}
	if perm&0700 != 0700 {
		t.Fatalf("directory mode = %04o, want owner rwx", perm)
	}
}

func TestNewManagerRejectsEmptyPath(t *testing.T) {
	manager, err := NewManager("")
	if manager != nil {
		t.Fatal("NewManager returned a Manager for an empty path")
	}
	if !errors.Is(err, ErrInvalidDirectory) {
		t.Fatalf("NewManager() error = %v, want ErrInvalidDirectory", err)
	}
}

func TestNewManagerAcceptsExistingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "accounts")

	first, err := NewManager(dir)
	if err != nil {
		t.Fatalf("first NewManager() error = %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	second, err := NewManager(dir)
	if err != nil {
		t.Fatalf("second NewManager() error = %v", err)
	}
	defer second.Close()
}

func TestCreateAccount(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if account == nil {
		t.Fatal("Create() returned a nil Account")
	}

	if len(account.ID) != IDSize*2 {
		t.Fatalf("ID length = %d, want %d", len(account.ID), IDSize*2)
	}

	decoded, err := hex.DecodeString(account.ID)
	if err != nil {
		t.Fatalf("ID is not valid hexadecimal: %v", err)
	}
	if len(decoded) != IDSize {
		t.Fatalf("decoded ID length = %d, want %d", len(decoded), IDSize)
	}
	if hex.EncodeToString(decoded) != account.ID {
		t.Fatal("ID is not canonical lowercase hexadecimal")
	}
	if strings.ToLower(account.ID) != account.ID {
		t.Fatal("ID contains uppercase characters")
	}

	if account.Format != FormatName {
		t.Fatalf("Format = %q, want %q", account.Format, FormatName)
	}
	if account.Version != FileFormatVersion {
		t.Fatalf("Version = %d, want %d", account.Version, FileFormatVersion)
	}

	created, err := time.Parse(time.RFC3339Nano, account.CreatedAt)
	if err != nil {
		t.Fatalf("CreatedAt is not RFC3339Nano: %v", err)
	}
	if created.Location() != time.UTC {
		t.Fatal("CreatedAt is not in UTC")
	}
	if created.Format(time.RFC3339Nano) != account.CreatedAt {
		t.Fatal("CreatedAt is not canonical")
	}

	if account.Keys.Transaction != "" ||
		account.Keys.Contract != "" ||
		account.Keys.KeyRotation != "" {
		t.Fatal("a new account must not reference any key")
	}

	if err := account.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	path := filepath.Join(manager.dir, account.ID+".pqa")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("account file mode = %04o, want 0600", perm)
	}
}

func TestCreateAccountGeneratesUniqueIDs(t *testing.T) {
	manager := newTestManager(t)

	const accounts = 16

	seen := make(map[string]bool, accounts)

	for i := 0; i < accounts; i++ {
		account, err := manager.Create()
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		if seen[account.ID] {
			t.Fatalf("duplicate account ID %q", account.ID)
		}
		seen[account.ID] = true
	}
}

func TestGetAccount(t *testing.T) {
	manager := newTestManager(t)

	created, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	loaded, err := manager.Get(created.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if loaded == nil {
		t.Fatal("Get() returned a nil Account")
	}

	if loaded.ID != created.ID {
		t.Fatalf("ID = %q, want %q", loaded.ID, created.ID)
	}
	if loaded.Format != created.Format {
		t.Fatalf("Format = %q, want %q", loaded.Format, created.Format)
	}
	if loaded.Version != created.Version {
		t.Fatalf("Version = %d, want %d", loaded.Version, created.Version)
	}
	if loaded.CreatedAt != created.CreatedAt {
		t.Fatalf("CreatedAt = %q, want %q", loaded.CreatedAt, created.CreatedAt)
	}
	if loaded.Keys != created.Keys {
		t.Fatal("Key references differ")
	}
}

func TestGetAccountAfterManagerReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "accounts")

	first, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	created, err := first.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	second, err := NewManager(dir)
	if err != nil {
		t.Fatalf("second NewManager() error = %v", err)
	}
	defer second.Close()

	loaded, err := second.Get(created.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if loaded.ID != created.ID {
		t.Fatalf("ID = %q, want %q", loaded.ID, created.ID)
	}
	if loaded.CreatedAt != created.CreatedAt {
		t.Fatalf("CreatedAt = %q, want %q", loaded.CreatedAt, created.CreatedAt)
	}
}

func TestListAccountsInDeterministicOrder(t *testing.T) {
	manager := newTestManager(t)

	const accounts = 8

	expected := make([]string, 0, accounts)

	for i := 0; i < accounts; i++ {
		account, err := manager.Create()
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		expected = append(expected, account.ID)
	}

	sort.Strings(expected)

	listed, err := manager.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(listed) != accounts {
		t.Fatalf("List() returned %d accounts, want %d", len(listed), accounts)
	}

	for i, account := range listed {
		if account.ID != expected[i] {
			t.Fatalf("List()[%d].ID = %q, want %q", i, account.ID, expected[i])
		}
	}

	// A second call must return the same order.
	again, err := manager.List()
	if err != nil {
		t.Fatalf("second List() error = %v", err)
	}
	if len(again) != len(listed) {
		t.Fatalf("second List() returned %d accounts, want %d", len(again), len(listed))
	}
	for i := range again {
		if again[i].ID != listed[i].ID {
			t.Fatalf("List() is not stable at index %d", i)
		}
	}
}

func TestListAccountsIgnoresNonAccountFiles(t *testing.T) {
	manager := newTestManager(t)

	if err := os.WriteFile(
		filepath.Join(manager.dir, "notes.txt"),
		[]byte("notes"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	listed, err := manager.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(listed) != 0 {
		t.Fatalf("List() returned %d accounts, want 0", len(listed))
	}
}

func TestDeleteAccount(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	path := filepath.Join(manager.dir, account.ID+".pqa")

	if err := manager.Delete(account.ID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("account file still exists after Delete(): %v", err)
	}

	_, err = manager.Get(account.ID)
	if err == nil {
		t.Fatal("Get() succeeded after Delete()")
	}
	if !IsNotExist(err) {
		t.Fatalf("Get() error = %v, want a not-exist error", err)
	}

	listed, err := manager.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(listed) != 0 {
		t.Fatalf("List() returned %d accounts, want 0", len(listed))
	}
}

func TestDeleteMissingAccount(t *testing.T) {
	manager := newTestManager(t)

	err := manager.Delete(testAccountID)
	if err == nil {
		t.Fatal("Delete() succeeded for a missing account")
	}
	if !IsNotExist(err) {
		t.Fatalf("Delete() error = %v, want a not-exist error", err)
	}
}

func TestRejectsInvalidIDs(t *testing.T) {
	manager := newTestManager(t)

	invalidIDs := []string{
		"",
		"00",
		"0123456789abcdef0123456789abcde",
		"0123456789abcdef0123456789abcdeff",
		"0123456789ABCDEF0123456789ABCDEF",
		"0123456789abcdef0123456789abcdeg",
		"../../../../etc/passwd",
		"0123456789abcdef0123456789abcdef/../../escape",
	}

	for _, id := range invalidIDs {
		t.Run(id, func(t *testing.T) {
			if _, err := manager.Get(id); !errors.Is(err, ErrInvalidID) {
				t.Fatalf("Get(%q) error = %v, want ErrInvalidID", id, err)
			}

			if err := manager.Delete(id); !errors.Is(err, ErrInvalidID) {
				t.Fatalf("Delete(%q) error = %v, want ErrInvalidID", id, err)
			}
		})
	}
}

func TestRejectsMalformedAccountFiles(t *testing.T) {
	base := string(validAccountJSON(t, testAccountID, canonicalCreatedAt))

	tests := []struct {
		name   string
		data   string
		target error
	}{
		{
			name:   "truncated JSON",
			data:   `{"format":`,
			target: ErrInvalidAccount,
		},
		{
			name:   "top-level array",
			data:   `[]`,
			target: ErrInvalidAccount,
		},
		{
			name:   "top-level null",
			data:   `null`,
			target: ErrInvalidAccount,
		},
		{
			name:   "unknown top-level member",
			data:   mutateJSON(t, base, `{"format":`, `{"unexpected":true,"format":`),
			target: ErrInvalidAccount,
		},
		{
			name:   "unknown nested member",
			data:   mutateJSON(t, base, `"keys":{`, `"keys":{"unexpected":true,`),
			target: ErrInvalidAccount,
		},
		{
			name:   "duplicate top-level member",
			data:   mutateJSON(t, base, `{"format":`, `{"format":"pqchain-account","format":`),
			target: ErrInvalidAccount,
		},
		{
			name:   "duplicate nested member",
			data:   mutateJSON(t, base, `"keys":{"transaction":`, `"keys":{"transaction":"","transaction":`),
			target: ErrInvalidAccount,
		},
		{
			name:   "invalid UTF-8",
			data:   mutateJSON(t, base, canonicalCreatedAt, "2026-01-01T00:00:00\xffZ"),
			target: ErrInvalidAccount,
		},
		{
			name:   "trailing JSON value",
			data:   base + `{}`,
			target: ErrInvalidAccount,
		},
		{
			name:   "invalid format",
			data:   mutateJSON(t, base, `"format":"pqchain-account"`, `"format":"other"`),
			target: ErrInvalidAccount,
		},
		{
			name:   "unsupported version",
			data:   mutateJSON(t, base, `"version":1`, `"version":2`),
			target: ErrUnsupportedVersion,
		},
		{
			name:   "missing creation time",
			data:   mutateJSON(t, base, `"created_at":"2026-01-01T00:00:00Z"`, `"created_at":""`),
			target: ErrInvalidAccount,
		},
		{
			name:   "non-canonical creation time",
			data:   mutateJSON(t, base, `"created_at":"2026-01-01T00:00:00Z"`, `"created_at":"2026-01-01T00:00:00.000000000Z"`),
			target: ErrInvalidAccount,
		},
		{
			name:   "non-UTC creation time",
			data:   mutateJSON(t, base, `"created_at":"2026-01-01T00:00:00Z"`, `"created_at":"2026-01-01T00:00:00+02:00"`),
			target: ErrInvalidAccount,
		},
		{
			name:   "invalid key association",
			data:   mutateJSON(t, base, `"transaction":""`, `"transaction":"0123456789ABCDEF0123456789ABCDEF"`),
			target: ErrInvalidAccount,
		},
		{
			name: "duplicate key association",
			data: mutateJSON(t,
				mutateJSON(t, base, `"transaction":""`, `"transaction":"0123456789abcdef0123456789abcdef"`),
				`"contract":""`,
				`"contract":"0123456789abcdef0123456789abcdef"`,
			),
			target: ErrInvalidAccount,
		},
		{
			name:   "invalid account ID",
			data:   mutateJSON(t, base, testAccountID, "not-a-valid-account-id"),
			target: ErrInvalidAccount,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "accounts")

			manager, err := NewManager(dir)
			if err != nil {
				t.Fatalf("NewManager() error = %v", err)
			}
			defer manager.Close()

			writeAccountFile(t, dir, testAccountID, []byte(tt.data), 0600)

			account, err := manager.Get(testAccountID)
			if account != nil {
				t.Fatal("Get() returned an Account for a malformed file")
			}
			if !errors.Is(err, tt.target) {
				t.Fatalf("Get() error = %v, want %v", err, tt.target)
			}
		})
	}
}

func TestRejectsStoredIDMismatch(t *testing.T) {
	manager := newTestManager(t)

	other := "fedcba9876543210fedcba9876543210"
	writeAccountFile(
		t,
		manager.dir,
		testAccountID,
		validAccountJSON(t, other, canonicalCreatedAt),
		0600,
	)

	account, err := manager.Get(testAccountID)
	if account != nil {
		t.Fatal("Get() returned an Account whose stored ID differs")
	}
	if !errors.Is(err, ErrInvalidAccount) {
		t.Fatalf("Get() error = %v, want ErrInvalidAccount", err)
	}
}

func TestRejectsOversizedAccountFile(t *testing.T) {
	manager := newTestManager(t)

	writeAccountFile(
		t,
		manager.dir,
		testAccountID,
		bytes.Repeat([]byte{' '}, MaxFileSize+1),
		0600,
	)

	account, err := manager.Get(testAccountID)
	if account != nil {
		t.Fatal("Get() returned an Account for an oversized file")
	}
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("Get() error = %v, want ErrFileTooLarge", err)
	}
}

func TestRejectsSymlinkAccountFile(t *testing.T) {
	manager := newTestManager(t)

	target := filepath.Join(manager.dir, "target.bin")
	if err := os.WriteFile(
		target,
		validAccountJSON(t, testAccountID, canonicalCreatedAt),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(manager.dir, testAccountID+".pqa")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	account, err := manager.Get(testAccountID)
	if account != nil {
		t.Fatal("Get() returned an Account for a symbolic link")
	}
	if !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("Get() error = %v, want ErrStorageSymlink", err)
	}
}

func TestRejectsNonRegularAccountFile(t *testing.T) {
	manager := newTestManager(t)

	path := filepath.Join(manager.dir, testAccountID+".pqa")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}

	account, err := manager.Get(testAccountID)
	if account != nil {
		t.Fatal("Get() returned an Account for a non-regular file")
	}
	if !errors.Is(err, ErrStorageNotRegular) {
		t.Fatalf("Get() error = %v, want ErrStorageNotRegular", err)
	}
}

func TestRejectsInsecureAccountFilePermissions(t *testing.T) {
	manager := newTestManager(t)

	path := writeAccountFile(
		t,
		manager.dir,
		testAccountID,
		validAccountJSON(t, testAccountID, canonicalCreatedAt),
		0644,
	)

	// Confirm the filesystem actually stores the requested mode bits
	// before relying on the manager's permission check.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf(
			"filesystem does not honour mode bits: perm = %04o, want 0644",
			info.Mode().Perm(),
		)
	}

	account, err := manager.Get(testAccountID)
	if account != nil {
		t.Fatal("Get() returned an Account for an insecurely permissioned file")
	}
	if !errors.Is(err, ErrInsecureFileMode) {
		t.Fatalf("Get() error = %v, want ErrInsecureFileMode", err)
	}
}

func TestRejectsSymlinkDirectory(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	link := filepath.Join(root, "link")

	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	manager, err := NewManager(link)
	if manager != nil {
		t.Fatal("NewManager() returned a Manager for a symbolic link")
	}
	if !errors.Is(err, ErrInvalidDirectory) {
		t.Fatalf("NewManager() error = %v, want ErrInvalidDirectory", err)
	}
}

func TestRejectsInsecureDirectoryPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "insecure")

	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}

	// Confirm the filesystem actually stores the requested mode bits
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

	manager, err := NewManager(dir)
	if manager != nil {
		t.Fatal("NewManager() returned a Manager for an insecure directory")
	}
	if !errors.Is(err, ErrInvalidDirectory) {
		t.Fatalf("NewManager() error = %v, want ErrInvalidDirectory", err)
	}
}

func TestClosedManagerRejectsOperations(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if _, err := manager.Create(); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Create() error = %v, want ErrManagerClosed", err)
	}
	if _, err := manager.Get(account.ID); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Get() error = %v, want ErrManagerClosed", err)
	}
	if _, err := manager.List(); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("List() error = %v, want ErrManagerClosed", err)
	}
	if _, err := manager.UpdateKeys(account.ID, KeyReferences{}); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("UpdateKeys() error = %v, want ErrManagerClosed", err)
	}
	if err := manager.Delete(account.ID); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Delete() error = %v, want ErrManagerClosed", err)
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	manager := newTestManager(t)

	if err := manager.Close(); err != nil {
		t.Fatalf("first Close() error = %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("third Close() error = %v", err)
	}
}

func TestConcurrentAccountOperations(t *testing.T) {
	manager := newTestManager(t)

	const workers = 8

	// Accounts read by the concurrent phase.
	readable := make([]string, 0, workers)
	for i := 0; i < workers; i++ {
		account, err := manager.Create()
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		readable = append(readable, account.ID)
	}

	// Accounts removed by the concurrent phase.
	deletable := make([]string, 0, workers)
	for i := 0; i < workers; i++ {
		account, err := manager.Create()
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		deletable = append(deletable, account.ID)
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers*4)

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			if _, err := manager.Create(); err != nil {
				errs <- fmt.Errorf("concurrent Create: %w", err)
			}
		}()
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func(id string) {
			defer wg.Done()

			if _, err := manager.Get(id); err != nil {
				errs <- fmt.Errorf("concurrent Get: %w", err)
			}
		}(readable[i])
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			if _, err := manager.List(); err != nil {
				errs <- fmt.Errorf("concurrent List: %w", err)
			}
		}()
	}

	for _, id := range deletable {
		wg.Add(1)

		go func(id string) {
			defer wg.Done()

			if err := manager.Delete(id); err != nil {
				errs <- fmt.Errorf("concurrent Delete: %w", err)
			}
		}(id)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}
}

func TestDeleteAffectsOnlyTheAccountFile(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	siblings := map[string][]byte{
		"notes.txt":                            []byte("unrelated notes"),
		testAccountID + ".pqk":                 []byte("unrelated keystore"),
		"fedcba9876543210fedcba9876543210.pqm": []byte("unrelated metadata"),
	}

	for name, content := range siblings {
		path := filepath.Join(manager.dir, name)
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
	}

	if err := manager.Delete(account.ID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	for name, content := range siblings {
		got, err := os.ReadFile(filepath.Join(manager.dir, name))
		if err != nil {
			t.Fatalf("ReadFile(%q) error = %v", name, err)
		}
		if string(got) != string(content) {
			t.Fatalf("sibling %q was modified: got %q, want %q", name, got, content)
		}
	}

	if _, err := os.Lstat(
		filepath.Join(manager.dir, account.ID+".pqa"),
	); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("account file still exists after Delete(): %v", err)
	}
}

func TestUpdateKeysWithEmptyReferences(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	updated, err := manager.UpdateKeys(account.ID, KeyReferences{})
	if err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}
	if updated == nil {
		t.Fatal("UpdateKeys() returned a nil Account")
	}

	if updated.Keys != (KeyReferences{}) {
		t.Fatalf("Keys = %+v, want empty references", updated.Keys)
	}
	if updated.ID != account.ID {
		t.Fatalf("ID = %q, want %q", updated.ID, account.ID)
	}

	loaded, err := manager.Get(account.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if loaded.Keys != (KeyReferences{}) {
		t.Fatalf("stored Keys = %+v, want empty references", loaded.Keys)
	}
}

func TestUpdateKeysTransactionOnly(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	updated, err := manager.UpdateKeys(account.ID, KeyReferences{
		Transaction: testTransactionKeyID,
	})
	if err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	if updated.Keys.Transaction != testTransactionKeyID {
		t.Fatalf("Transaction = %q, want %q", updated.Keys.Transaction, testTransactionKeyID)
	}
	if updated.Keys.Contract != "" {
		t.Fatalf("Contract = %q, want empty", updated.Keys.Contract)
	}
	if updated.Keys.KeyRotation != "" {
		t.Fatalf("KeyRotation = %q, want empty", updated.Keys.KeyRotation)
	}
}

func TestUpdateKeysForEachPurpose(t *testing.T) {
	tests := []struct {
		name string
		refs KeyReferences
	}{
		{
			name: "transaction",
			refs: KeyReferences{Transaction: testTransactionKeyID},
		},
		{
			name: "contract",
			refs: KeyReferences{Contract: testContractKeyID},
		},
		{
			name: "key rotation",
			refs: KeyReferences{KeyRotation: testRotationKeyID},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager := newTestManager(t)

			account, err := manager.Create()
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}

			updated, err := manager.UpdateKeys(account.ID, tt.refs)
			if err != nil {
				t.Fatalf("UpdateKeys() error = %v", err)
			}

			if updated.Keys != tt.refs {
				t.Fatalf("Keys = %+v, want %+v", updated.Keys, tt.refs)
			}

			loaded, err := manager.Get(account.ID)
			if err != nil {
				t.Fatalf("Get() error = %v", err)
			}
			if loaded.Keys != tt.refs {
				t.Fatalf("stored Keys = %+v, want %+v", loaded.Keys, tt.refs)
			}
		})
	}
}

func TestUpdateKeysAllPurposes(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	refs := KeyReferences{
		Transaction: testTransactionKeyID,
		Contract:    testContractKeyID,
		KeyRotation: testRotationKeyID,
	}

	updated, err := manager.UpdateKeys(account.ID, refs)
	if err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	if updated.Keys != refs {
		t.Fatalf("Keys = %+v, want %+v", updated.Keys, refs)
	}

	loaded, err := manager.Get(account.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if loaded.Keys != refs {
		t.Fatalf("stored Keys = %+v, want %+v", loaded.Keys, refs)
	}
}

func TestUpdateKeysRejectsDuplicateReferences(t *testing.T) {
	tests := []struct {
		name string
		refs KeyReferences
	}{
		{
			name: "transaction and contract",
			refs: KeyReferences{
				Transaction: testTransactionKeyID,
				Contract:    testTransactionKeyID,
			},
		},
		{
			name: "transaction and key rotation",
			refs: KeyReferences{
				Transaction: testTransactionKeyID,
				KeyRotation: testTransactionKeyID,
			},
		},
		{
			name: "contract and key rotation",
			refs: KeyReferences{
				Contract:    testContractKeyID,
				KeyRotation: testContractKeyID,
			},
		},
		{
			name: "all three",
			refs: KeyReferences{
				Transaction: testTransactionKeyID,
				Contract:    testTransactionKeyID,
				KeyRotation: testTransactionKeyID,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager := newTestManager(t)

			account, err := manager.Create()
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}

			updated, err := manager.UpdateKeys(account.ID, tt.refs)
			if err == nil {
				t.Fatal("UpdateKeys() succeeded with duplicate key references")
			}
			if updated != nil {
				t.Fatal("UpdateKeys() returned an Account for invalid references")
			}
			if !errors.Is(err, ErrInvalidAccount) {
				t.Fatalf("UpdateKeys() error = %v, want ErrInvalidAccount", err)
			}

			loaded, err := manager.Get(account.ID)
			if err != nil {
				t.Fatalf("Get() error = %v", err)
			}
			if loaded.Keys != (KeyReferences{}) {
				t.Fatalf("stored Keys = %+v, want empty references", loaded.Keys)
			}
		})
	}
}

func TestUpdateKeysRejectsInvalidReferences(t *testing.T) {
	tests := []struct {
		name string
		refs KeyReferences
	}{
		{
			name: "too short",
			refs: KeyReferences{Transaction: "0123456789abcdef"},
		},
		{
			name: "too long",
			refs: KeyReferences{Transaction: "0123456789abcdef0123456789abcdef0"},
		},
		{
			name: "uppercase transaction",
			refs: KeyReferences{Transaction: "0123456789ABCDEF0123456789ABCDEF"},
		},
		{
			name: "uppercase contract",
			refs: KeyReferences{Contract: "FEDCBA9876543210FEDCBA9876543210"},
		},
		{
			name: "uppercase key rotation",
			refs: KeyReferences{KeyRotation: "0123456789ABCDEF0123456789ABCDEF"},
		},
		{
			name: "non hexadecimal",
			refs: KeyReferences{Transaction: "0123456789abcdefg123456789abcdef"},
		},
		{
			name: "non hexadecimal contract",
			refs: KeyReferences{Contract: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
		},
		{
			name: "non hexadecimal key rotation",
			refs: KeyReferences{KeyRotation: "0123456789abcdef0123456789abcde-"},
		},
		{
			name: "path traversal",
			refs: KeyReferences{Transaction: "../../../../etc/passwd"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager := newTestManager(t)

			account, err := manager.Create()
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}

			updated, err := manager.UpdateKeys(account.ID, tt.refs)
			if err == nil {
				t.Fatal("UpdateKeys() succeeded with an invalid key reference")
			}
			if updated != nil {
				t.Fatal("UpdateKeys() returned an Account for invalid references")
			}
			if !errors.Is(err, ErrInvalidAccount) {
				t.Fatalf("UpdateKeys() error = %v, want ErrInvalidAccount", err)
			}
			if !errors.Is(err, ErrInvalidID) {
				t.Fatalf("UpdateKeys() error = %v, want ErrInvalidID", err)
			}
		})
	}
}

func TestUpdateKeysPreservesAccountMetadata(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	updated, err := manager.UpdateKeys(account.ID, KeyReferences{
		Transaction: testTransactionKeyID,
		Contract:    testContractKeyID,
		KeyRotation: testRotationKeyID,
	})
	if err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	if updated.ID != account.ID {
		t.Fatalf("ID = %q, want %q", updated.ID, account.ID)
	}
	if updated.CreatedAt != account.CreatedAt {
		t.Fatalf("CreatedAt = %q, want %q", updated.CreatedAt, account.CreatedAt)
	}
	if updated.Format != account.Format {
		t.Fatalf("Format = %q, want %q", updated.Format, account.Format)
	}
	if updated.Version != account.Version {
		t.Fatalf("Version = %d, want %d", updated.Version, account.Version)
	}

	loaded, err := manager.Get(account.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if loaded.ID != account.ID {
		t.Fatalf("stored ID = %q, want %q", loaded.ID, account.ID)
	}
	if loaded.CreatedAt != account.CreatedAt {
		t.Fatalf("stored CreatedAt = %q, want %q", loaded.CreatedAt, account.CreatedAt)
	}
}

func TestUpdateKeysIsVisibleThroughGet(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	refs := KeyReferences{Contract: testContractKeyID}

	if _, err := manager.UpdateKeys(account.ID, refs); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	loaded, err := manager.Get(account.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if loaded.Keys != refs {
		t.Fatalf("stored Keys = %+v, want %+v", loaded.Keys, refs)
	}

	listed, err := manager.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("List() returned %d accounts, want 1", len(listed))
	}
	if listed[0].Keys != refs {
		t.Fatalf("listed Keys = %+v, want %+v", listed[0].Keys, refs)
	}
}

func TestUpdateKeysOnClosedManager(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	updated, err := manager.UpdateKeys(account.ID, KeyReferences{
		Transaction: testTransactionKeyID,
	})
	if !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("UpdateKeys() error = %v, want ErrManagerClosed", err)
	}
	if updated != nil {
		t.Fatal("UpdateKeys() returned an Account for a closed manager")
	}
}

func TestUpdateKeysOnNilManager(t *testing.T) {
	var manager *Manager

	updated, err := manager.UpdateKeys(testAccountID, KeyReferences{})
	if !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("UpdateKeys() error = %v, want ErrManagerClosed", err)
	}
	if updated != nil {
		t.Fatal("UpdateKeys() returned an Account for a nil manager")
	}
}

func TestUpdateKeysMissingAccount(t *testing.T) {
	manager := newTestManager(t)

	updated, err := manager.UpdateKeys(testAccountID, KeyReferences{
		Transaction: testTransactionKeyID,
	})
	if err == nil {
		t.Fatal("UpdateKeys() succeeded for a missing account")
	}
	if updated != nil {
		t.Fatal("UpdateKeys() returned an Account for a missing account")
	}
	if !IsNotExist(err) {
		t.Fatalf("UpdateKeys() error = %v, want a not-exist error", err)
	}
}

func TestUpdateKeysRejectsInvalidAccountID(t *testing.T) {
	manager := newTestManager(t)

	updated, err := manager.UpdateKeys("not-a-valid-account-id", KeyReferences{})
	if !errors.Is(err, ErrInvalidID) {
		t.Fatalf("UpdateKeys() error = %v, want ErrInvalidID", err)
	}
	if updated != nil {
		t.Fatal("UpdateKeys() returned an Account for an invalid ID")
	}
}

func TestUpdateKeysInvalidReferencesLeaveFileUnchanged(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	path := filepath.Join(manager.dir, account.ID+".pqa")

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	invalid := []KeyReferences{
		{Transaction: "0123456789abcdef"},
		{Transaction: "0123456789ABCDEF0123456789ABCDEF"},
		{Contract: "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
		{KeyRotation: "0123456789abcdef0123456789abcdef0"},
		{
			Transaction: testTransactionKeyID,
			Contract:    testTransactionKeyID,
		},
	}

	for _, refs := range invalid {
		if _, err := manager.UpdateKeys(account.ID, refs); err == nil {
			t.Fatalf("UpdateKeys() succeeded for invalid references %+v", refs)
		}

		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile() error = %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("account file changed after a rejected update: got %q, want %q", after, before)
		}
	}
}

func TestUpdateKeysReturnsIndependentAccount(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	updated, err := manager.UpdateKeys(account.ID, KeyReferences{
		Transaction: testTransactionKeyID,
	})
	if err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	// Mutating the returned account must not affect the stored account.
	updated.ID = testAccountID
	updated.CreatedAt = canonicalCreatedAt
	updated.Keys = KeyReferences{
		Transaction: testContractKeyID,
		Contract:    testRotationKeyID,
		KeyRotation: testTransactionKeyID,
	}

	loaded, err := manager.Get(account.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if loaded.ID != account.ID {
		t.Fatalf("stored ID = %q, want %q", loaded.ID, account.ID)
	}
	if loaded.CreatedAt != account.CreatedAt {
		t.Fatalf("stored CreatedAt = %q, want %q", loaded.CreatedAt, account.CreatedAt)
	}
	if loaded.Keys.Transaction != testTransactionKeyID {
		t.Fatalf("stored Transaction = %q, want %q", loaded.Keys.Transaction, testTransactionKeyID)
	}
	if loaded.Keys.Contract != "" || loaded.Keys.KeyRotation != "" {
		t.Fatalf("stored Keys = %+v, want only the transaction reference", loaded.Keys)
	}
}

func TestUpdateKeysPersistsAcrossManagerReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "accounts")

	first, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}

	account, err := first.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	refs := KeyReferences{
		Transaction: testTransactionKeyID,
		Contract:    testContractKeyID,
		KeyRotation: testRotationKeyID,
	}

	if _, err := first.UpdateKeys(account.ID, refs); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	second, err := NewManager(dir)
	if err != nil {
		t.Fatalf("second NewManager() error = %v", err)
	}
	defer second.Close()

	loaded, err := second.Get(account.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if loaded.Keys != refs {
		t.Fatalf("stored Keys = %+v, want %+v", loaded.Keys, refs)
	}
	if loaded.ID != account.ID {
		t.Fatalf("stored ID = %q, want %q", loaded.ID, account.ID)
	}
	if loaded.CreatedAt != account.CreatedAt {
		t.Fatalf("stored CreatedAt = %q, want %q", loaded.CreatedAt, account.CreatedAt)
	}
}

func TestConcurrentUpdateKeysAndReads(t *testing.T) {
	manager := newTestManager(t)

	const workers = 8

	accounts := make([]*Account, 0, workers)
	for i := 0; i < workers; i++ {
		account, err := manager.Create()
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		accounts = append(accounts, account)
	}

	refsFor := func(index int) KeyReferences {
		return KeyReferences{
			Transaction: fmt.Sprintf("%032x", index+1),
			Contract:    fmt.Sprintf("%032x", index+1+workers),
			KeyRotation: fmt.Sprintf("%032x", index+1+2*workers),
		}
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers*3)

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func(index int) {
			defer wg.Done()

			if _, err := manager.UpdateKeys(accounts[index].ID, refsFor(index)); err != nil {
				errs <- fmt.Errorf("concurrent UpdateKeys: %w", err)
			}
		}(i)
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func(account *Account) {
			defer wg.Done()

			if _, err := manager.Get(account.ID); err != nil {
				errs <- fmt.Errorf("concurrent Get: %w", err)
			}
		}(accounts[i])
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			if _, err := manager.List(); err != nil {
				errs <- fmt.Errorf("concurrent List: %w", err)
			}
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}

	for i, account := range accounts {
		loaded, err := manager.Get(account.ID)
		if err != nil {
			t.Fatalf("Get() error = %v", err)
		}
		if loaded.Keys != refsFor(i) {
			t.Fatalf("stored Keys = %+v, want %+v", loaded.Keys, refsFor(i))
		}
	}
}

func TestReplaceAccountRejectsMissingTarget(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	path := filepath.Join(manager.dir, account.ID+".pqa")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	err = replaceAccount(path, account)
	if err == nil {
		t.Fatal("replaceAccount() succeeded for a missing target")
	}
	if !IsNotExist(err) {
		t.Fatalf("replaceAccount() error = %v, want a not-exist error", err)
	}
}

func TestReplaceAccountRejectsSymlinkTarget(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	path := filepath.Join(manager.dir, account.ID+".pqa")
	target := filepath.Join(manager.dir, "target.bin")

	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	err = replaceAccount(path, account)
	if !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("replaceAccount() error = %v, want ErrStorageSymlink", err)
	}
}

func TestReplaceAccountRejectsNonRegularTarget(t *testing.T) {
	manager := newTestManager(t)

	path := filepath.Join(manager.dir, testAccountID+".pqa")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}

	err := replaceAccount(path, &Account{
		Format:    FormatName,
		Version:   FileFormatVersion,
		ID:        testAccountID,
		CreatedAt: canonicalCreatedAt,
	})
	if !errors.Is(err, ErrStorageNotRegular) {
		t.Fatalf("replaceAccount() error = %v, want ErrStorageNotRegular", err)
	}
}

func TestReplaceAccountRejectsInsecureTargetPermissions(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	path := filepath.Join(manager.dir, account.ID+".pqa")
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}

	err = replaceAccount(path, account)
	if !errors.Is(err, ErrInsecureFileMode) {
		t.Fatalf("replaceAccount() error = %v, want ErrInsecureFileMode", err)
	}
}

func TestReplaceAccountKeepsFileModeAndRemovesTemporaryFiles(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	path := filepath.Join(manager.dir, account.ID+".pqa")

	updated := account.Clone()
	updated.Keys = KeyReferences{Transaction: testTransactionKeyID}

	if err := replaceAccount(path, updated); err != nil {
		t.Fatalf("replaceAccount() error = %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("account file mode = %04o, want 0600", perm)
	}

	entries, err := os.ReadDir(manager.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("temporary file %q was left behind", entry.Name())
		}
	}

	loaded, err := manager.Get(account.ID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if loaded.Keys.Transaction != testTransactionKeyID {
		t.Fatalf("stored Transaction = %q, want %q", loaded.Keys.Transaction, testTransactionKeyID)
	}
}

func TestReplaceAccountRejectsInvalidAccount(t *testing.T) {
	manager := newTestManager(t)

	account, err := manager.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	path := filepath.Join(manager.dir, account.ID+".pqa")

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	invalid := account.Clone()
	invalid.Keys = KeyReferences{Transaction: "not-a-valid-key-id"}

	if err := replaceAccount(path, invalid); err == nil {
		t.Fatal("replaceAccount() succeeded for an invalid account")
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("account file changed after a rejected replacement: got %q, want %q", after, before)
	}
}
