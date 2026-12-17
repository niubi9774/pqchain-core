package wallet

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pqchain/pqchain/crypto/account"
	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/keymanager"
	"github.com/pqchain/pqchain/crypto/keystore"
	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
)

func newWalletTestManager(t *testing.T) (*Manager, string) {
	t.Helper()

	dir := filepath.Join(t.TempDir(), "wallets")
	m, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	t.Cleanup(func() {
		_ = m.Close()
	})
	return m, dir
}

func TestNewManagerCreatesPrivateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wallets")

	m, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	defer m.Close()

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatal("wallet path is not a directory")
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("directory mode = %o, want 0700", info.Mode().Perm())
	}
}

func TestNewManagerRejectsInvalidDirectories(t *testing.T) {
	t.Run("empty path", func(t *testing.T) {
		_, err := NewManager("")
		if !errors.Is(err, ErrInvalidDirectory) {
			t.Fatalf("error = %v, want ErrInvalidDirectory", err)
		}
	})

	t.Run("regular file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "not-a-directory")
		if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := NewManager(path)
		if !errors.Is(err, ErrInvalidDirectory) {
			t.Fatalf("error = %v, want ErrInvalidDirectory", err)
		}
	})

	t.Run("insecure permissions", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "wallets")
		if err := os.Mkdir(path, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
		_, err := NewManager(path)
		if !errors.Is(err, ErrInvalidDirectory) {
			t.Fatalf("error = %v, want ErrInvalidDirectory", err)
		}
	})
}

func TestCreateWalletAndAccount(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if len(w.ID()) != IDSize*2 {
		t.Fatalf("wallet ID length = %d", len(w.ID()))
	}
	if err := validateID(w.ID()); err != nil {
		t.Fatalf("invalid wallet ID: %v", err)
	}

	if _, err := time.Parse(time.RFC3339Nano, w.CreatedAt()); err != nil {
		t.Fatalf("invalid CreatedAt: %v", err)
	}

	walletDir := filepath.Join(root, w.ID())
	for _, path := range []string{
		walletDir,
		filepath.Join(walletDir, "accounts"),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0700 {
			t.Fatalf("%s mode = %o, want 0700", path, info.Mode().Perm())
		}
	}

	metadataPath := filepath.Join(walletDir, "wallet.pqw")
	info, err := os.Stat(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("metadata mode = %o, want 0600", info.Mode().Perm())
	}

	metadata, err := loadMetadata(metadataPath)
	if err != nil {
		t.Fatalf("loadMetadata() error = %v", err)
	}
	if metadata.ID != w.ID() {
		t.Fatalf("metadata ID = %s, want %s", metadata.ID, w.ID())
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}
	if err := a.Validate(); err != nil {
		t.Fatalf("created account invalid: %v", err)
	}

	got, err := w.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}
	if got.ID != a.ID {
		t.Fatalf("account ID = %s, want %s", got.ID, a.ID)
	}

	accounts, err := w.ListAccounts()
	if err != nil {
		t.Fatalf("ListAccounts() error = %v", err)
	}
	if len(accounts) != 1 || accounts[0].ID != a.ID {
		t.Fatalf("unexpected accounts: %+v", accounts)
	}
}

func TestCreateWalletGeneratesUniqueIDs(t *testing.T) {
	m, _ := newWalletTestManager(t)

	seen := make(map[string]bool)
	for i := 0; i < 10; i++ {
		w, err := m.Create()
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		if seen[w.ID()] {
			t.Fatalf("duplicate wallet ID: %s", w.ID())
		}
		seen[w.ID()] = true
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenWalletAndRejectDuplicateOpen(t *testing.T) {
	m, _ := newWalletTestManager(t)

	created, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := created.ID()

	a, err := created.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := created.Close(); err != nil {
		t.Fatal(err)
	}

	opened, err := m.Open(id)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	if _, err := m.Open(id); !errors.Is(err, ErrWalletAlreadyOpen) {
		t.Fatalf("second Open() error = %v, want ErrWalletAlreadyOpen", err)
	}

	got, err := opened.GetAccount(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != a.ID {
		t.Fatalf("account ID = %s, want %s", got.ID, a.ID)
	}

	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := m.Open(id)
	if err != nil {
		t.Fatalf("Open() after Close() error = %v", err)
	}
	if reopened.ID() != id {
		t.Fatalf("reopened ID = %s, want %s", reopened.ID(), id)
	}
}

func TestListWalletsInDeterministicOrder(t *testing.T) {
	m, _ := newWalletTestManager(t)

	for i := 0; i < 4; i++ {
		w, err := m.Create()
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}

	list, err := m.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(list) != 4 {
		t.Fatalf("List() returned %d wallets, want 4", len(list))
	}

	ids := make([]string, len(list))
	for i, metadata := range list {
		ids[i] = metadata.ID
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("wallet IDs are not sorted: %v", ids)
	}
}

func TestListIgnoresUnrelatedRootEntries(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(root, "unrelated.txt"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}

	list, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("List() returned %d wallets, want 1", len(list))
	}
}

func TestDeleteWallet(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()

	if _, err := w.CreateAccount(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.CreateAccount(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	if err := m.Delete(id); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	if _, err := os.Lstat(filepath.Join(root, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wallet directory still exists or unexpected error: %v", err)
	}

	list, err := m.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("List() returned %d wallets after deletion", len(list))
	}
}

func TestDeleteRejectsOpenWallet(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}

	if err := m.Delete(w.ID()); !errors.Is(err, ErrWalletInUse) {
		t.Fatalf("Delete() error = %v, want ErrWalletInUse", err)
	}

	if _, err := os.Stat(filepath.Join(root, w.ID(), "wallet.pqw")); err != nil {
		t.Fatalf("wallet metadata was unexpectedly removed: %v", err)
	}
}

func TestDeleteRejectsUnknownWalletEntry(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	unknown := filepath.Join(root, id, "unexpected.data")
	if err := os.WriteFile(unknown, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := m.Delete(id); !errors.Is(err, ErrUnknownWalletEntry) {
		t.Fatalf("Delete() error = %v, want ErrUnknownWalletEntry", err)
	}

	if _, err := os.Stat(unknown); err != nil {
		t.Fatalf("unknown file was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, id, "wallet.pqw")); err != nil {
		t.Fatalf("wallet metadata was removed: %v", err)
	}
}

func TestDeleteRejectsUnknownAccountEntry(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if _, err := w.CreateAccount(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	unknown := filepath.Join(root, id, "accounts", "unexpected.txt")
	if err := os.WriteFile(unknown, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := m.Delete(id); !errors.Is(err, ErrUnknownWalletEntry) {
		t.Fatalf("Delete() error = %v, want ErrUnknownWalletEntry", err)
	}
	if _, err := os.Stat(unknown); err != nil {
		t.Fatalf("unknown account entry was removed: %v", err)
	}
}

func TestDeleteRejectsSymlinkAccountEntry(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("do not delete"), 0600); err != nil {
		t.Fatal(err)
	}

	linkName := strings.Repeat("a", 32) + ".pqa"
	linkPath := filepath.Join(root, id, "accounts", linkName)
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if err := m.Delete(id); !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("Delete() error = %v, want ErrStorageSymlink", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("symlink target was changed: %v", err)
	}
}

func TestDeleteValidatesAllAccountsBeforeRemovingAny(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()

	first, err := w.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	second, err := w.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	badPath := filepath.Join(root, id, "accounts", second.ID+".pqa")
	if err := os.WriteFile(badPath, []byte("{invalid"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := m.Delete(id); err == nil {
		t.Fatal("Delete() succeeded with malformed account metadata")
	}

	for _, accountID := range []string{first.ID, second.ID} {
		path := filepath.Join(root, id, "accounts", accountID+".pqa")
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("account %s was removed before validation completed: %v", accountID, err)
		}
	}
}

func TestRejectsInvalidWalletIDs(t *testing.T) {
	m, _ := newWalletTestManager(t)

	invalidIDs := []string{
		"",
		"abc",
		strings.Repeat("A", 32),
		strings.Repeat("g", 32),
		strings.Repeat("0", 31),
		strings.Repeat("0", 33),
	}

	for _, id := range invalidIDs {
		if _, err := m.Open(id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Open(%q) error = %v, want ErrInvalidID", id, err)
		}
		if err := m.Delete(id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Delete(%q) error = %v, want ErrInvalidID", id, err)
		}
	}
}

func TestOpenRejectsMalformedMetadata(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(root, id, "wallet.pqw")
	if err := os.WriteFile(path, []byte(`{"format":`), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := m.Open(id); err == nil {
		t.Fatal("Open() succeeded with malformed metadata")
	}
}

func TestParseMetadataRejectsNonCanonicalJSON(t *testing.T) {
	valid := `{"format":"pqchain-wallet","version":1,"id":"0123456789abcdef0123456789abcdef","created_at":"2026-12-06T00:00:00Z"}`

	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "unknown member",
			data: []byte(strings.TrimSuffix(valid, "}") + `,"unknown":true}`),
		},
		{
			name: "duplicate member",
			data: []byte(strings.TrimSuffix(valid, "}") + `,"format":"pqchain-wallet"}`),
		},
		{
			name: "invalid UTF-8",
			data: []byte(`{"format":"pqchain-` + string([]byte{0xff}) + `wallet","version":1,"id":"0123456789abcdef0123456789abcdef","created_at":"2026-12-06T00:00:00Z"}`),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseMetadata(tc.data); err == nil {
				t.Fatal("parseMetadata() unexpectedly succeeded")
			}
		})
	}
}

func TestWalletCloseRejectsFurtherOperationsAndAllowsReopen(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}

	if _, err := w.CreateAccount(); !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("CreateAccount() error = %v, want ErrWalletClosed", err)
	}
	if _, err := w.ListAccounts(); !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("ListAccounts() error = %v, want ErrWalletClosed", err)
	}

	if _, err := m.Open(id); err != nil {
		t.Fatalf("Open() after Wallet.Close() error = %v", err)
	}
}

func TestManagerCloseClosesOpenedWallets(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}

	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("second Manager.Close() error = %v", err)
	}

	if _, err := w.CreateAccount(); !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("wallet operation error = %v, want ErrWalletClosed", err)
	}
	if _, err := m.Create(); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Create() after manager close error = %v", err)
	}
	if _, err := m.Open(w.ID()); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Open() after manager close error = %v", err)
	}
	if _, err := m.List(); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("List() after manager close error = %v", err)
	}
	if err := m.Delete(w.ID()); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Delete() after manager close error = %v", err)
	}
}

func TestDeleteMissingWallet(t *testing.T) {
	m, _ := newWalletTestManager(t)

	id := strings.Repeat("a", 32)
	if err := m.Delete(id); !errors.Is(err, ErrWalletNotFound) {
		t.Fatalf("Delete() error = %v, want ErrWalletNotFound", err)
	}
}

func TestConcurrentWalletCreation(t *testing.T) {
	m, _ := newWalletTestManager(t)

	const count = 12
	ids := make(chan string, count)
	errs := make(chan error, count)

	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w, err := m.Create()
			if err != nil {
				errs <- err
				return
			}
			ids <- w.ID()
			if err := w.Close(); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(ids)
	close(errs)

	for err := range errs {
		t.Errorf("concurrent Create() error = %v", err)
	}

	seen := make(map[string]bool)
	for id := range ids {
		if seen[id] {
			t.Errorf("duplicate wallet ID: %s", id)
		}
		seen[id] = true
	}
	if len(seen) != count {
		t.Fatalf("created %d wallets, want %d", len(seen), count)
	}
}

func TestOpenRejectsSymlinkWalletDirectory(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	walletPath := filepath.Join(root, id)
	target := filepath.Join(t.TempDir(), "wallet-target")

	if err := os.Rename(walletPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, walletPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if _, err := m.Open(id); !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("Open() error = %v, want ErrStorageSymlink", err)
	}
}

func TestOpenRejectsSymlinkMetadata(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	walletDir := filepath.Join(root, id)
	metadataPath := filepath.Join(walletDir, "wallet.pqw")
	target := filepath.Join(t.TempDir(), "metadata-target")

	if err := os.Rename(metadataPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, metadataPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if _, err := m.Open(id); !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("Open() error = %v, want ErrStorageSymlink", err)
	}
}

func TestOpenRejectsSymlinkAccountsDirectory(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	walletDir := filepath.Join(root, id)
	accountsPath := filepath.Join(walletDir, "accounts")
	target := filepath.Join(t.TempDir(), "accounts-target")

	if err := os.Rename(accountsPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, accountsPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if _, err := m.Open(id); !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("Open() error = %v, want ErrStorageSymlink", err)
	}
}

func TestListRejectsSymlinkWalletDirectory(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	walletPath := filepath.Join(root, id)
	target := filepath.Join(t.TempDir(), "wallet-target")

	if err := os.Rename(walletPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, walletPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if _, err := m.List(); !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("List() error = %v, want ErrStorageSymlink", err)
	}
}

func TestListRejectsSymlinkMetadata(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	walletDir := filepath.Join(root, id)
	metadataPath := filepath.Join(walletDir, "wallet.pqw")
	target := filepath.Join(t.TempDir(), "metadata-target")

	if err := os.Rename(metadataPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, metadataPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if _, err := m.List(); !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("List() error = %v, want ErrStorageSymlink", err)
	}
}

func TestDeleteRejectsSymlinkWalletDirectory(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	walletPath := filepath.Join(root, id)
	target := filepath.Join(t.TempDir(), "wallet-target")

	if err := os.Rename(walletPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, walletPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if err := m.Delete(id); !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("Delete() error = %v, want ErrStorageSymlink", err)
	}

	if _, err := os.Stat(filepath.Join(target, "wallet.pqw")); err != nil {
		t.Fatalf("target wallet metadata was unexpectedly affected: %v", err)
	}
}

func TestDeleteRejectsSymlinkMetadata(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	walletDir := filepath.Join(root, id)
	metadataPath := filepath.Join(walletDir, "wallet.pqw")
	target := filepath.Join(t.TempDir(), "metadata-target")

	if err := os.Rename(metadataPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, metadataPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if err := m.Delete(id); !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("Delete() error = %v, want ErrStorageSymlink", err)
	}

	if _, err := os.Stat(target); err != nil {
		t.Fatalf("target metadata was unexpectedly affected: %v", err)
	}
}

func TestDeleteRejectsSymlinkAccountsDirectory(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	walletDir := filepath.Join(root, id)
	accountsPath := filepath.Join(walletDir, "accounts")
	target := filepath.Join(t.TempDir(), "accounts-target")

	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(accountsPath, filepath.Join(t.TempDir(), "accounts-original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, accountsPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if err := m.Delete(id); !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("Delete() error = %v, want ErrStorageSymlink", err)
	}

	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatalf("target directory was unexpectedly affected: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("target directory should remain untouched, found %d entries", len(entries))
	}
}

func TestDeletePreservesWalletWhenUnknownFileExists(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()

	unknownPath := filepath.Join(root, id, "important-data.bin")
	unknownData := []byte("must not be deleted")
	if err := os.WriteFile(unknownPath, unknownData, 0600); err != nil {
		t.Fatal(err)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	if err := m.Delete(id); !errors.Is(err, ErrUnknownWalletEntry) {
		t.Fatalf("Delete() error = %v, want ErrUnknownWalletEntry", err)
	}

	got, err := os.ReadFile(unknownPath)
	if err != nil {
		t.Fatalf("unknown file was unexpectedly deleted: %v", err)
	}
	if string(got) != string(unknownData) {
		t.Fatalf("unknown file contents changed: got %q", got)
	}

	if _, err := os.Stat(filepath.Join(root, id, "wallet.pqw")); err != nil {
		t.Fatalf("wallet metadata was unexpectedly deleted: %v", err)
	}
}

func TestDeletePreservesWalletWhenUnknownAccountFileExists(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}
	id := w.ID()

	unknownPath := filepath.Join(root, id, "accounts", "unknown.bin")
	unknownData := []byte("account data must not be deleted")
	if err := os.WriteFile(unknownPath, unknownData, 0600); err != nil {
		t.Fatal(err)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	if err := m.Delete(id); !errors.Is(err, ErrUnknownWalletEntry) {
		t.Fatalf("Delete() error = %v, want ErrUnknownWalletEntry", err)
	}

	got, err := os.ReadFile(unknownPath)
	if err != nil {
		t.Fatalf("unknown account file was unexpectedly deleted: %v", err)
	}
	if string(got) != string(unknownData) {
		t.Fatalf("unknown account file contents changed: got %q", got)
	}

	if _, err := os.Stat(filepath.Join(root, id, "wallet.pqw")); err != nil {
		t.Fatalf("wallet metadata was unexpectedly deleted: %v", err)
	}
}

func TestConcurrentWalletCloseAndAccountOperations(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	errCh := make(chan error, 128)

	var wg sync.WaitGroup

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start

			for j := 0; j < 10; j++ {
				if _, err := w.CreateAccount(); err != nil &&
					!errors.Is(err, ErrWalletClosed) {
					errCh <- err
					return
				}

				if _, err := w.ListAccounts(); err != nil &&
					!errors.Is(err, ErrWalletClosed) {
					errCh <- err
					return
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start

		if err := w.Close(); err != nil {
			errCh <- err
		}
	}()

	close(start)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Errorf("unexpected concurrent operation error: %v", err)
	}

	if _, err := w.ListAccounts(); !errors.Is(err, ErrWalletClosed) {
		t.Errorf("ListAccounts() after Close() error = %v, want ErrWalletClosed", err)
	}
}

func TestConcurrentWalletCloseAndManagerClose(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	errCh := make(chan error, 2)

	var wg sync.WaitGroup

	wg.Add(2)

	go func() {
		defer wg.Done()
		<-start
		if err := w.Close(); err != nil {
			errCh <- err
		}
	}()

	go func() {
		defer wg.Done()
		<-start
		if err := m.Close(); err != nil {
			errCh <- err
		}
	}()

	close(start)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Errorf("unexpected close error: %v", err)
	}

	if _, err := w.ListAccounts(); !errors.Is(err, ErrWalletClosed) {
		t.Errorf("ListAccounts() after close error = %v, want ErrWalletClosed", err)
	}

	if _, err := m.Create(); !errors.Is(err, ErrManagerClosed) {
		t.Errorf("Manager.Create() after close error = %v, want ErrManagerClosed", err)
	}
}

// testManagerID is a well-formed identifier that is never persisted.
const testManagerID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestCreateWalletCreatesPrivateKeysDirectory(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	keysDir := filepath.Join(root, w.ID(), "keys")

	info, err := os.Stat(keysDir)
	if err != nil {
		t.Fatalf("Stat(%q) error = %v", keysDir, err)
	}
	if !info.IsDir() {
		t.Fatalf("%q is not a directory", keysDir)
	}
	if perm := info.Mode().Perm(); perm != 0700 {
		t.Fatalf("keys directory mode = %04o, want 0700", perm)
	}

	if w.keys == nil {
		t.Fatal("created wallet has no key manager")
	}
}

func TestWalletKeyManagerUsesWalletKeysDirectory(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	keyID, err := w.keys.Create(keystore.PurposeTransaction, []byte("test passphrase"))
	if err != nil {
		t.Fatalf("key manager Create() error = %v", err)
	}

	path := filepath.Join(root, w.ID(), "keys", keyID+".pqk")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("key file %q was not created in the wallet keys directory: %v", path, err)
	}
}

func TestWalletsUseDistinctKeyManagers(t *testing.T) {
	m, _ := newWalletTestManager(t)

	first, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	second, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if first.keys == nil || second.keys == nil {
		t.Fatal("wallet has no key manager")
	}
	if first.keys == second.keys {
		t.Fatal("two wallets share the same key manager instance")
	}
	if first.accounts == second.accounts {
		t.Fatal("two wallets share the same account manager instance")
	}
}

func TestOpenInitializesKeyManager(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	id := w.ID()
	closedKeys := w.keys
	if closedKeys == nil {
		t.Fatal("created wallet has no key manager")
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	reopened, err := m.Open(id)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if reopened.keys == nil {
		t.Fatal("reopened wallet has no key manager")
	}
	if reopened.keys == closedKeys {
		t.Fatal("reopened wallet reuses the closed key manager")
	}
}

func TestWalletCloseAllowsReopen(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	id := w.ID()
	accounts := w.accounts
	keys := w.keys

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	// Both managers of the closed wallet must be closed.
	if _, err := accounts.Get(testManagerID); !errors.Is(err, account.ErrManagerClosed) {
		t.Fatalf("account manager error = %v, want ErrManagerClosed", err)
	}
	if _, err := keys.PublicKey(testManagerID); !errors.Is(err, keymanager.ErrManagerClosed) {
		t.Fatalf("key manager error = %v, want ErrManagerClosed", err)
	}

	reopened, err := m.Open(id)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if reopened.keys == nil || reopened.accounts == nil {
		t.Fatal("reopened wallet has no managers")
	}

	if _, err := reopened.CreateAccount(); err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}
}

func TestManagerCloseClosesWalletManagers(t *testing.T) {
	m, _ := newWalletTestManager(t)

	first, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	second, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	firstAccounts, firstKeys := first.accounts, first.keys
	secondAccounts, secondKeys := second.accounts, second.keys

	if err := m.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	for name, accounts := range map[string]*account.Manager{
		"first":  firstAccounts,
		"second": secondAccounts,
	} {
		if _, err := accounts.Get(testManagerID); !errors.Is(err, account.ErrManagerClosed) {
			t.Fatalf("%s account manager error = %v, want ErrManagerClosed", name, err)
		}
	}

	for name, keys := range map[string]*keymanager.Manager{
		"first":  firstKeys,
		"second": secondKeys,
	} {
		if _, err := keys.PublicKey(testManagerID); !errors.Is(err, keymanager.ErrManagerClosed) {
			t.Fatalf("%s key manager error = %v, want ErrManagerClosed", name, err)
		}
	}
}

func TestInitKeyManagerClosesAccountManagerOnFailure(t *testing.T) {
	root := t.TempDir()

	accountsDir := filepath.Join(root, "accounts")
	if err := os.Mkdir(accountsDir, 0700); err != nil {
		t.Fatal(err)
	}

	am, err := account.NewManager(accountsDir)
	if err != nil {
		t.Fatalf("account.NewManager() error = %v", err)
	}

	// A keys directory that grants group access must be rejected.
	keysDir := filepath.Join(root, "keys")
	if err := os.Mkdir(keysDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keysDir, 0755); err != nil {
		t.Fatal(err)
	}

	km, err := initKeyManager(keysDir, am)
	if err == nil {
		t.Fatal("initKeyManager() succeeded for an insecure keys directory")
	}
	if km != nil {
		t.Fatal("initKeyManager() returned a key manager for an insecure keys directory")
	}

	// The account manager that was already initialized must be closed.
	if _, err := am.Get(testManagerID); !errors.Is(err, account.ErrManagerClosed) {
		t.Fatalf("account manager error = %v, want ErrManagerClosed", err)
	}
}

func TestOpenRejectsInsecureKeysDirectory(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	keysDir := filepath.Join(root, id, "keys")
	if err := os.Chmod(keysDir, 0755); err != nil {
		t.Fatal(err)
	}

	// A key file that must survive the rejected open.
	keyPath := filepath.Join(keysDir, testManagerID+".pqk")
	keyData := []byte("key material must not be deleted")
	if err := os.WriteFile(keyPath, keyData, 0600); err != nil {
		t.Fatal(err)
	}

	reopened, err := m.Open(id)
	if err == nil {
		t.Fatal("Open() succeeded for an insecure keys directory")
	}
	if reopened != nil {
		t.Fatal("Open() returned a wallet for an insecure keys directory")
	}
	if !errors.Is(err, ErrInvalidDirectory) {
		t.Fatalf("Open() error = %v, want ErrInvalidDirectory", err)
	}

	got, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("key file was removed: %v", err)
	}
	if !bytes.Equal(got, keyData) {
		t.Fatalf("key file contents changed: got %q, want %q", got, keyData)
	}

	if _, err := os.Stat(filepath.Join(root, id, "wallet.pqw")); err != nil {
		t.Fatalf("wallet metadata was removed: %v", err)
	}
}

func TestOpenCreatesMissingKeysDirectory(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	id := w.ID()
	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	// Simulate a wallet that was created before key management existed.
	keysDir := filepath.Join(root, id, "keys")
	if err := os.Remove(keysDir); err != nil {
		t.Fatal(err)
	}

	reopened, err := m.Open(id)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if reopened.keys == nil {
		t.Fatal("reopened wallet has no key manager")
	}

	info, err := os.Stat(keysDir)
	if err != nil {
		t.Fatalf("Stat(%q) error = %v", keysDir, err)
	}
	if !info.IsDir() {
		t.Fatalf("%q is not a directory", keysDir)
	}
	if perm := info.Mode().Perm(); perm != 0700 {
		t.Fatalf("keys directory mode = %04o, want 0700", perm)
	}
}

func TestDeletePreservesWalletWithKeyFiles(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	id := w.ID()

	keyPath := filepath.Join(root, id, "keys", testManagerID+".pqk")
	keyData := []byte("key material must not be deleted")
	if err := os.WriteFile(keyPath, keyData, 0600); err != nil {
		t.Fatal(err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if err := m.Delete(id); !errors.Is(err, ErrUnknownWalletEntry) {
		t.Fatalf("Delete() error = %v, want ErrUnknownWalletEntry", err)
	}

	got, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("key file was removed: %v", err)
	}
	if !bytes.Equal(got, keyData) {
		t.Fatalf("key file contents changed: got %q, want %q", got, keyData)
	}

	if _, err := os.Stat(filepath.Join(root, id, "wallet.pqw")); err != nil {
		t.Fatalf("wallet metadata was removed: %v", err)
	}
}

// newClosedWalletWithAccounts creates a wallet with two accounts, closes it,
// and returns the wallet directory and the account IDs.
func newClosedWalletWithAccounts(t *testing.T) (string, []string) {
	t.Helper()

	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	first, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}
	second, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	return filepath.Join(root, w.ID()), []string{first.ID, second.ID}
}

// assertAccountsPresent fails when any account file is missing.
func assertAccountsPresent(t *testing.T, accountsDir string, accountIDs []string) {
	t.Helper()

	for _, accountID := range accountIDs {
		path := filepath.Join(accountsDir, accountID+".pqa")
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("account %s was removed: %v", accountID, err)
		}
	}
}

func TestDeleteWalletAccountsKeepsAccountsWhenMetadataChanged(t *testing.T) {
	walletDir, accountIDs := newClosedWalletWithAccounts(t)

	metadataPath := filepath.Join(walletDir, "wallet.pqw")
	accountsDir := filepath.Join(walletDir, "accounts")

	metadata, err := loadMetadata(metadataPath)
	if err != nil {
		t.Fatalf("loadMetadata() error = %v", err)
	}

	am, err := account.NewManager(accountsDir)
	if err != nil {
		t.Fatalf("account.NewManager() error = %v", err)
	}
	defer am.Close()

	// The wallet metadata changes on disk after it was validated.
	changed := *metadata
	changed.CreatedAt = "2026-01-01T00:00:00Z"
	if err := os.Remove(metadataPath); err != nil {
		t.Fatal(err)
	}
	if err := saveMetadata(metadataPath, &changed); err != nil {
		t.Fatal(err)
	}

	err = deleteWalletAccounts(am, accountIDs, metadataPath, metadata)
	if err == nil {
		t.Fatal("deleteWalletAccounts() succeeded with changed wallet metadata")
	}
	if !errors.Is(err, ErrInvalidWallet) {
		t.Fatalf("deleteWalletAccounts() error = %v, want ErrInvalidWallet", err)
	}

	// No account may have been removed before the metadata was revalidated.
	assertAccountsPresent(t, accountsDir, accountIDs)
}

func TestDeleteWalletAccountsKeepsAccountsWhenMetadataUnreadable(t *testing.T) {
	walletDir, accountIDs := newClosedWalletWithAccounts(t)

	metadataPath := filepath.Join(walletDir, "wallet.pqw")
	accountsDir := filepath.Join(walletDir, "accounts")

	metadata, err := loadMetadata(metadataPath)
	if err != nil {
		t.Fatalf("loadMetadata() error = %v", err)
	}

	am, err := account.NewManager(accountsDir)
	if err != nil {
		t.Fatalf("account.NewManager() error = %v", err)
	}
	defer am.Close()

	// The wallet metadata cannot be read any more.
	if err := os.Remove(metadataPath); err != nil {
		t.Fatal(err)
	}

	err = deleteWalletAccounts(am, accountIDs, metadataPath, metadata)
	if err == nil {
		t.Fatal("deleteWalletAccounts() succeeded with unreadable wallet metadata")
	}

	// No account may have been removed before the metadata was revalidated.
	assertAccountsPresent(t, accountsDir, accountIDs)
}

func TestDeleteWalletAccountsRemovesAccountsWhenMetadataMatches(t *testing.T) {
	walletDir, accountIDs := newClosedWalletWithAccounts(t)

	metadataPath := filepath.Join(walletDir, "wallet.pqw")
	accountsDir := filepath.Join(walletDir, "accounts")

	metadata, err := loadMetadata(metadataPath)
	if err != nil {
		t.Fatalf("loadMetadata() error = %v", err)
	}

	am, err := account.NewManager(accountsDir)
	if err != nil {
		t.Fatalf("account.NewManager() error = %v", err)
	}
	defer am.Close()

	if err := deleteWalletAccounts(am, accountIDs, metadataPath, metadata); err != nil {
		t.Fatalf("deleteWalletAccounts() error = %v", err)
	}

	for _, accountID := range accountIDs {
		path := filepath.Join(accountsDir, accountID+".pqa")
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("account %s was not removed: %v", accountID, err)
		}
	}
}

// testPassphrase is the passphrase used by the wallet key tests.
var testPassphrase = []byte("wallet test passphrase")

// keySlot returns the account key reference slot of a purpose.
func keySlot(t *testing.T, refs account.KeyReferences, purpose keystore.Purpose) string {
	t.Helper()

	switch purpose {
	case keystore.PurposeTransaction:
		return refs.Transaction
	case keystore.PurposeContract:
		return refs.Contract
	case keystore.PurposeKeyRotation:
		return refs.KeyRotation
	default:
		t.Fatalf("unexpected purpose %q", purpose)
		return ""
	}
}

func TestCreateKeyForEachPurpose(t *testing.T) {
	purposes := []keystore.Purpose{
		keystore.PurposeTransaction,
		keystore.PurposeContract,
		keystore.PurposeKeyRotation,
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			m, _ := newWalletTestManager(t)

			w, err := m.Create()
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}

			a, err := w.CreateAccount()
			if err != nil {
				t.Fatalf("CreateAccount() error = %v", err)
			}

			keyID, err := w.CreateKey(a.ID, purpose, testPassphrase)
			if err != nil {
				t.Fatalf("CreateKey() error = %v", err)
			}
			if keyID == "" {
				t.Fatal("CreateKey() returned an empty key ID")
			}

			loaded, err := w.GetAccount(a.ID)
			if err != nil {
				t.Fatalf("GetAccount() error = %v", err)
			}

			if got := keySlot(t, loaded.Keys, purpose); got != keyID {
				t.Fatalf("%s reference = %q, want %q", purpose, got, keyID)
			}

			// The other slots must stay empty.
			for _, other := range purposes {
				if other == purpose {
					continue
				}
				if got := keySlot(t, loaded.Keys, other); got != "" {
					t.Fatalf("%s reference = %q, want empty", other, got)
				}
			}
		})
	}
}

func TestCreateKeyPersistsAccountReference(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	// The key file must exist in the wallet key directory.
	keyPath := filepath.Join(root, w.ID(), "keys", keyID+".pqk")
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("key file %q was not created: %v", keyPath, err)
	}

	reopened, err := m.Open(w.ID())
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	loaded, err := reopened.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}
	if loaded.Keys.Transaction != keyID {
		t.Fatalf("Transaction reference = %q, want %q", loaded.Keys.Transaction, keyID)
	}
}

func TestCreatedKeyIsLockedByDefault(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	unlocked, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("a newly created key must be locked")
	}
}

func TestUnlockLockAndStateQuery(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeContract, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	unlocked, err := w.IsKeyUnlocked(a.ID, keystore.PurposeContract)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("a newly created key must be locked")
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeContract, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	unlocked, err = w.IsKeyUnlocked(a.ID, keystore.PurposeContract)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}
	if !unlocked {
		t.Fatal("the key must be unlocked after UnlockKey()")
	}

	if err := w.LockKey(a.ID, keystore.PurposeContract); err != nil {
		t.Fatalf("LockKey() error = %v", err)
	}

	unlocked, err = w.IsKeyUnlocked(a.ID, keystore.PurposeContract)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("the key must be locked after LockKey()")
	}

	// The key file must still exist after locking.
	loaded, err := w.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}
	if loaded.Keys.Contract == "" {
		t.Fatal("the key reference was removed by LockKey()")
	}
}

func TestCreateKeyRejectsUnsupportedPurposes(t *testing.T) {
	purposes := []keystore.Purpose{
		keystore.PurposeConsensus,
		keystore.Purpose("unknown"),
		keystore.Purpose(""),
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			m, root := newWalletTestManager(t)

			w, err := m.Create()
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}

			a, err := w.CreateAccount()
			if err != nil {
				t.Fatalf("CreateAccount() error = %v", err)
			}

			keyID, err := w.CreateKey(a.ID, purpose, testPassphrase)
			if err == nil {
				t.Fatal("CreateKey() succeeded for an unsupported purpose")
			}
			if keyID != "" {
				t.Fatal("CreateKey() returned a key ID for an unsupported purpose")
			}
			if !errors.Is(err, ErrUnsupportedKeyPurpose) {
				t.Fatalf("CreateKey() error = %v, want ErrUnsupportedKeyPurpose", err)
			}

			// No key file may have been created.
			entries, err := os.ReadDir(filepath.Join(root, w.ID(), "keys"))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("the key directory contains %d entries, want 0", len(entries))
			}

			loaded, err := w.GetAccount(a.ID)
			if err != nil {
				t.Fatalf("GetAccount() error = %v", err)
			}
			if loaded.Keys != (account.KeyReferences{}) {
				t.Fatalf("Keys = %+v, want no references", loaded.Keys)
			}
		})
	}
}

func TestCreateKeyRejectsMissingAccount(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	keyID, err := w.CreateKey(testManagerID, keystore.PurposeTransaction, testPassphrase)
	if err == nil {
		t.Fatal("CreateKey() succeeded for a missing account")
	}
	if keyID != "" {
		t.Fatal("CreateKey() returned a key ID for a missing account")
	}
	if !account.IsNotExist(err) {
		t.Fatalf("CreateKey() error = %v, want a not-exist error", err)
	}
}

func TestCreateKeyRejectsDuplicatePurpose(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err == nil {
		t.Fatal("CreateKey() succeeded for an already associated purpose")
	}
	if keyID != "" {
		t.Fatal("CreateKey() returned a key ID for an already associated purpose")
	}
	if !errors.Is(err, ErrKeyAlreadyAssociated) {
		t.Fatalf("CreateKey() error = %v, want ErrKeyAlreadyAssociated", err)
	}

	// The original reference must be unchanged.
	loaded, err := w.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}
	if loaded.Keys.Transaction == "" {
		t.Fatal("the transaction reference was lost")
	}
}

func TestKeyOperationsRejectMismatchedPurpose(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	transactionKey, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	// A second account holds a contract key. Pointing the transaction slot
	// of the first account at that contract key keeps the account file
	// valid but associates a key of the wrong purpose.
	other, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}
	contractKey, err := w.CreateKey(other.ID, keystore.PurposeContract, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	accountPath := filepath.Join(root, w.ID(), "accounts", a.ID+".pqa")
	data, err := os.ReadFile(accountPath)
	if err != nil {
		t.Fatal(err)
	}
	corrupted := strings.Replace(string(data), transactionKey, contractKey, 1)
	if corrupted == string(data) {
		t.Fatal("the transaction key ID was not found in the account file")
	}
	if err := os.WriteFile(accountPath, []byte(corrupted), 0600); err != nil {
		t.Fatal(err)
	}

	err = w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("UnlockKey() error = %v, want ErrKeyPurposeMismatch", err)
	}

	err = w.LockKey(a.ID, keystore.PurposeTransaction)
	if !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("LockKey() error = %v, want ErrKeyPurposeMismatch", err)
	}

	if _, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction); !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("IsKeyUnlocked() error = %v, want ErrKeyPurposeMismatch", err)
	}
}

func TestKeyOperationsRequireAssociation(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); !errors.Is(err, ErrKeyNotAssociated) {
		t.Fatalf("UnlockKey() error = %v, want ErrKeyNotAssociated", err)
	}
	if err := w.LockKey(a.ID, keystore.PurposeContract); !errors.Is(err, ErrKeyNotAssociated) {
		t.Fatalf("LockKey() error = %v, want ErrKeyNotAssociated", err)
	}
	if _, err := w.IsKeyUnlocked(a.ID, keystore.PurposeKeyRotation); !errors.Is(err, ErrKeyNotAssociated) {
		t.Fatalf("IsKeyUnlocked() error = %v, want ErrKeyNotAssociated", err)
	}
}

func TestDeleteAccountRejectsAccountWithKeys(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.DeleteAccount(a.ID); !errors.Is(err, ErrAccountHasKeys) {
		t.Fatalf("DeleteAccount() error = %v, want ErrAccountHasKeys", err)
	}

	// The account and the key file must both survive.
	accountPath := filepath.Join(root, w.ID(), "accounts", a.ID+".pqa")
	if _, err := os.Stat(accountPath); err != nil {
		t.Fatalf("the account file was removed: %v", err)
	}
	keyPath := filepath.Join(root, w.ID(), "keys", keyID+".pqk")
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("the key file was removed: %v", err)
	}

	loaded, err := w.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}
	if loaded.Keys.Transaction != keyID {
		t.Fatalf("Transaction reference = %q, want %q", loaded.Keys.Transaction, keyID)
	}
}

func TestDeleteAccountWithoutKeysSucceeds(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if err := w.DeleteAccount(a.ID); err != nil {
		t.Fatalf("DeleteAccount() error = %v", err)
	}

	if _, err := w.GetAccount(a.ID); !account.IsNotExist(err) {
		t.Fatalf("GetAccount() error = %v, want a not-exist error", err)
	}
}

func TestWalletCloseRejectsKeyOperations(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeContract, testPassphrase); !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("CreateKey() error = %v, want ErrWalletClosed", err)
	}
	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("UnlockKey() error = %v, want ErrWalletClosed", err)
	}
	if err := w.LockKey(a.ID, keystore.PurposeTransaction); !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("LockKey() error = %v, want ErrWalletClosed", err)
	}
	if _, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction); !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("IsKeyUnlocked() error = %v, want ErrWalletClosed", err)
	}
}

func TestKeyErrorsPreserveUnderlyingCauses(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	// An empty passphrase is rejected by the keystore and must stay
	// reachable through the wallet error chain.
	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, nil); !errors.Is(err, keystore.ErrInvalidPassphrase) {
		t.Fatalf("CreateKey() error = %v, want keystore.ErrInvalidPassphrase", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, nil); !errors.Is(err, keystore.ErrInvalidPassphrase) {
		t.Fatalf("UnlockKey() error = %v, want keystore.ErrInvalidPassphrase", err)
	}

	err = w.UnlockKey(a.ID, keystore.PurposeTransaction, []byte("wrong passphrase"))
	if !errors.Is(err, keystore.ErrDecryptFailed) {
		t.Fatalf("UnlockKey() error = %v, want keystore.ErrDecryptFailed", err)
	}
}

func TestConcurrentCreateKeyAndDeleteAccount(t *testing.T) {
	m, root := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	const workers = 6

	accounts := make([]string, 0, workers)
	for i := 0; i < workers; i++ {
		a, err := w.CreateAccount()
		if err != nil {
			t.Fatalf("CreateAccount() error = %v", err)
		}
		accounts = append(accounts, a.ID)
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers*2)

	for _, accountID := range accounts {
		wg.Add(1)

		go func(id string) {
			defer wg.Done()

			// The account may already have been deleted by the
			// concurrent DeleteAccount.
			_, err := w.CreateKey(id, keystore.PurposeTransaction, testPassphrase)
			if err != nil && !account.IsNotExist(err) {
				errs <- fmt.Errorf("concurrent CreateKey: %w", err)
			}
		}(accountID)
	}

	for _, accountID := range accounts {
		wg.Add(1)

		go func(id string) {
			defer wg.Done()

			// The deletion either succeeds or is refused because the
			// account is associated with a key.
			err := w.DeleteAccount(id)
			if err != nil && !errors.Is(err, ErrAccountHasKeys) {
				errs <- fmt.Errorf("concurrent DeleteAccount: %w", err)
			}
		}(accountID)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}

	// Every key file must belong to an account that still exists, and an
	// account that was deleted must not have left a key behind.
	referenced := 0
	for _, accountID := range accounts {
		loaded, err := w.GetAccount(accountID)
		switch {
		case account.IsNotExist(err):
			continue
		case err != nil:
			t.Fatalf("GetAccount() error = %v", err)
		}

		if loaded.Keys.Transaction != "" {
			referenced++
		}
	}

	entries, err := os.ReadDir(filepath.Join(root, w.ID(), "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != referenced {
		t.Fatalf("the key directory holds %d files, want %d", len(entries), referenced)
	}
}

func TestConcurrentCloseAndKeyOperations(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 8)

	wg.Add(1)
	go func() {
		defer wg.Done()

		if err := w.Close(); err != nil {
			errs <- fmt.Errorf("concurrent Close: %w", err)
		}
	}()

	for i := 0; i < 4; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil &&
				!errors.Is(err, ErrWalletClosed) &&
				!errors.Is(err, keymanager.ErrKeyAlreadyUnlocked) {
				errs <- fmt.Errorf("concurrent UnlockKey: %w", err)
			}
			if err := w.LockKey(a.ID, keystore.PurposeTransaction); err != nil &&
				!errors.Is(err, ErrWalletClosed) &&
				!errors.Is(err, keymanager.ErrKeyNotUnlocked) {
				errs <- fmt.Errorf("concurrent LockKey: %w", err)
			}
			if _, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction); err != nil &&
				!errors.Is(err, ErrWalletClosed) {
				errs <- fmt.Errorf("concurrent IsKeyUnlocked: %w", err)
			}
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}
}

// ---------------------------------------------------------------------------
// Phase 2B-3: read-only key audit.
// ---------------------------------------------------------------------------

// auditTestKeyID returns a deterministic key identifier that no real key
// file uses.
func auditTestKeyID(ch byte) string {
	return strings.Repeat(string(ch), IDSize*2)
}

// auditKeysDir returns the key directory of a wallet.
func auditKeysDir(w *Wallet) string {
	return filepath.Join(w.dir, "keys")
}

// auditIssueCodes returns the code of every issue of a report.
func auditIssueCodes(report *KeyAuditReport) []string {
	codes := make([]string, 0, len(report.Issues))
	for _, issue := range report.Issues {
		codes = append(codes, issue.Code)
	}
	return codes
}

// auditCountIssues counts the issues with a given code.
func auditCountIssues(report *KeyAuditReport, code string) int {
	count := 0
	for _, issue := range report.Issues {
		if issue.Code == code {
			count++
		}
	}
	return count
}

// auditFindIssue returns the first issue with a given code and key.
func auditFindIssue(t *testing.T, report *KeyAuditReport, code, keyID string) KeyAuditIssue {
	t.Helper()

	for _, issue := range report.Issues {
		if issue.Code == code && issue.KeyID == keyID {
			return issue
		}
	}

	t.Fatalf("report has no %q issue for key %q, issues: %v", code, keyID, auditIssueCodes(report))
	return KeyAuditIssue{}
}

// auditFindKey returns the key entry with a given identifier.
func auditFindKey(t *testing.T, report *KeyAuditReport, keyID string) KeyAuditEntry {
	t.Helper()

	for _, entry := range report.Keys {
		if entry.ID == keyID {
			return entry
		}
	}

	t.Fatalf("report has no key %q", keyID)
	return KeyAuditEntry{}
}

// auditAssertSingleKey checks the audit result of one associated key.
func auditAssertSingleKey(t *testing.T, w *Wallet, a *account.Account, purpose keystore.Purpose) {
	t.Helper()

	keyID, err := w.CreateKey(a.ID, purpose, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}
	if len(report.Keys) != 1 {
		t.Fatalf("report keys = %d, want 1", len(report.Keys))
	}

	entry := report.Keys[0]
	if entry.ID != keyID {
		t.Fatalf("report key = %q, want %q", entry.ID, keyID)
	}
	if entry.Purpose != purpose {
		t.Fatalf("report key purpose = %q, want %q", entry.Purpose, purpose)
	}
	if len(entry.Associations) != 1 {
		t.Fatalf("report associations = %d, want 1", len(entry.Associations))
	}
	if entry.Associations[0].AccountID != a.ID {
		t.Fatalf("report association account = %q, want %q", entry.Associations[0].AccountID, a.ID)
	}
	if entry.Associations[0].Purpose != purpose {
		t.Fatalf("report association purpose = %q, want %q", entry.Associations[0].Purpose, purpose)
	}
	if len(report.Issues) != 0 {
		t.Fatalf("report issues = %v, want none", auditIssueCodes(report))
	}
}

func TestAuditKeysOnEmptyWallet(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}
	if report == nil {
		t.Fatal("AuditKeys() returned no report")
	}
	if report.WalletID != w.ID() {
		t.Fatalf("report wallet = %q, want %q", report.WalletID, w.ID())
	}
	if len(report.Keys) != 0 {
		t.Fatalf("report keys = %d, want 0", len(report.Keys))
	}
	if len(report.Issues) != 0 {
		t.Fatalf("report issues = %v, want none", auditIssueCodes(report))
	}
}

func TestAuditKeysReportsTransactionKey(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	auditAssertSingleKey(t, w, a, keystore.PurposeTransaction)
}

func TestAuditKeysReportsContractKey(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	auditAssertSingleKey(t, w, a, keystore.PurposeContract)
}

func TestAuditKeysReportsKeyRotationKey(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	auditAssertSingleKey(t, w, a, keystore.PurposeKeyRotation)
}

func TestAuditKeysReportsMultipleAccounts(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	accounts := make([]*account.Account, 0, 3)
	for i := 0; i < 3; i++ {
		a, err := w.CreateAccount()
		if err != nil {
			t.Fatalf("CreateAccount() error = %v", err)
		}
		accounts = append(accounts, a)
	}

	for _, a := range accounts {
		if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
			t.Fatalf("CreateKey() error = %v", err)
		}
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}
	if len(report.Keys) != 3 {
		t.Fatalf("report keys = %d, want 3", len(report.Keys))
	}
	if len(report.Issues) != 0 {
		t.Fatalf("report issues = %v, want none", auditIssueCodes(report))
	}

	for _, entry := range report.Keys {
		if len(entry.Associations) != 1 {
			t.Fatalf("key %s associations = %d, want 1", entry.ID, len(entry.Associations))
		}
	}
}

func TestAuditKeysReportsUnassociatedKey(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if _, err := w.CreateAccount(); err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	// A key file that no account references.
	keyID, err := w.keys.Create(keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	entry := auditFindKey(t, report, keyID)
	if len(entry.Associations) != 0 {
		t.Fatalf("key %s associations = %d, want 0", keyID, len(entry.Associations))
	}

	issue := auditFindIssue(t, report, "unassociated_key", keyID)
	if issue.AccountID != "" {
		t.Fatalf("issue account = %q, want empty", issue.AccountID)
	}
}

func TestAuditKeysReportsMissingKeyFile(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	missingID := auditTestKeyID('a')
	if _, err := w.accounts.UpdateKeys(a.ID, account.KeyReferences{Transaction: missingID}); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	issue := auditFindIssue(t, report, "missing_key_file", missingID)
	if issue.AccountID != a.ID {
		t.Fatalf("issue account = %q, want %q", issue.AccountID, a.ID)
	}
	if issue.Purpose != keystore.PurposeTransaction {
		t.Fatalf("issue purpose = %q, want %q", issue.Purpose, keystore.PurposeTransaction)
	}
	if len(report.Keys) != 0 {
		t.Fatalf("report keys = %d, want 0", len(report.Keys))
	}
}

func TestAuditKeysReportsPurposeMismatch(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.keys.Create(keystore.PurposeContract, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// The account claims a transaction key, the file holds a contract key.
	if _, err := w.accounts.UpdateKeys(a.ID, account.KeyReferences{Transaction: keyID}); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	issue := auditFindIssue(t, report, "purpose_mismatch", keyID)
	if issue.AccountID != a.ID {
		t.Fatalf("issue account = %q, want %q", issue.AccountID, a.ID)
	}
	if issue.Purpose != keystore.PurposeTransaction {
		t.Fatalf("issue purpose = %q, want %q", issue.Purpose, keystore.PurposeTransaction)
	}

	entry := auditFindKey(t, report, keyID)
	if entry.Purpose != keystore.PurposeContract {
		t.Fatalf("key purpose = %q, want %q", entry.Purpose, keystore.PurposeContract)
	}
}

func TestAuditKeysReportsDuplicateAssociation(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	first, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}
	second, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.keys.Create(keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	for _, a := range []*account.Account{first, second} {
		if _, err := w.accounts.UpdateKeys(a.ID, account.KeyReferences{Transaction: keyID}); err != nil {
			t.Fatalf("UpdateKeys() error = %v", err)
		}
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	if count := auditCountIssues(report, "duplicate_association"); count != 1 {
		t.Fatalf("duplicate issues = %d, want 1", count)
	}

	issue := auditFindIssue(t, report, "duplicate_association", keyID)
	if issue.AccountID != first.ID && issue.AccountID != second.ID {
		t.Fatalf("issue account = %q, want %q or %q", issue.AccountID, first.ID, second.ID)
	}
	if issue.Purpose != keystore.PurposeTransaction {
		t.Fatalf("issue purpose = %q, want %q", issue.Purpose, keystore.PurposeTransaction)
	}

	entry := auditFindKey(t, report, keyID)
	if len(entry.Associations) != 2 {
		t.Fatalf("key %s associations = %d, want 2", keyID, len(entry.Associations))
	}
}

func TestAuditKeysReportsInvalidKeyFilename(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	keysDir := auditKeysDir(w)

	// A name that is not a hexadecimal key identifier.
	if err := os.WriteFile(filepath.Join(keysDir, "not-a-key.pqk"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	// A name with an uppercase hexadecimal identifier.
	upper := strings.ToUpper(auditTestKeyID('b')) + ".pqk"
	if err := os.WriteFile(filepath.Join(keysDir, upper), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	if count := auditCountIssues(report, "invalid_key_filename"); count != 2 {
		t.Fatalf("invalid filename issues = %d, want 2 (issues: %v)", count, auditIssueCodes(report))
	}
	if len(report.Keys) != 0 {
		t.Fatalf("report keys = %d, want 0", len(report.Keys))
	}
}

func TestAuditKeysReportsUnknownKeyEntry(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if err := os.WriteFile(filepath.Join(auditKeysDir(w), "notes.txt"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	issue := auditFindIssue(t, report, "unknown_key_entry", "notes.txt")
	if issue.Detail == "" {
		t.Fatal("unknown entry issue has no detail")
	}
	if len(report.Keys) != 0 {
		t.Fatalf("report keys = %d, want 0", len(report.Keys))
	}
}

func TestAuditKeysReportsUnsafeKeySymlink(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	keyID := auditTestKeyID('c')
	if err := os.Symlink(target, filepath.Join(auditKeysDir(w), keyID+".pqk")); err != nil {
		t.Fatal(err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	auditFindIssue(t, report, "unsafe_key_symlink", keyID)
	if len(report.Keys) != 0 {
		t.Fatalf("report keys = %d, want 0", len(report.Keys))
	}
}

func TestAuditKeysReportsUnsafeKeyType(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	keyID := auditTestKeyID('d')
	if err := os.Mkdir(filepath.Join(auditKeysDir(w), keyID+".pqk"), 0700); err != nil {
		t.Fatal(err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	auditFindIssue(t, report, "unsafe_key_type", keyID)
	if len(report.Keys) != 0 {
		t.Fatalf("report keys = %d, want 0", len(report.Keys))
	}
}

func TestAuditKeysReportsUnsafeKeyPermissions(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	keyID, err := w.keys.Create(keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if err := os.Chmod(filepath.Join(auditKeysDir(w), keyID+".pqk"), 0644); err != nil {
		t.Fatal(err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	auditFindIssue(t, report, "unsafe_key_permissions", keyID)
	if len(report.Keys) != 0 {
		t.Fatalf("report keys = %d, want 0", len(report.Keys))
	}
}

func TestAuditKeysReportsInvalidKeyFile(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	keyID := auditTestKeyID('e')
	if err := os.WriteFile(filepath.Join(auditKeysDir(w), keyID+".pqk"), []byte("not a keystore"), 0600); err != nil {
		t.Fatal(err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	auditFindIssue(t, report, "invalid_key_file", keyID)
	if len(report.Keys) != 0 {
		t.Fatalf("report keys = %d, want 0", len(report.Keys))
	}
}

func TestAuditKeysContinuesAfterCorruptKeyFile(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	corruptID := auditTestKeyID('f')
	if err := os.WriteFile(filepath.Join(auditKeysDir(w), corruptID+".pqk"), []byte("not a keystore"), 0600); err != nil {
		t.Fatal(err)
	}

	report, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	entry := auditFindKey(t, report, keyID)
	if len(entry.Associations) != 1 {
		t.Fatalf("key %s associations = %d, want 1", keyID, len(entry.Associations))
	}
	auditFindIssue(t, report, "invalid_key_file", corruptID)
}

func TestAuditKeysSortsDeterministically(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	accounts := make([]*account.Account, 0, 5)
	for i := 0; i < 5; i++ {
		a, err := w.CreateAccount()
		if err != nil {
			t.Fatalf("CreateAccount() error = %v", err)
		}
		accounts = append(accounts, a)
	}

	shared, err := w.keys.Create(keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	contract, err := w.keys.Create(keystore.PurposeContract, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	rotation, err := w.keys.Create(keystore.PurposeKeyRotation, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := w.keys.Create(keystore.PurposeTransaction, testPassphrase); err != nil {
			t.Fatalf("Create() error = %v", err)
		}
	}

	refs := []account.KeyReferences{
		{Transaction: shared},
		{Transaction: shared},
		{Contract: contract},
		{KeyRotation: rotation},
		{Transaction: auditTestKeyID('1')},
	}
	for i, a := range accounts {
		if _, err := w.accounts.UpdateKeys(a.ID, refs[i]); err != nil {
			t.Fatalf("UpdateKeys() error = %v", err)
		}
	}

	// Two directory entries whose issues are found in an order that differs
	// from the order the report must use.
	if err := os.WriteFile(filepath.Join(auditKeysDir(w), "0000.pqk"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	corruptID := auditTestKeyID('f')
	if err := os.WriteFile(filepath.Join(auditKeysDir(w), corruptID+".pqk"), []byte("not a keystore"), 0600); err != nil {
		t.Fatal(err)
	}

	first, err := w.AuditKeys()
	if err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	// The report must not depend on the order in which the audit walks the
	// wallet.
	for i := 0; i < 10; i++ {
		next, err := w.AuditKeys()
		if err != nil {
			t.Fatalf("AuditKeys() error = %v", err)
		}
		if !reflect.DeepEqual(first, next) {
			t.Fatal("two audits returned different reports")
		}
	}

	for i := 1; i < len(first.Keys); i++ {
		if first.Keys[i-1].ID >= first.Keys[i].ID {
			t.Fatalf("keys are not sorted by ID: %q >= %q", first.Keys[i-1].ID, first.Keys[i].ID)
		}
	}

	for _, entry := range first.Keys {
		for i := 1; i < len(entry.Associations); i++ {
			previous := entry.Associations[i-1]
			current := entry.Associations[i]
			if previous.AccountID > current.AccountID ||
				(previous.AccountID == current.AccountID && previous.Purpose >= current.Purpose) {
				t.Fatalf("associations of %s are not sorted", entry.ID)
			}
		}
	}

	// The key that two accounts share lists the accounts in order.
	sharedEntry := auditFindKey(t, first, shared)
	if len(sharedEntry.Associations) != 2 {
		t.Fatalf("shared key associations = %d, want 2", len(sharedEntry.Associations))
	}

	sharedAccounts := []string{accounts[0].ID, accounts[1].ID}
	sort.Strings(sharedAccounts)
	for i, accountID := range sharedAccounts {
		if sharedEntry.Associations[i].AccountID != accountID {
			t.Fatalf("shared key association %d = %q, want %q",
				i, sharedEntry.Associations[i].AccountID, accountID)
		}
	}

	for i := 1; i < len(first.Issues); i++ {
		left := first.Issues[i-1]
		right := first.Issues[i]
		if left.Code > right.Code ||
			(left.Code == right.Code && left.KeyID > right.KeyID) ||
			(left.Code == right.Code && left.KeyID == right.KeyID && left.AccountID > right.AccountID) ||
			(left.Code == right.Code && left.KeyID == right.KeyID &&
				left.AccountID == right.AccountID && left.Purpose > right.Purpose) {
			t.Fatalf("issues are not sorted: %+v then %+v", left, right)
		}
	}

	// The invalid file name is found before the invalid file, but the report
	// must list the invalid file first.
	fileIssue := -1
	nameIssue := -1
	for i, issue := range first.Issues {
		switch issue.Code {
		case "invalid_key_file":
			if issue.KeyID == corruptID {
				fileIssue = i
			}
		case "invalid_key_filename":
			if issue.KeyID == "0000.pqk" {
				nameIssue = i
			}
		}
	}
	if fileIssue < 0 || nameIssue < 0 {
		t.Fatalf("report misses a file issue: %v", auditIssueCodes(first))
	}
	if fileIssue > nameIssue {
		t.Fatalf("invalid_key_file issue at %d is after invalid_key_filename issue at %d", fileIssue, nameIssue)
	}
}
func TestAuditKeysRejectsClosedWallet(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	report, err := w.AuditKeys()
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("AuditKeys() error = %v, want ErrWalletClosed", err)
	}
	if report != nil {
		t.Fatal("AuditKeys() returned a report for a closed wallet")
	}

	var closed *Wallet
	report, err = closed.AuditKeys()
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("AuditKeys() error = %v, want ErrWalletClosed", err)
	}
	if report != nil {
		t.Fatal("AuditKeys() returned a report for a nil wallet")
	}
}

func TestConcurrentAuditAndWalletClose(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}
	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	var wg sync.WaitGroup

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			for j := 0; j < 20; j++ {
				report, err := w.AuditKeys()
				if err != nil {
					if !errors.Is(err, ErrWalletClosed) {
						t.Errorf("AuditKeys() error = %v, want ErrWalletClosed", err)
					}
					return
				}
				if report == nil {
					t.Error("AuditKeys() returned no report")
					return
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(5 * time.Millisecond)
		_ = w.Close()
	}()

	wg.Wait()
}

func TestAuditKeysDoesNotChangeUnlockState(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}
	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	unlocked, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}
	if !unlocked {
		t.Fatal("key is not unlocked")
	}

	if _, err := w.AuditKeys(); err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	unlocked, err = w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}
	if !unlocked {
		t.Fatal("audit changed the unlock state of the key")
	}
}

func TestAuditKeysDoesNotModifyFiles(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	accountPath := filepath.Join(w.dir, "accounts", a.ID+".pqa")
	keyPath := filepath.Join(w.dir, "keys", keyID+".pqk")
	metadataPath := filepath.Join(w.dir, "wallet.pqw")

	paths := []string{accountPath, keyPath, metadataPath}
	before := make([][]byte, 0, len(paths))
	beforeTimes := make([]time.Time, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		before = append(before, data)
		beforeTimes = append(beforeTimes, info.ModTime())
	}

	if _, err := w.AuditKeys(); err != nil {
		t.Fatalf("AuditKeys() error = %v", err)
	}

	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, before[i]) {
			t.Fatalf("audit changed the content of %s", path)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(beforeTimes[i]) {
			t.Fatalf("audit changed the modification time of %s", path)
		}
	}
}

// ---------------------------------------------------------------------------
// Key backup and restore.
// ---------------------------------------------------------------------------

// newWalletBackupDir creates a secure backup directory for the wallet tests.
func newWalletBackupDir(t *testing.T) string {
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

func TestWalletBackupKeyForEachPurpose(t *testing.T) {
	purposes := []keystore.Purpose{
		keystore.PurposeTransaction,
		keystore.PurposeContract,
		keystore.PurposeKeyRotation,
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			m, _ := newWalletTestManager(t)

			w, err := m.Create()
			if err != nil {
				t.Fatalf("Create() error = %v", err)
			}

			a, err := w.CreateAccount()
			if err != nil {
				t.Fatalf("CreateAccount() error = %v", err)
			}

			keyID, err := w.CreateKey(a.ID, purpose, testPassphrase)
			if err != nil {
				t.Fatalf("CreateKey() error = %v", err)
			}

			backupDir := newWalletBackupDir(t)

			if err := w.BackupKey(a.ID, purpose, backupDir); err != nil {
				t.Fatalf("BackupKey() error = %v", err)
			}

			backup, err := os.ReadFile(filepath.Join(backupDir, keyID+".pqk"))
			if err != nil {
				t.Fatal(err)
			}

			original, err := os.ReadFile(filepath.Join(w.dir, "keys", keyID+".pqk"))
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(backup, original) {
				t.Fatal("the backup file differs from the key file of the wallet")
			}
		})
	}
}

func TestWalletBackupKeyRequiresAssociation(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	err = w.BackupKey(a.ID, keystore.PurposeTransaction, backupDir)
	if !errors.Is(err, ErrKeyNotAssociated) {
		t.Fatalf("BackupKey() error = %v, want ErrKeyNotAssociated", err)
	}
}

func TestWalletBackupKeyRejectsMissingAccount(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	err = w.BackupKey(testManagerID, keystore.PurposeTransaction, backupDir)
	if err == nil {
		t.Fatal("BackupKey() succeeded for an unknown account")
	}
}

func TestWalletBackupKeyRejectsPurposeMismatch(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	// The account claims a transaction key while the key file holds a
	// contract key.
	contractKeyID, err := w.keys.Create(keystore.PurposeContract, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if _, err := w.accounts.UpdateKeys(
		a.ID,
		account.KeyReferences{Transaction: contractKeyID},
	); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	err = w.BackupKey(a.ID, keystore.PurposeTransaction, backupDir)
	if !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("BackupKey() error = %v, want ErrKeyPurposeMismatch", err)
	}

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("the rejected backup wrote %d files", len(entries))
	}
}

func TestWalletBackupKeyRejectsExistingBackup(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.BackupKey(a.ID, keystore.PurposeTransaction, backupDir); err != nil {
		t.Fatalf("BackupKey() error = %v", err)
	}

	before, err := os.ReadFile(filepath.Join(backupDir, keyID+".pqk"))
	if err != nil {
		t.Fatal(err)
	}

	err = w.BackupKey(a.ID, keystore.PurposeTransaction, backupDir)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("BackupKey() error = %v, want os.ErrExist", err)
	}

	after, err := os.ReadFile(filepath.Join(backupDir, keyID+".pqk"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the rejected backup changed the existing backup file")
	}
}

func TestWalletRestoreKeyPersistsReference(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.BackupKey(a.ID, keystore.PurposeTransaction, backupDir); err != nil {
		t.Fatalf("BackupKey() error = %v", err)
	}

	// The key file and the account reference are removed, the wallet then
	// holds a backup only.
	if _, err := w.accounts.UpdateKeys(a.ID, account.KeyReferences{}); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	if err := os.Remove(filepath.Join(w.dir, "keys", keyID+".pqk")); err != nil {
		t.Fatal(err)
	}

	if err := w.RestoreKey(a.ID, keystore.PurposeTransaction, backupDir, keyID); err != nil {
		t.Fatalf("RestoreKey() error = %v", err)
	}

	restored, err := w.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}
	if restored.Keys.Transaction != keyID {
		t.Fatalf("restored transaction key = %q, want %q", restored.Keys.Transaction, keyID)
	}

	backup, err := os.ReadFile(filepath.Join(backupDir, keyID+".pqk"))
	if err != nil {
		t.Fatal(err)
	}
	restoredFile, err := os.ReadFile(filepath.Join(w.dir, "keys", keyID+".pqk"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backup, restoredFile) {
		t.Fatal("the restored key file differs from the backup file")
	}
}

func TestWalletRestoreKeyKeepsKeyLocked(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.BackupKey(a.ID, keystore.PurposeTransaction, backupDir); err != nil {
		t.Fatalf("BackupKey() error = %v", err)
	}

	if _, err := w.accounts.UpdateKeys(a.ID, account.KeyReferences{}); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	if err := os.Remove(filepath.Join(w.dir, "keys", keyID+".pqk")); err != nil {
		t.Fatal(err)
	}

	if err := w.RestoreKey(a.ID, keystore.PurposeTransaction, backupDir, keyID); err != nil {
		t.Fatalf("RestoreKey() error = %v", err)
	}

	unlocked, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("the restored key must stay locked")
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	if err := w.LockKey(a.ID, keystore.PurposeTransaction); err != nil {
		t.Fatalf("LockKey() error = %v", err)
	}

	err = w.UnlockKey(a.ID, keystore.PurposeTransaction, []byte("incorrect-passphrase"))
	if !errors.Is(err, keystore.ErrDecryptFailed) {
		t.Fatalf("UnlockKey() error = %v, want ErrDecryptFailed", err)
	}
}

func TestWalletRestoreKeyRejectsPurposeMismatch(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.keys.Backup(keyID, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	// The account does not reference the key any more, so the purpose of
	// the backup is the only thing that can reject the restore.
	if _, err := w.accounts.UpdateKeys(a.ID, account.KeyReferences{}); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	if err := os.Remove(filepath.Join(w.dir, "keys", keyID+".pqk")); err != nil {
		t.Fatal(err)
	}

	err = w.RestoreKey(a.ID, keystore.PurposeContract, backupDir, keyID)
	if !errors.Is(err, keystore.ErrPurposeMismatch) {
		t.Fatalf("RestoreKey() error = %v, want ErrPurposeMismatch", err)
	}

	if _, err := os.Stat(filepath.Join(w.dir, "keys", keyID+".pqk")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the rejected restore created a key file: %v", err)
	}
}

func TestWalletRestoreKeyRejectsOccupiedSlot(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	// The account slot of the transaction purpose is already taken.
	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	// The restored key is a different key that no account references.
	otherKeyID, err := w.keys.Create(keystore.PurposeContract, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.keys.Backup(otherKeyID, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	// The key file is removed, so the rejected restore must not create it.
	if err := os.Remove(filepath.Join(w.dir, "keys", otherKeyID+".pqk")); err != nil {
		t.Fatal(err)
	}

	err = w.RestoreKey(a.ID, keystore.PurposeTransaction, backupDir, otherKeyID)
	if !errors.Is(err, ErrKeyAlreadyAssociated) {
		t.Fatalf("RestoreKey() error = %v, want ErrKeyAlreadyAssociated", err)
	}

	if _, err := os.Stat(filepath.Join(w.dir, "keys", otherKeyID+".pqk")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the rejected restore created a key file: %v", err)
	}
}

func TestWalletRestoreKeyRejectsKeyUsedByAnotherAccount(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	first, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	second, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(first.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.keys.Backup(keyID, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	if err := os.Remove(filepath.Join(w.dir, "keys", keyID+".pqk")); err != nil {
		t.Fatal(err)
	}

	err = w.RestoreKey(second.ID, keystore.PurposeTransaction, backupDir, keyID)
	if !errors.Is(err, ErrKeyAlreadyAssociated) {
		t.Fatalf("RestoreKey() error = %v, want ErrKeyAlreadyAssociated", err)
	}

	if _, err := os.Stat(filepath.Join(w.dir, "keys", keyID+".pqk")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the rejected restore created a key file: %v", err)
	}
}

func TestWalletRestoreKeyRejectsExistingKeyFile(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.keys.Backup(keyID, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	// The account slot is free, the key file of the wallet still exists.
	if _, err := w.accounts.UpdateKeys(a.ID, account.KeyReferences{}); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	before, err := os.ReadFile(filepath.Join(w.dir, "keys", keyID+".pqk"))
	if err != nil {
		t.Fatal(err)
	}

	err = w.RestoreKey(a.ID, keystore.PurposeTransaction, backupDir, keyID)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("RestoreKey() error = %v, want os.ErrExist", err)
	}

	after, err := os.ReadFile(filepath.Join(w.dir, "keys", keyID+".pqk"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the rejected restore changed the existing key file")
	}
}

func TestWalletBackupAndRestoreRejectClosedWallet(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if err := w.BackupKey(a.ID, keystore.PurposeTransaction, backupDir); !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("BackupKey() error = %v, want ErrWalletClosed", err)
	}

	err = w.RestoreKey(a.ID, keystore.PurposeTransaction, backupDir, keyID)
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("RestoreKey() error = %v, want ErrWalletClosed", err)
	}
}

func TestWalletBackupAndRestoreRejectUnsupportedPurposes(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	purposes := []keystore.Purpose{
		keystore.PurposeConsensus,
		keystore.Purpose("unknown"),
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			err := w.BackupKey(a.ID, purpose, backupDir)
			if !errors.Is(err, ErrUnsupportedKeyPurpose) {
				t.Fatalf("BackupKey() error = %v, want ErrUnsupportedKeyPurpose", err)
			}

			err = w.RestoreKey(a.ID, purpose, backupDir, testManagerID)
			if !errors.Is(err, ErrUnsupportedKeyPurpose) {
				t.Fatalf("RestoreKey() error = %v, want ErrUnsupportedKeyPurpose", err)
			}
		})
	}
}

func TestWalletRestoreKeyKeepsFileWhenAssociationFails(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.BackupKey(a.ID, keystore.PurposeTransaction, backupDir); err != nil {
		t.Fatalf("BackupKey() error = %v", err)
	}

	if _, err := w.accounts.UpdateKeys(a.ID, account.KeyReferences{}); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	if err := os.Remove(filepath.Join(w.dir, "keys", keyID+".pqk")); err != nil {
		t.Fatal(err)
	}

	// The account directory cannot be written any more, so the account
	// reference cannot be persisted.
	accountsDir := filepath.Join(w.dir, "accounts")
	if err := os.Chmod(accountsDir, 0500); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(accountsDir, 0700); err != nil {
			t.Errorf("Chmod() error = %v", err)
		}
	}()

	err = w.RestoreKey(a.ID, keystore.PurposeTransaction, backupDir, keyID)
	if err == nil {
		t.Fatal("RestoreKey() succeeded although the reference could not be written")
	}
	if errors.Is(err, ErrWalletClosed) {
		t.Fatalf("RestoreKey() error = %v, want a persistence error", err)
	}

	// The restored key file must not be removed.
	if _, err := os.Stat(filepath.Join(w.dir, "keys", keyID+".pqk")); err != nil {
		t.Fatalf("the restored key file was removed: %v", err)
	}
}

func TestConcurrentRestoreKeyAndAccountOperations(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	if err := w.keys.Backup(keyID, backupDir); err != nil {
		t.Fatalf("Backup() error = %v", err)
	}

	if _, err := w.accounts.UpdateKeys(a.ID, account.KeyReferences{}); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	if err := os.Remove(filepath.Join(w.dir, "keys", keyID+".pqk")); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)

	wg.Add(1)
	go func() {
		defer wg.Done()
		errs <- w.RestoreKey(a.ID, keystore.PurposeTransaction, backupDir, keyID)
	}()

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := w.CreateKey(a.ID, keystore.PurposeContract, testPassphrase)
			errs <- err
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		if err == nil {
			continue
		}

		switch {
		case errors.Is(err, ErrKeyAlreadyAssociated):
		case errors.Is(err, os.ErrExist):
		default:
			t.Errorf("concurrent operation returned unexpected error: %v", err)
		}
	}
}

func TestConcurrentCloseAndBackupRestore(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	backupDir := newWalletBackupDir(t)

	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond)
		_ = w.Close()
	}()

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := w.BackupKey(a.ID, keystore.PurposeTransaction, backupDir)
			if err != nil &&
				!errors.Is(err, ErrWalletClosed) &&
				!errors.Is(err, os.ErrExist) {
				t.Errorf("BackupKey() error = %v", err)
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			err := w.RestoreKey(a.ID, keystore.PurposeTransaction, backupDir, keyID)
			if err != nil &&
				!errors.Is(err, ErrWalletClosed) &&
				!errors.Is(err, os.ErrExist) &&
				!errors.Is(err, ErrKeyAlreadyAssociated) {
				t.Errorf("RestoreKey() error = %v", err)
			}
		}()
	}

	wg.Wait()
}

// ---------------------------------------------------------------------------
// Transaction signing.
// ---------------------------------------------------------------------------

func TestWalletSignTransaction(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	message := []byte("PQChain wallet transaction signing test")

	signature, err := w.SignTransaction(a.ID, message)
	if err != nil {
		t.Fatalf("SignTransaction() error = %v", err)
	}

	if len(signature) != mldsa.SignatureSize {
		t.Fatalf("signature length = %d, want %d", len(signature), mldsa.SignatureSize)
	}

	publicKey, err := w.keys.PublicKey(keyID)
	if err != nil {
		t.Fatalf("PublicKey() error = %v", err)
	}

	pk, err := mldsa.NewPublicKey(publicKey)
	if err != nil {
		t.Fatalf("NewPublicKey() error = %v", err)
	}

	if err := pk.Verify(message, signature, domain.Transaction); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	// A modified message must not verify.
	tampered := append([]byte(nil), message...)
	tampered[0] ^= 0x01

	if err := pk.Verify(tampered, signature, domain.Transaction); err == nil {
		t.Fatal("the signature verified a modified message")
	}
}

func TestWalletSignTransactionRequiresAssociation(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	_, err = w.SignTransaction(a.ID, []byte("message"))
	if !errors.Is(err, ErrKeyNotAssociated) {
		t.Fatalf("SignTransaction() error = %v, want ErrKeyNotAssociated", err)
	}
}

func TestWalletSignTransactionRequiresUnlockedKey(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	// The key stays locked.
	_, err = w.SignTransaction(a.ID, []byte("message"))
	if !errors.Is(err, keymanager.ErrKeyNotUnlocked) {
		t.Fatalf("SignTransaction() error = %v, want ErrKeyNotUnlocked", err)
	}
}

func TestWalletSignTransactionRejectsUnknownAccount(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	_, err = w.SignTransaction(testManagerID, []byte("message"))
	if !errors.Is(err, account.ErrAccountNotFound) {
		t.Fatalf("SignTransaction() error = %v, want ErrAccountNotFound", err)
	}

	_, err = w.SignTransaction("not-an-account-id", []byte("message"))
	if !errors.Is(err, account.ErrInvalidID) {
		t.Fatalf("SignTransaction() error = %v, want ErrInvalidID", err)
	}
}

func TestWalletSignTransactionRejectsClosedWallet(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	_, err = w.SignTransaction(a.ID, []byte("message"))
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("SignTransaction() error = %v, want ErrWalletClosed", err)
	}

	var closed *Wallet
	_, err = closed.SignTransaction(a.ID, []byte("message"))
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("SignTransaction() error = %v, want ErrWalletClosed", err)
	}
}

func TestWalletSignTransactionRejectsContractKey(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	// An account that only holds a contract key cannot sign a transaction.
	if _, err := w.CreateKey(a.ID, keystore.PurposeContract, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	_, err = w.SignTransaction(a.ID, []byte("message"))
	if !errors.Is(err, ErrKeyNotAssociated) {
		t.Fatalf("SignTransaction() error = %v, want ErrKeyNotAssociated", err)
	}

	// An account that claims a transaction key while the key file holds a
	// contract key is rejected as well.
	contractKeyID, err := w.keys.Create(keystore.PurposeContract, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	second, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.accounts.UpdateKeys(
		second.ID,
		account.KeyReferences{Transaction: contractKeyID},
	); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	_, err = w.SignTransaction(second.ID, []byte("message"))
	if !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("SignTransaction() error = %v, want ErrKeyPurposeMismatch", err)
	}
}

func TestWalletSignTransactionDoesNotModifyFiles(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	paths := []string{
		filepath.Join(w.dir, "accounts", a.ID+".pqa"),
		filepath.Join(w.dir, "keys", keyID+".pqk"),
	}

	before := make([][]byte, 0, len(paths))
	beforeTimes := make([]time.Time, 0, len(paths))

	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		before = append(before, data)
		beforeTimes = append(beforeTimes, info.ModTime())
	}

	if _, err := w.SignTransaction(a.ID, []byte("message")); err != nil {
		t.Fatalf("SignTransaction() error = %v", err)
	}

	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, before[i]) {
			t.Fatalf("the signature changed the content of %s", path)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(beforeTimes[i]) {
			t.Fatalf("the signature changed the modification time of %s", path)
		}
	}
}

func TestConcurrentSignTransactionAndLockClose(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	message := []byte("PQChain wallet concurrent signing test")

	var wg sync.WaitGroup
	errs := make(chan error, 64)

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			for j := 0; j < 5; j++ {
				if _, err := w.SignTransaction(a.ID, message); err != nil {
					errs <- err
				}
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()

			for j := 0; j < 5; j++ {
				if err := w.LockKey(a.ID, keystore.PurposeTransaction); err != nil {
					errs <- err
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond)
		_ = w.Close()
	}()

	wg.Wait()
	close(errs)

	for err := range errs {
		switch {
		case errors.Is(err, ErrWalletClosed):
		case errors.Is(err, keymanager.ErrKeyNotUnlocked):
		case errors.Is(err, keymanager.ErrManagerClosed):
		default:
			t.Errorf("concurrent operation returned unexpected error: %v", err)
		}
	}
}

// ---------------------------------------------------------------------------
// Transaction data signing.
// ---------------------------------------------------------------------------

// testWalletAddress returns a fixed non-zero address.
func testWalletAddress(seed byte) transaction.Address {
	var address transaction.Address

	for i := range address {
		address[i] = seed
	}

	return address
}

// walletTestTransaction returns a valid transaction for the given sender.
func walletTestTransaction(sender transaction.Address) *transaction.Transaction {
	return &transaction.Transaction{
		Version:          transaction.TxFormatVersion,
		ChainID:          "pqchain-testnet",
		Sender:           sender,
		Recipient:        testWalletAddress(0x22),
		Nonce:            3,
		Amount:           1000,
		Fee:              10,
		ExpirationHeight: 500,
	}
}

// walletKeyAddress returns the address that belongs to the key of an account.
func walletKeyAddress(t *testing.T, w *Wallet, keyID string) transaction.Address {
	t.Helper()

	publicKey, err := w.keys.PublicKey(keyID)
	if err != nil {
		t.Fatalf("PublicKey() error = %v", err)
	}

	address, err := transaction.AddressFromPublicKey(publicKey)
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	return address
}

func TestWalletSignTransactionData(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	tx := walletTestTransaction(walletKeyAddress(t, w, keyID))

	signed, err := w.SignTransactionData(a.ID, tx)
	if err != nil {
		t.Fatalf("SignTransactionData() error = %v", err)
	}

	if signed == nil {
		t.Fatal("SignTransactionData() returned no signed transaction")
	}

	if err := signed.Verify(); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	if !reflect.DeepEqual(signed.Transaction, *tx) {
		t.Fatalf("the signed transaction = %+v, want %+v", signed.Transaction, *tx)
	}

	publicKey, err := w.keys.PublicKey(keyID)
	if err != nil {
		t.Fatalf("PublicKey() error = %v", err)
	}

	if !bytes.Equal(signed.PublicKey[:], publicKey) {
		t.Fatal("the signed transaction does not hold the public key of the account")
	}

	if signed.Signature == ([mldsa.SignatureSize]byte{}) {
		t.Fatal("the signed transaction does not hold a signature")
	}

	// The signature covers the signing preimage of the transaction.
	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	pk, err := mldsa.NewPublicKey(publicKey)
	if err != nil {
		t.Fatalf("NewPublicKey() error = %v", err)
	}

	if err := pk.Verify(preimage, signed.Signature[:], domain.Transaction); err != nil {
		t.Fatalf("the signature does not verify over the preimage: %v", err)
	}
}

func TestWalletSignTransactionDataRejectsSenderMismatch(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	// The sender is the address of another key.
	tx := walletTestTransaction(testWalletAddress(0x55))

	signed, err := w.SignTransactionData(a.ID, tx)
	if !errors.Is(err, ErrTransactionSenderMismatch) {
		t.Fatalf("SignTransactionData() error = %v, want ErrTransactionSenderMismatch", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}
}

func TestWalletSignTransactionDataChecksTheSenderBeforeSigning(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	// The key stays locked. The sender check must happen before the
	// signature, so the mismatch is reported and not the locked key.
	tx := walletTestTransaction(testWalletAddress(0x55))

	signed, err := w.SignTransactionData(a.ID, tx)
	if !errors.Is(err, ErrTransactionSenderMismatch) {
		t.Fatalf("SignTransactionData() error = %v, want ErrTransactionSenderMismatch", err)
	}

	if errors.Is(err, keymanager.ErrKeyNotUnlocked) {
		t.Fatal("the signature was attempted before the sender check")
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}
}

func TestWalletSignTransactionDataRequiresAssociation(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	tx := walletTestTransaction(testWalletAddress(0x55))

	signed, err := w.SignTransactionData(a.ID, tx)
	if !errors.Is(err, ErrKeyNotAssociated) {
		t.Fatalf("SignTransactionData() error = %v, want ErrKeyNotAssociated", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}
}

func TestWalletSignTransactionDataRequiresUnlockedKey(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	// The key stays locked.
	tx := walletTestTransaction(walletKeyAddress(t, w, keyID))

	signed, err := w.SignTransactionData(a.ID, tx)
	if !errors.Is(err, keymanager.ErrKeyNotUnlocked) {
		t.Fatalf("SignTransactionData() error = %v, want ErrKeyNotUnlocked", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}
}

func TestWalletSignTransactionDataRejectsContractKey(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	// An account that only holds a contract key cannot sign a transaction.
	if _, err := w.CreateKey(a.ID, keystore.PurposeContract, testPassphrase); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	tx := walletTestTransaction(testWalletAddress(0x55))

	signed, err := w.SignTransactionData(a.ID, tx)
	if !errors.Is(err, ErrKeyNotAssociated) {
		t.Fatalf("SignTransactionData() error = %v, want ErrKeyNotAssociated", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}

	// An account that claims a transaction key while the key file holds a
	// contract key is rejected as well.
	contractKeyID, err := w.keys.Create(keystore.PurposeContract, testPassphrase)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	second, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.accounts.UpdateKeys(
		second.ID,
		account.KeyReferences{Transaction: contractKeyID},
	); err != nil {
		t.Fatalf("UpdateKeys() error = %v", err)
	}

	signed, err = w.SignTransactionData(second.ID, tx)
	if !errors.Is(err, ErrKeyPurposeMismatch) {
		t.Fatalf("SignTransactionData() error = %v, want ErrKeyPurposeMismatch", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}
}

func TestWalletSignTransactionDataRejectsUnknownAccount(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	tx := walletTestTransaction(testWalletAddress(0x55))

	signed, err := w.SignTransactionData(testManagerID, tx)
	if !errors.Is(err, account.ErrAccountNotFound) {
		t.Fatalf("SignTransactionData() error = %v, want ErrAccountNotFound", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}

	signed, err = w.SignTransactionData("not-an-account-id", tx)
	if !errors.Is(err, account.ErrInvalidID) {
		t.Fatalf("SignTransactionData() error = %v, want ErrInvalidID", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}
}

func TestWalletSignTransactionDataRejectsInvalidTransaction(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	cases := []struct {
		name string
		edit func(tx *transaction.Transaction)
		want error
	}{
		{
			name: "version",
			edit: func(tx *transaction.Transaction) { tx.Version = 9 },
			want: transaction.ErrInvalidVersion,
		},
		{
			name: "chain ID",
			edit: func(tx *transaction.Transaction) { tx.ChainID = "PQCHAIN" },
			want: transaction.ErrInvalidChainID,
		},
		{
			name: "recipient",
			edit: func(tx *transaction.Transaction) { tx.Recipient = transaction.Address{} },
			want: transaction.ErrInvalidAddress,
		},
		{
			name: "amount",
			edit: func(tx *transaction.Transaction) { tx.Amount = 0 },
			want: transaction.ErrInvalidAmount,
		},
		{
			name: "expiration",
			edit: func(tx *transaction.Transaction) { tx.ExpirationHeight = 0 },
			want: transaction.ErrInvalidExpiration,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := walletTestTransaction(walletKeyAddress(t, w, keyID))
			tc.edit(tx)

			signed, err := w.SignTransactionData(a.ID, tx)
			if !errors.Is(err, tc.want) {
				t.Fatalf("SignTransactionData() error = %v, want %v", err, tc.want)
			}

			if signed != nil {
				t.Fatal("SignTransactionData() returned a signed transaction")
			}
		})
	}
}

func TestWalletSignTransactionDataRejectsNilTransaction(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	signed, err := w.SignTransactionData(a.ID, nil)
	if !errors.Is(err, transaction.ErrNilTransaction) {
		t.Fatalf("SignTransactionData() error = %v, want ErrNilTransaction", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}
}

func TestWalletSignTransactionDataRejectsClosedWallet(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	tx := walletTestTransaction(walletKeyAddress(t, w, keyID))

	closed := &Wallet{}

	signed, err := closed.SignTransactionData(a.ID, tx)
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("SignTransactionData() error = %v, want ErrWalletClosed", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	signed, err = w.SignTransactionData(a.ID, tx)
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("SignTransactionData() error = %v, want ErrWalletClosed", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}

	var nilWallet *Wallet

	signed, err = nilWallet.SignTransactionData(a.ID, tx)
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("SignTransactionData() error = %v, want ErrWalletClosed", err)
	}

	if signed != nil {
		t.Fatal("SignTransactionData() returned a signed transaction")
	}
}

func TestWalletSignTransactionDataDoesNotModifyTheTransaction(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	tx := walletTestTransaction(walletKeyAddress(t, w, keyID))
	before := *tx

	if _, err := w.SignTransactionData(a.ID, tx); err != nil {
		t.Fatalf("SignTransactionData() error = %v", err)
	}

	if !reflect.DeepEqual(*tx, before) {
		t.Fatalf("the transaction changed: %+v, want %+v", *tx, before)
	}
}

func TestWalletSignTransactionDataDoesNotModifyFiles(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	paths := []string{
		filepath.Join(w.dir, "accounts", a.ID+".pqa"),
		filepath.Join(w.dir, "keys", keyID+".pqk"),
	}

	before := make([][]byte, 0, len(paths))
	beforeTimes := make([]time.Time, 0, len(paths))

	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		before = append(before, data)
		beforeTimes = append(beforeTimes, info.ModTime())
	}

	tx := walletTestTransaction(walletKeyAddress(t, w, keyID))

	if _, err := w.SignTransactionData(a.ID, tx); err != nil {
		t.Fatalf("SignTransactionData() error = %v", err)
	}

	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, before[i]) {
			t.Fatalf("the signature changed the content of %s", path)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(beforeTimes[i]) {
			t.Fatalf("the signature changed the modification time of %s", path)
		}
	}
}

func TestWalletSignTransactionDataKeepsTheKeyUnlocked(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	tx := walletTestTransaction(walletKeyAddress(t, w, keyID))

	if _, err := w.SignTransactionData(a.ID, tx); err != nil {
		t.Fatalf("SignTransactionData() error = %v", err)
	}

	unlocked, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}

	if !unlocked {
		t.Fatal("the key was locked by the signature")
	}

	// The old signing interface still works with the same key.
	message := []byte("PQChain wallet legacy signing test")

	signature, err := w.SignTransaction(a.ID, message)
	if err != nil {
		t.Fatalf("SignTransaction() error = %v", err)
	}

	publicKey, err := w.keys.PublicKey(keyID)
	if err != nil {
		t.Fatalf("PublicKey() error = %v", err)
	}

	pk, err := mldsa.NewPublicKey(publicKey)
	if err != nil {
		t.Fatalf("NewPublicKey() error = %v", err)
	}

	if err := pk.Verify(message, signature, domain.Transaction); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}

func TestConcurrentSignTransactionDataAndLockClose(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	tx := walletTestTransaction(walletKeyAddress(t, w, keyID))

	var wg sync.WaitGroup
	errs := make(chan error, 64)

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			for j := 0; j < 5; j++ {
				if _, err := w.SignTransactionData(a.ID, tx); err != nil {
					errs <- err
				}
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()

			for j := 0; j < 5; j++ {
				if err := w.LockKey(a.ID, keystore.PurposeTransaction); err != nil {
					errs <- err
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(2 * time.Millisecond)
		_ = w.Close()
	}()

	wg.Wait()
	close(errs)

	for err := range errs {
		switch {
		case errors.Is(err, ErrWalletClosed):
		case errors.Is(err, keymanager.ErrKeyNotUnlocked):
		case errors.Is(err, keymanager.ErrManagerClosed):
		default:
			t.Errorf("concurrent operation returned unexpected error: %v", err)
		}
	}
}

// ---------------------------------------------------------------------------
// Parameter set identity.
// ---------------------------------------------------------------------------

// TestWalletKeyParameterSetReportsTheKeyIdentity checks that the wallet
// reports the parameter set of the key that an account associates with a
// purpose.
//
// An unlocked key reports the identity of its key material. A locked key has
// no decrypted key material, so it reports the algorithm declaration of its
// keystore file. The two agree for a key of a wallet.
func TestWalletKeyParameterSetReportsTheKeyIdentity(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	// The report of a locked key is the declaration of the keystore file.
	locked, err := w.KeyParameterSet(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("KeyParameterSet() on a locked key error = %v", err)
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

	// The locked report is the algorithm declaration of the keystore file.
	declaration, err := keystore.Load(
		filepath.Join(auditKeysDir(w), keyID+".pqk"),
	)
	if err != nil {
		t.Fatalf("keystore.Load() error = %v", err)
	}

	fromFile, err := mldsa.ParameterSetFromString(declaration.Key.Algorithm)
	if err != nil {
		t.Fatalf("ParameterSetFromString() error = %v", err)
	}

	if fromFile != locked {
		t.Fatalf(
			"the locked parameter set is 0x%02x and the declaration is 0x%02x",
			uint8(locked),
			uint8(fromFile),
		)
	}

	// The key is still locked, so the report cannot have come from decrypted
	// key material.
	unlocked, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("the report of the parameter set unlocked the key")
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	// The report of an unlocked key is the identity of its key material.
	current, err := w.KeyParameterSet(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("KeyParameterSet() on an unlocked key error = %v", err)
	}

	if current != locked {
		t.Fatalf(
			"the unlocked parameter set is 0x%02x and the locked one is 0x%02x",
			uint8(current),
			uint8(locked),
		)
	}

	if err := w.LockKey(a.ID, keystore.PurposeTransaction); err != nil {
		t.Fatalf("LockKey() error = %v", err)
	}

	relocked, err := w.KeyParameterSet(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("KeyParameterSet() on a relocked key error = %v", err)
	}

	if relocked != locked {
		t.Fatalf(
			"the relocked parameter set is 0x%02x and the locked one is 0x%02x",
			uint8(relocked),
			uint8(locked),
		)
	}
}

// TestWalletKeyParameterSetMatchesTheKeyManager checks that the wallet and
// the key manager report the same identity for the same key, in the locked
// state and in the unlocked state.
func TestWalletKeyParameterSetMatchesTheKeyManager(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	purposes := []keystore.Purpose{
		keystore.PurposeTransaction,
		keystore.PurposeContract,
		keystore.PurposeKeyRotation,
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			keyID, err := w.CreateKey(a.ID, purpose, testPassphrase)
			if err != nil {
				t.Fatalf("CreateKey() error = %v", err)
			}

			fromWallet, err := w.KeyParameterSet(a.ID, purpose)
			if err != nil {
				t.Fatalf("KeyParameterSet() error = %v", err)
			}

			fromManager, err := w.keys.ParameterSet(keyID)
			if err != nil {
				t.Fatalf("keys.ParameterSet() error = %v", err)
			}

			if fromWallet != fromManager {
				t.Fatalf(
					"the wallet reports 0x%02x and the key manager reports 0x%02x",
					uint8(fromWallet),
					uint8(fromManager),
				)
			}

			if err := w.UnlockKey(a.ID, purpose, testPassphrase); err != nil {
				t.Fatalf("UnlockKey() error = %v", err)
			}

			fromWallet, err = w.KeyParameterSet(a.ID, purpose)
			if err != nil {
				t.Fatalf("KeyParameterSet() on an unlocked key error = %v", err)
			}

			fromManager, err = w.keys.ParameterSet(keyID)
			if err != nil {
				t.Fatalf("keys.ParameterSet() error = %v", err)
			}

			if fromWallet != fromManager {
				t.Fatalf(
					"the wallet reports 0x%02x and the key manager reports 0x%02x",
					uint8(fromWallet),
					uint8(fromManager),
				)
			}
		})
	}
}

// TestWalletKeyParameterSetReportsTheKeyMaterialOfAnUnlockedKey checks that
// the report of an unlocked key is the identity of the key material and not
// the algorithm declaration of the keystore file.
//
// The algorithm declaration of the file is changed to a value that the
// keystore does not accept. The key is unlocked, so the wallet resolves the
// key in memory and reports the identity of the key material. The wallet
// never reads the file of an unlocked key.
func TestWalletKeyParameterSetReportsTheKeyMaterialOfAnUnlockedKey(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	path := filepath.Join(auditKeysDir(w), keyID+".pqk")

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

	// The key is unlocked, so the wallet resolves it in memory. The identity
	// is the identity of the key material and not the declaration of the
	// changed file.
	parameterSet, err := w.KeyParameterSet(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("KeyParameterSet() error = %v", err)
	}

	if parameterSet != mldsa.ParameterSetMLDSA65 {
		t.Fatalf(
			"the parameter set is 0x%02x, want 0x%02x",
			uint8(parameterSet),
			uint8(mldsa.ParameterSetMLDSA65),
		)
	}

	// The key is still usable, so the report changed nothing.
	tx := walletTestTransaction(walletKeyAddress(t, w, keyID))

	signed, err := w.SignTransactionData(a.ID, tx)
	if err != nil {
		t.Fatalf("SignTransactionData() error = %v", err)
	}

	if err := signed.Verify(); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}

// TestWalletKeyParameterSetRejectsInvalidRequests checks that the wallet
// rejects a request that it cannot answer, that it reports the unknown
// parameter set with every error, and that it never panics.
func TestWalletKeyParameterSetRejectsInvalidRequests(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	// A nil wallet must not panic.
	var nilWallet *Wallet

	parameterSet, err := nilWallet.KeyParameterSet(
		a.ID,
		keystore.PurposeTransaction,
	)
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("KeyParameterSet() error = %v, want ErrWalletClosed", err)
	}
	if parameterSet != mldsa.ParameterSetUnknown {
		t.Fatalf(
			"the parameter set is 0x%02x, want the unknown one",
			uint8(parameterSet),
		)
	}

	// A missing account keeps the error of the account manager.
	parameterSet, err = w.KeyParameterSet(
		testManagerID,
		keystore.PurposeTransaction,
	)
	if err == nil {
		t.Fatal("KeyParameterSet() succeeded for a missing account")
	}
	if !account.IsNotExist(err) {
		t.Fatalf("KeyParameterSet() error = %v, want a not-exist error", err)
	}
	if parameterSet != mldsa.ParameterSetUnknown {
		t.Fatalf(
			"the parameter set is 0x%02x, want the unknown one",
			uint8(parameterSet),
		)
	}

	// A purpose that cannot be associated with an account is rejected.
	unsupported := []keystore.Purpose{
		keystore.PurposeConsensus,
		keystore.Purpose("unknown"),
		keystore.Purpose(""),
	}

	for _, purpose := range unsupported {
		if _, err := w.KeyParameterSet(a.ID, purpose); !errors.Is(
			err,
			ErrUnsupportedKeyPurpose,
		) {
			t.Fatalf(
				"KeyParameterSet() error = %v, want ErrUnsupportedKeyPurpose",
				err,
			)
		}
	}

	// A purpose without an associated key is rejected.
	if _, err := w.KeyParameterSet(
		a.ID,
		keystore.PurposeTransaction,
	); !errors.Is(err, ErrKeyNotAssociated) {
		t.Fatalf("KeyParameterSet() error = %v, want ErrKeyNotAssociated", err)
	}

	// A closed wallet reports the closed error.
	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	parameterSet, err = w.KeyParameterSet(a.ID, keystore.PurposeTransaction)
	if !errors.Is(err, ErrWalletClosed) {
		t.Fatalf("KeyParameterSet() error = %v, want ErrWalletClosed", err)
	}
	if parameterSet != mldsa.ParameterSetUnknown {
		t.Fatalf(
			"the parameter set is 0x%02x, want the unknown one",
			uint8(parameterSet),
		)
	}
}

// TestWalletKeyParameterSetRejectsUnsupportedKeyFileDeclaration checks that a
// keystore file whose algorithm declaration the parameter set registry does
// not hold is rejected.
//
// The key is locked, so the wallet resolves the key with associatedKeyID
// first. That resolution reads the purpose of the key, and the purpose lookup
// loads and verifies the keystore file. The changed algorithm declaration is
// therefore rejected in the purpose lookup, before the wallet asks the key
// manager for the parameter set of the key.
func TestWalletKeyParameterSetRejectsUnsupportedKeyFileDeclaration(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	path := filepath.Join(auditKeysDir(w), keyID+".pqk")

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

	parameterSet, err := w.KeyParameterSet(a.ID, keystore.PurposeTransaction)
	if err == nil {
		t.Fatal("KeyParameterSet() succeeded for an unknown algorithm declaration")
	}

	if !errors.Is(err, keystore.ErrUnsupportedAlgorithm) {
		t.Fatalf(
			"KeyParameterSet() error = %v, want keystore.ErrUnsupportedAlgorithm",
			err,
		)
	}

	if parameterSet != mldsa.ParameterSetUnknown {
		t.Fatalf(
			"the parameter set is 0x%02x, want the unknown one",
			uint8(parameterSet),
		)
	}
}

// TestWalletKeyParameterSetDoesNotChangeTheWalletState checks that the report
// of the parameter set changes neither the account, nor the key file, nor the
// lock state of the key, and that the key is still usable afterwards.
func TestWalletKeyParameterSetDoesNotChangeTheWalletState(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	path := filepath.Join(auditKeysDir(w), keyID+".pqk")

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	beforeAccount, err := w.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}

	if _, err := w.KeyParameterSet(
		a.ID,
		keystore.PurposeTransaction,
	); err != nil {
		t.Fatalf("KeyParameterSet() error = %v", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	if !bytes.Equal(before, after) {
		t.Fatal("the report of the parameter set changed the key file")
	}

	afterAccount, err := w.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}

	if !reflect.DeepEqual(beforeAccount.Keys, afterAccount.Keys) {
		t.Fatalf(
			"the key references are %+v, want %+v",
			afterAccount.Keys,
			beforeAccount.Keys,
		)
	}

	// The report must not unlock the key.
	unlocked, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}
	if unlocked {
		t.Fatal("the report of the parameter set unlocked the key")
	}

	if err := w.UnlockKey(a.ID, keystore.PurposeTransaction, testPassphrase); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	if _, err := w.KeyParameterSet(
		a.ID,
		keystore.PurposeTransaction,
	); err != nil {
		t.Fatalf("KeyParameterSet() error = %v", err)
	}

	// The key must still be usable after the report.
	tx := walletTestTransaction(walletKeyAddress(t, w, keyID))

	signed, err := w.SignTransactionData(a.ID, tx)
	if err != nil {
		t.Fatalf("SignTransactionData() error = %v", err)
	}

	if err := signed.Verify(); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}

// TestWalletKeyParameterSetIsSafeDuringConcurrentUse checks that the report
// of the parameter set is safe while the key is locked and unlocked, and
// while the wallet is closed.
func TestWalletKeyParameterSetIsSafeDuringConcurrentUse(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if _, err := w.CreateKey(
		a.ID,
		keystore.PurposeTransaction,
		testPassphrase,
	); err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 64)

	for i := 0; i < 4; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < 5; j++ {
				parameterSet, err := w.KeyParameterSet(
					a.ID,
					keystore.PurposeTransaction,
				)
				if err != nil {
					if !errors.Is(err, ErrWalletClosed) &&
						!errors.Is(err, keymanager.ErrManagerClosed) {
						errs <- fmt.Errorf(
							"concurrent KeyParameterSet: %w",
							err,
						)
					}
					continue
				}

				if parameterSet != mldsa.ParameterSetMLDSA65 {
					errs <- fmt.Errorf(
						"the parameter set is 0x%02x, want 0x%02x",
						uint8(parameterSet),
						uint8(mldsa.ParameterSetMLDSA65),
					)
				}
			}
		}()

		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < 5; j++ {
				if err := w.UnlockKey(
					a.ID,
					keystore.PurposeTransaction,
					testPassphrase,
				); err != nil &&
					!errors.Is(err, ErrWalletClosed) &&
					!errors.Is(err, keymanager.ErrKeyAlreadyUnlocked) {
					errs <- fmt.Errorf("concurrent UnlockKey: %w", err)
				}

				if err := w.LockKey(
					a.ID,
					keystore.PurposeTransaction,
				); err != nil &&
					!errors.Is(err, ErrWalletClosed) &&
					!errors.Is(err, keymanager.ErrKeyNotUnlocked) {
					errs <- fmt.Errorf("concurrent LockKey: %w", err)
				}
			}
		}()
	}

	wg.Add(1)

	go func() {
		defer wg.Done()

		time.Sleep(2 * time.Millisecond)
		_ = w.Close()
	}()

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}
}

// crossLayerParameterSetSeed returns the deterministic seed of the probe key.
//
// The seed makes the probe key reproducible. The probe never draws from a
// random source.
func crossLayerParameterSetSeed() []byte {
	seed := make([]byte, keystore.SeedSize)

	for i := range seed {
		seed[i] = byte(i)
	}

	return seed
}

// assertCrossLayerParameterSet checks that one layer of the project reports
// the ML-DSA-65 parameter set.
//
// The helper names the layer in the failure message, so that a failure names
// the layer that reports the wrong identity.
func assertCrossLayerParameterSet(
	t *testing.T,
	layer string,
	got mldsa.ParameterSet,
) {
	t.Helper()

	if got != mldsa.ParameterSetMLDSA65 {
		t.Fatalf(
			"the %s reports the parameter set 0x%02x, want 0x%02x",
			layer,
			uint8(got),
			uint8(mldsa.ParameterSetMLDSA65),
		)
	}

	if !got.Valid() {
		t.Fatalf("the %s reports an invalid parameter set", layer)
	}
}

// TestWalletKeyParameterSetIsConsistentAcrossLayers checks that the parameter
// set identity of one key of a wallet is the same at every layer of the
// project.
//
// The layers are the ML-DSA package, the keystore package, the key manager,
// the wallet, and the algorithm declaration of the keystore file. The test
// checks the identity in the locked state, in the unlocked state, and in the
// relocked state of the same key, and it checks that the reports change
// nothing.
//
// The private key material of the key of the wallet is not reachable through
// the public API of the project. The identity of that material is therefore
// measured at the keystore layer with keystore.Open, which recovers the
// private key from the encrypted seed of the file, and at the ML-DSA layer
// with the public key of the same key. The identity of the private key layer
// of the ML-DSA package is measured with a key of a known seed, and the
// keystore layer reports the same identity for that seed.
func TestWalletKeyParameterSetIsConsistentAcrossLayers(t *testing.T) {
	m, _ := newWalletTestManager(t)

	w, err := m.Create()
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	a, err := w.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	// Scenario A: the key is created and the account associates it.
	keyID, err := w.CreateKey(a.ID, keystore.PurposeTransaction, testPassphrase)
	if err != nil {
		t.Fatalf("CreateKey() error = %v", err)
	}

	associated, err := w.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}

	if associated.Keys.Transaction != keyID {
		t.Fatalf(
			"the account associates %q, want %q",
			associated.Keys.Transaction,
			keyID,
		)
	}

	keyPath := filepath.Join(auditKeysDir(w), keyID+".pqk")

	contentBefore, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	file, err := keystore.Load(keyPath)
	if err != nil {
		t.Fatalf("keystore.Load() error = %v", err)
	}

	// The declaration of the file is the algorithm identifier that the
	// keystore package approves.
	if file.Key.Algorithm != keystore.KeyAlgorithm {
		t.Fatalf(
			"the algorithm declaration is %q, want %q",
			file.Key.Algorithm,
			keystore.KeyAlgorithm,
		)
	}

	declared, err := mldsa.ParameterSetFromString(file.Key.Algorithm)
	if err != nil {
		t.Fatalf("ParameterSetFromString() error = %v", err)
	}

	assertCrossLayerParameterSet(t, "keystore file declaration", declared)

	// The ML-DSA layer reports the identity of the public key of the key. The
	// public key is the public part of the key material of the wallet key.
	publicKey, err := mldsa.NewPublicKey(file.Key.PublicKey)
	if err != nil {
		t.Fatalf("mldsa.NewPublicKey() error = %v", err)
	}

	assertCrossLayerParameterSet(
		t,
		"ML-DSA public key layer",
		publicKey.ParameterSet(),
	)

	// The public key of the file must be the public key of the key that the
	// wallet holds.
	walletPublicKey, err := w.keys.PublicKey(keyID)
	if err != nil {
		t.Fatalf("keys.PublicKey() error = %v", err)
	}

	if !bytes.Equal(walletPublicKey, file.Key.PublicKey) {
		t.Fatal("the wallet holds a different public key than the file declares")
	}

	// The ML-DSA layer reports the identity of the private key material. The
	// seed of the key of the wallet is not reachable through the public API
	// of the project, so the private key layer is measured with a key of a
	// known seed.
	if mldsa.SeedSize != keystore.SeedSize {
		t.Fatalf(
			"the ML-DSA seed size is %d, want %d",
			mldsa.SeedSize,
			keystore.SeedSize,
		)
	}

	seed := crossLayerParameterSetSeed()

	probePrivateKey, err := mldsa.NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("mldsa.NewPrivateKeyFromSeed() error = %v", err)
	}

	probeParameterSet := probePrivateKey.ParameterSet()

	assertCrossLayerParameterSet(t, "ML-DSA private key layer", probeParameterSet)

	// The keystore layer reports the same identity for the same material.
	probeFile, err := keystore.Create(
		keystore.PurposeTransaction,
		seed,
		testPassphrase,
		nil,
	)
	if err != nil {
		t.Fatalf("keystore.Create() error = %v", err)
	}

	probeKey, err := keystore.Open(probeFile, testPassphrase)
	if err != nil {
		t.Fatalf("keystore.Open() error = %v", err)
	}

	assertCrossLayerParameterSet(t, "keystore layer", probeKey.ParameterSet())

	if probeKey.ParameterSet() != probeParameterSet {
		t.Fatalf(
			"the keystore layer reports 0x%02x and the ML-DSA layer reports 0x%02x",
			uint8(probeKey.ParameterSet()),
			uint8(probeParameterSet),
		)
	}

	if !bytes.Equal(
		probeKey.PublicKey(),
		probePrivateKey.PublicKey().Bytes(),
	) {
		t.Fatal("the keystore layer and the ML-DSA layer hold different key material")
	}

	// The keystore layer reports the identity of the key material of the key
	// of the wallet. The keystore package recovers the private key from the
	// encrypted seed of the file and rejects the file when the declaration
	// and the recovered key disagree.
	walletKey, err := keystore.Open(file, testPassphrase)
	if err != nil {
		t.Fatalf("keystore.Open() error = %v", err)
	}

	assertCrossLayerParameterSet(
		t,
		"keystore layer of the wallet key",
		walletKey.ParameterSet(),
	)

	if !bytes.Equal(walletKey.PublicKey(), file.Key.PublicKey) {
		t.Fatal("the opened key does not hold the public key of the file")
	}

	// Scenario B: the key is locked.
	unlocked, err := w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}

	if unlocked {
		t.Fatal("the key of the wallet is unlocked")
	}

	lockedWallet, err := w.KeyParameterSet(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("KeyParameterSet() error = %v", err)
	}

	assertCrossLayerParameterSet(t, "wallet layer with a locked key", lockedWallet)

	lockedManager, err := w.keys.ParameterSet(keyID)
	if err != nil {
		t.Fatalf("keys.ParameterSet() error = %v", err)
	}

	assertCrossLayerParameterSet(
		t,
		"key manager layer with a locked key",
		lockedManager,
	)

	if lockedWallet != lockedManager {
		t.Fatalf(
			"the wallet reports 0x%02x and the key manager reports 0x%02x",
			uint8(lockedWallet),
			uint8(lockedManager),
		)
	}

	if lockedWallet != declared {
		t.Fatalf(
			"the wallet reports 0x%02x and the declaration reports 0x%02x",
			uint8(lockedWallet),
			uint8(declared),
		)
	}

	// The report must not unlock the key.
	unlocked, err = w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}

	if unlocked {
		t.Fatal("the report of the parameter set unlocked the key")
	}

	// Scenario C: the key is unlocked.
	if err := w.UnlockKey(
		a.ID,
		keystore.PurposeTransaction,
		testPassphrase,
	); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	unlockedWallet, err := w.KeyParameterSet(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("KeyParameterSet() error = %v", err)
	}

	assertCrossLayerParameterSet(
		t,
		"wallet layer with an unlocked key",
		unlockedWallet,
	)

	unlockedManager, err := w.keys.ParameterSet(keyID)
	if err != nil {
		t.Fatalf("keys.ParameterSet() error = %v", err)
	}

	assertCrossLayerParameterSet(
		t,
		"key manager layer with an unlocked key",
		unlockedManager,
	)

	if unlockedWallet != unlockedManager {
		t.Fatalf(
			"the wallet reports 0x%02x and the key manager reports 0x%02x",
			uint8(unlockedWallet),
			uint8(unlockedManager),
		)
	}

	// The identity of an unlocked key is the identity of its key material.
	// The wallet never reads the file of an unlocked key.
	if unlockedWallet != walletKey.ParameterSet() {
		t.Fatalf(
			"the wallet reports 0x%02x and the key material reports 0x%02x",
			uint8(unlockedWallet),
			uint8(walletKey.ParameterSet()),
		)
	}

	// The report must not lock the key.
	unlocked, err = w.IsKeyUnlocked(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("IsKeyUnlocked() error = %v", err)
	}

	if !unlocked {
		t.Fatal("the report of the parameter set locked the key")
	}

	// Scenario D: the key is locked again.
	if err := w.LockKey(a.ID, keystore.PurposeTransaction); err != nil {
		t.Fatalf("LockKey() error = %v", err)
	}

	relockedWallet, err := w.KeyParameterSet(a.ID, keystore.PurposeTransaction)
	if err != nil {
		t.Fatalf("KeyParameterSet() error = %v", err)
	}

	assertCrossLayerParameterSet(
		t,
		"wallet layer with a relocked key",
		relockedWallet,
	)

	relockedManager, err := w.keys.ParameterSet(keyID)
	if err != nil {
		t.Fatalf("keys.ParameterSet() error = %v", err)
	}

	assertCrossLayerParameterSet(
		t,
		"key manager layer with a relocked key",
		relockedManager,
	)

	if relockedWallet != relockedManager || relockedWallet != declared {
		t.Fatalf(
			"the wallet reports 0x%02x, the key manager reports 0x%02x and the declaration reports 0x%02x",
			uint8(relockedWallet),
			uint8(relockedManager),
			uint8(declared),
		)
	}

	// Scenario E: the reports changed nothing.
	associated, err = w.GetAccount(a.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}

	if associated.Keys.Transaction != keyID {
		t.Fatalf(
			"the account associates %q, want %q",
			associated.Keys.Transaction,
			keyID,
		)
	}

	contentAfter, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	if !bytes.Equal(contentBefore, contentAfter) {
		t.Fatal("the report of the parameter set changed the key file")
	}

	// The key is still usable, so the reports changed nothing.
	if err := w.UnlockKey(
		a.ID,
		keystore.PurposeTransaction,
		testPassphrase,
	); err != nil {
		t.Fatalf("UnlockKey() error = %v", err)
	}

	signed, err := w.SignTransactionData(
		a.ID,
		walletTestTransaction(walletKeyAddress(t, w, keyID)),
	)
	if err != nil {
		t.Fatalf("SignTransactionData() error = %v", err)
	}

	if err := signed.Verify(); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}
