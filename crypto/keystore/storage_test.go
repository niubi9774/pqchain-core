package keystore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func storageTestFile(t *testing.T) *File {
	t.Helper()

	seed := bytes.Repeat([]byte{0x42}, SeedSize)
	passphrase := []byte("storage-test-passphrase")

	file, err := Create(PurposeTransaction, seed, passphrase, nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return file
}

func TestStorageSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallet.json")
	file := storageTestFile(t)

	if err := Save(path, file); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}

	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("file mode = %04o, want 0600", got)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	want, err := Marshal(file)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	got, err := Marshal(loaded)
	if err != nil {
		t.Fatalf("Marshal loaded: %v", err)
	}

	if !bytes.Equal(got, want) {
		t.Fatal("loaded keystore differs from original")
	}
}

func TestStorageSaveDoesNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallet.json")

	original := []byte("existing content")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}

	err := Save(path, storageTestFile(t))
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("Save error = %v, want os.ErrExist", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, original) {
		t.Fatal("existing destination was modified")
	}
}

func TestStorageSaveRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "wallet.json")

	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	err := Save(link, storageTestFile(t))
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("Save error = %v, want os.ErrExist", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep" {
		t.Fatal("symlink target was modified")
	}
}

func TestStorageLoadMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")

	_, err := Load(path)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load error = %v, want os.ErrNotExist", err)
	}
}

func TestStorageLoadRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "wallet.json")

	if err := os.WriteFile(target, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	_, err := Load(link)
	if !errors.Is(err, ErrStorageSymlink) {
		t.Fatalf("Load error = %v, want ErrStorageSymlink", err)
	}
}

func TestStorageLoadRejectsNonRegularFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "directory")

	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if !errors.Is(err, ErrStorageNotRegular) {
		t.Fatalf("Load error = %v, want ErrStorageNotRegular", err)
	}
}

func TestStorageLoadRejectsInsecurePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallet.json")

	if err := os.WriteFile(path, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if !errors.Is(err, ErrInsecureFileMode) {
		t.Fatalf("Load error = %v, want ErrInsecureFileMode", err)
	}
}

func TestStorageLoadRejectsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallet.json")

	data := bytes.Repeat([]byte{' '}, MaxFileSize+1)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("Load error = %v, want ErrFileTooLarge", err)
	}
}

func TestStorageLoadRejectsInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallet.json")

	if err := os.WriteFile(path, []byte("{invalid"), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Load error = %v, want ErrInvalidFormat", err)
	}
}

func TestStorageSaveRejectsEmptyPath(t *testing.T) {
	err := Save("", storageTestFile(t))
	if err == nil {
		t.Fatal("Save accepted empty path")
	}
}

func TestStorageLoadRejectsEmptyPath(t *testing.T) {
	_, err := Load("")
	if err == nil {
		t.Fatal("Load accepted empty path")
	}
}

func TestStorageSaveCleansTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	missingDir := filepath.Join(dir, "missing")
	path := filepath.Join(missingDir, "wallet.json")

	err := Save(path, storageTestFile(t))
	if err == nil {
		t.Fatal("Save unexpectedly succeeded")
	}

	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}

	if len(entries) != 0 {
		t.Fatalf("unexpected leftover entries: %v", entries)
	}
}

func TestStorageConcurrentSaveDoesNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallet.json")

	const workers = 8

	file := storageTestFile(t)
	start := make(chan struct{})
	results := make(chan error, workers)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- Save(path, file)
		}()
	}

	close(start)
	wg.Wait()
	close(results)

	successes := 0
	exists := 0

	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, os.ErrExist):
			exists++
		default:
			t.Fatalf("unexpected Save error: %v", err)
		}
	}

	if successes != 1 {
		t.Fatalf("successful saves = %d, want 1", successes)
	}
	if exists != workers-1 {
		t.Fatalf("exist errors = %d, want %d", exists, workers-1)
	}

	if _, err := Load(path); err != nil {
		t.Fatalf("Load final file: %v", err)
	}
}

func TestStorageSaveNilFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.json")

	if err := Save(path, nil); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Save error = %v, want ErrInvalidFormat", err)
	}

	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destination exists after failed Save: %v", err)
	}
}

func TestStorageSaveDoesNotLeaveTemporaryFileOnExistingDestination(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallet.json")

	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}

	if err := Save(path, storageTestFile(t)); !errors.Is(err, os.ErrExist) {
		t.Fatalf("Save error = %v, want os.ErrExist", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 1 || entries[0].Name() != "wallet.json" {
		t.Fatalf("unexpected directory contents: %v", entries)
	}
}

// ---------------------------------------------------------------------------
// Published destinations.
// ---------------------------------------------------------------------------

// storageRemoveTemporaryFiles removes the temporary files that a failed save
// may have left behind.
func storageRemoveTemporaryFiles(t *testing.T, dir string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
			t.Fatalf("Remove(%q) error = %v", entry.Name(), err)
		}
	}
}

func TestStorageSaveDoesNotReportPublishedBeforePublish(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "before.pqk")

	file := storageTestFile(t)
	if err := Save(path, file); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// The destination exists: the save fails before the publish.
	err := Save(path, storageTestFile(t))
	if err == nil {
		t.Fatal("Save() succeeded for an existing destination")
	}
	if errors.Is(err, ErrPublished) {
		t.Fatalf("Save() error = %v, must not report a published destination", err)
	}
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("Save() error = %v, want os.ErrExist", err)
	}

	// The destination directory does not exist: the save fails before the
	// publish.
	missing := filepath.Join(t.TempDir(), "missing", "before.pqk")
	err = Save(missing, storageTestFile(t))
	if err == nil {
		t.Fatal("Save() succeeded for a missing directory")
	}
	if errors.Is(err, ErrPublished) {
		t.Fatalf("Save() error = %v, must not report a published destination", err)
	}
}

func TestStorageSaveDoesNotReportPublishedWhenPublishFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "link.pqk")

	original := linkFileFn
	linkFileFn = func(oldname string, newname string) error {
		return os.ErrExist
	}
	defer func() {
		linkFileFn = original
	}()

	err := Save(path, storageTestFile(t))
	if err == nil {
		t.Fatal("Save() succeeded although the publish failed")
	}
	if errors.Is(err, ErrPublished) {
		t.Fatalf("Save() error = %v, must not report a published destination", err)
	}
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("Save() error = %v, want os.ErrExist", err)
	}
}

func TestStorageSaveReportsPublishedOnDirectorySyncFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sync.pqk")

	syncErr := errors.New("injected directory sync failure")

	original := syncDirectoryFn
	calls := 0
	syncDirectoryFn = func(path string) error {
		calls++
		if calls == 1 {
			return syncErr
		}
		return original(path)
	}
	defer func() {
		syncDirectoryFn = original
	}()

	err := Save(path, storageTestFile(t))
	if !errors.Is(err, ErrPublished) {
		t.Fatalf("Save() error = %v, want ErrPublished", err)
	}
	if !errors.Is(err, syncErr) {
		t.Fatalf("Save() error = %v, want the injected error", err)
	}

	// The destination was published even though the save failed.
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the destination was not published: %v", err)
	}

	storageRemoveTemporaryFiles(t, dir)
}

func TestStorageSaveReportsPublishedOnCleanupDirectorySyncFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cleanup.pqk")

	syncErr := errors.New("injected cleanup directory sync failure")

	original := syncDirectoryFn
	calls := 0
	syncDirectoryFn = func(path string) error {
		calls++
		if calls == 2 {
			return syncErr
		}
		return original(path)
	}
	defer func() {
		syncDirectoryFn = original
	}()

	err := Save(path, storageTestFile(t))
	if !errors.Is(err, ErrPublished) {
		t.Fatalf("Save() error = %v, want ErrPublished", err)
	}
	if !errors.Is(err, syncErr) {
		t.Fatalf("Save() error = %v, want the injected error", err)
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the destination was not published: %v", err)
	}

	storageRemoveTemporaryFiles(t, dir)
}

func TestStorageSaveReportsPublishedOnTemporaryCleanupFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cleanup.pqk")

	removeErr := errors.New("injected temporary cleanup failure")

	original := removeFileFn
	removeFileFn = func(name string) error {
		return removeErr
	}
	defer func() {
		removeFileFn = original
	}()

	err := Save(path, storageTestFile(t))
	if !errors.Is(err, ErrPublished) {
		t.Fatalf("Save() error = %v, want ErrPublished", err)
	}
	if !errors.Is(err, removeErr) {
		t.Fatalf("Save() error = %v, want the injected error", err)
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the destination was not published: %v", err)
	}

	storageRemoveTemporaryFiles(t, dir)
}
