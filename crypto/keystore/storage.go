package keystore

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var (
	// ErrStorageSymlink indicates that a storage path is a symbolic link.
	ErrStorageSymlink = errors.New("PQChain keystore storage path is a symbolic link")

	// ErrStorageNotRegular indicates that a storage path is not a regular file.
	ErrStorageNotRegular = errors.New("PQChain keystore storage path is not a regular file")

	// ErrInsecureFileMode indicates that a keystore file is accessible
	// by group or other users.
	ErrInsecureFileMode = errors.New("PQChain keystore file permissions are insecure")

	// ErrPublished indicates that the destination of a save was already
	// published even though the save reported an error. The destination
	// file exists and must be treated as written.
	ErrPublished = errors.New("PQChain keystore destination was published")
)

// The operations of a save that can fail after the destination has been
// published are indirections so that the tests can inject a failure. The
// production behaviour is unchanged.
var (
	syncDirectoryFn = syncDirectory
	removeFileFn    = os.Remove
	linkFileFn      = os.Link
)

// Save serializes file and atomically creates a new keystore file at path.
//
// Existing destinations are never overwritten. The temporary file is created
// in the destination directory, written with mode 0600, synced, and then
// published using an atomic hard-link operation. The destination filesystem
// must support hard links.
//
// Save performs no key derivation or encryption.
//
// Once the hard link succeeds, the destination has been published. A later
// directory-sync error is returned without removing the published destination.
func Save(path string, file *File) error {
	if path == "" {
		return fmt.Errorf("keystore save: empty path")
	}

	data, err := Marshal(file)
	if err != nil {
		return fmt.Errorf("keystore save: marshal: %w", err)
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)

	// Reject existing destinations, including dangling symbolic links.
	// os.Link below independently enforces no-replace semantics atomically.
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("keystore save: destination already exists: %w", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("keystore save: inspect destination: %w", err)
	}

	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("keystore save: create temporary file: %w", err)
	}

	tmpName := tmp.Name()
	closed := false

	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		_ = removeFileFn(tmpName)
	}()

	if err := tmp.Chmod(0600); err != nil {
		return fmt.Errorf("keystore save: set temporary file permissions: %w", err)
	}

	if err := writeAll(tmp, data); err != nil {
		return fmt.Errorf("keystore save: write temporary file: %w", err)
	}

	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("keystore save: sync temporary file: %w", err)
	}

	if err := tmp.Close(); err != nil {
		closed = true
		return fmt.Errorf("keystore save: close temporary file: %w", err)
	}
	closed = true

	// os.Link atomically fails if path already exists. It does not replace
	// regular files, directories, or symbolic links.
	if err := linkFileFn(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("keystore save: destination already exists: %w", os.ErrExist)
		}
		return fmt.Errorf("keystore save: publish destination: %w", err)
	}

	// The destination is now published. Every error from here on is
	// reported with ErrPublished, because the destination file exists
	// even though the save failed.
	if err := syncDirectoryFn(dir); err != nil {
		return fmt.Errorf(
			"keystore save: destination published but directory sync failed: %w: %w",
			ErrPublished,
			err,
		)
	}

	// Remove the temporary directory entry. The destination hard link remains.
	if err := removeFileFn(tmpName); err != nil {
		return fmt.Errorf(
			"keystore save: destination published but temporary file cleanup failed: %w: %w",
			ErrPublished,
			err,
		)
	}

	if err := syncDirectoryFn(dir); err != nil {
		return fmt.Errorf(
			"keystore save: destination published but cleanup directory sync failed: %w: %w",
			ErrPublished,
			err,
		)
	}

	return nil
}

// Load reads and strictly parses a keystore file from path.
//
// It rejects symbolic links, non-regular files, files with group/other
// permission bits, and files exceeding MaxFileSize. The file descriptor is
// checked against the path's metadata to detect path substitution.
//
// Load performs no key derivation or decryption.
func Load(path string) (*File, error) {
	if path == "" {
		return nil, fmt.Errorf("keystore load: empty path")
	}

	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("keystore load: inspect path: %w", err)
	}

	if before.Mode()&os.ModeSymlink != 0 {
		return nil, ErrStorageSymlink
	}

	if !before.Mode().IsRegular() {
		return nil, ErrStorageNotRegular
	}

	if before.Mode().Perm()&0077 != 0 {
		return nil, ErrInsecureFileMode
	}

	if before.Size() > MaxFileSize {
		return nil, ErrFileTooLarge
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("keystore load: open file: %w", err)
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("keystore load: stat opened file: %w", err)
	}

	after, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("keystore load: recheck path: %w", err)
	}

	if after.Mode()&os.ModeSymlink != 0 {
		return nil, ErrStorageSymlink
	}

	if !after.Mode().IsRegular() {
		return nil, ErrStorageNotRegular
	}

	if !os.SameFile(opened, after) || !os.SameFile(before, opened) {
		return nil, fmt.Errorf("keystore load: path changed during open")
	}

	if opened.Mode().Perm()&0077 != 0 {
		return nil, ErrInsecureFileMode
	}

	if opened.Size() > MaxFileSize {
		return nil, ErrFileTooLarge
	}

	// Limit the actual read as well as checking Stat size, so a file that
	// grows after Stat cannot cause an unbounded allocation.
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("keystore load: read file: %w", err)
	}

	if len(data) > MaxFileSize {
		return nil, ErrFileTooLarge
	}

	parsed, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("keystore load: parse: %w", err)
	}

	return parsed, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()

	return dir.Sync()
}
