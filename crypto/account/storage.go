package account

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var ErrAccountNotFound = errors.New("PQChain account not found")

func marshalAccount(a *Account) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}

	data, err := jsonv2.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("%w: JSON marshal: %v", ErrInvalidAccount, err)
	}

	if len(data) > MaxFileSize {
		return nil, ErrFileTooLarge
	}

	return data, nil
}

func parseAccount(data []byte) (*Account, error) {
	if len(data) > MaxFileSize {
		return nil, ErrFileTooLarge
	}

	var a Account
	if err := jsonv2.Unmarshal(
		data,
		&a,
		jsonv2.RejectUnknownMembers(true),
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
	); err != nil {
		return nil, fmt.Errorf("%w: JSON parse: %v", ErrInvalidAccount, err)
	}

	if err := a.Validate(); err != nil {
		return nil, err
	}

	return &a, nil
}

// saveAccount atomically creates a new account file without replacement.
func saveAccount(path string, a *Account) error {
	data, err := marshalAccount(a)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)

	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("account save: destination exists: %w", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("account save: inspect destination: %w", err)
	}

	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("account save: create temporary file: %w", err)
	}

	tmpName := tmp.Name()
	closed := false

	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		_ = os.Remove(tmpName)
	}()

	if err := tmp.Chmod(0600); err != nil {
		return err
	}

	if err := writeAll(tmp, data); err != nil {
		return err
	}

	if err := tmp.Sync(); err != nil {
		return err
	}

	if err := tmp.Close(); err != nil {
		closed = true
		return err
	}
	closed = true

	if err := os.Link(tmpName, path); err != nil {
		return fmt.Errorf("account save: publish: %w", err)
	}

	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("account save: published but directory sync failed: %w", err)
	}

	if err := os.Remove(tmpName); err != nil {
		return fmt.Errorf("account save: published but temporary cleanup failed: %w", err)
	}

	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("account save: published but cleanup sync failed: %w", err)
	}

	return nil
}

func loadAccount(path string) (*Account, error) {
	before, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrAccountNotFound, err)
		}
		return nil, err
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
		return nil, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}

	after, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}

	if after.Mode()&os.ModeSymlink != 0 {
		return nil, ErrStorageSymlink
	}

	if !after.Mode().IsRegular() {
		return nil, ErrStorageNotRegular
	}

	if !os.SameFile(before, opened) || !os.SameFile(opened, after) {
		return nil, fmt.Errorf("account load: path changed during open")
	}

	if opened.Mode().Perm()&0077 != 0 {
		return nil, ErrInsecureFileMode
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, err
	}

	if len(data) > MaxFileSize {
		return nil, ErrFileTooLarge
	}

	return parseAccount(data)
}

// replaceAccount atomically replaces an existing account file.
//
// The destination must already exist and must be a regular file with secure
// permissions. The new content is written to a temporary file in the same
// directory, flushed to disk, and then renamed over the destination. The
// destination is therefore never removed first and is never observed in a
// partially written state.
func replaceAccount(path string, a *Account) error {
	data, err := marshalAccount(a)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)

	if err := checkReplaceTarget(path); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("account replace: create temporary file: %w", err)
	}

	tmpName := tmp.Name()
	closed := false
	replaced := false

	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if !replaced {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		return fmt.Errorf("account replace: secure temporary file: %w", err)
	}

	if err := writeAll(tmp, data); err != nil {
		return fmt.Errorf("account replace: write temporary file: %w", err)
	}

	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("account replace: sync temporary file: %w", err)
	}

	if err := tmp.Close(); err != nil {
		closed = true
		return fmt.Errorf("account replace: close temporary file: %w", err)
	}
	closed = true

	// Re-check the destination to detect changes that occurred while the
	// temporary file was being written. This narrows the TOCTOU window but
	// does not eliminate it; the account directory must be trusted and must
	// not be concurrently modified by another process.
	if err := checkReplaceTarget(path); err != nil {
		return err
	}

	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("account replace: rename: %w", err)
	}
	replaced = true

	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf(
			"account replace: the file may have been updated but the directory sync failed: %w",
			err,
		)
	}

	return nil
}

// checkReplaceTarget verifies that path is an existing, regular, securely
// permissioned account file that may be replaced.
func checkReplaceTarget(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %w", ErrAccountNotFound, err)
		}
		return fmt.Errorf("account replace: inspect destination: %w", err)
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

	return nil
}

func deleteAccountFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %w", ErrAccountNotFound, err)
		}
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

	if err := os.Remove(path); err != nil {
		return err
	}

	return syncDirectory(filepath.Dir(path))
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
