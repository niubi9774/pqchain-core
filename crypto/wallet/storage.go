package wallet

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func marshalMetadata(m *Metadata) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}

	data, err := jsonv2.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("%w: JSON marshal: %v", ErrInvalidWallet, err)
	}
	if len(data) > MaxFileSize {
		return nil, ErrFileTooLarge
	}
	return data, nil
}

func parseMetadata(data []byte) (*Metadata, error) {
	if len(data) > MaxFileSize {
		return nil, ErrFileTooLarge
	}

	var m Metadata
	if err := jsonv2.Unmarshal(
		data,
		&m,
		jsonv2.RejectUnknownMembers(true),
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
	); err != nil {
		return nil, fmt.Errorf("%w: JSON parse: %v", ErrInvalidWallet, err)
	}

	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// saveMetadata atomically creates a wallet metadata file without replacement.
func saveMetadata(path string, m *Metadata) error {
	data, err := marshalMetadata(m)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)

	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("wallet save: destination exists: %w", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("wallet save: inspect destination: %w", err)
	}

	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("wallet save: create temporary file: %w", err)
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
		return fmt.Errorf("wallet save: publish: %w", err)
	}

	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("wallet save: published but directory sync failed: %w", err)
	}
	if err := os.Remove(tmpName); err != nil {
		return fmt.Errorf("wallet save: published but temporary cleanup failed: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("wallet save: published but cleanup sync failed: %w", err)
	}

	return nil
}

// loadMetadata loads and validates one wallet metadata file.
func loadMetadata(path string) (*Metadata, error) {
	before, err := os.Lstat(path)
	if err != nil {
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
		return nil, fmt.Errorf("wallet load: path changed during open")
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

	return parseMetadata(data)
}

// inspectDirectory verifies that a directory is a private, ordinary directory.
func inspectDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrStorageSymlink
	}
	if !info.IsDir() {
		return ErrInvalidDirectory
	}
	if info.Mode().Perm()&0700 != 0700 || info.Mode().Perm()&0077 != 0 {
		return ErrInvalidDirectory
	}
	return nil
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
