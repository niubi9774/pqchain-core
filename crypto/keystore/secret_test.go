package keystore

import (
	"bytes"
	"testing"
)

func TestZeroizeHandlesNilSlice(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("zeroize panicked on a nil slice: %v", r)
		}
	}()

	zeroize(nil)
}

func TestZeroizeHandlesEmptySlice(t *testing.T) {
	buf := make([]byte, 0)

	zeroize(buf)

	if len(buf) != 0 {
		t.Fatalf("zeroize changed the length: got %d, want 0", len(buf))
	}
}

func TestZeroizeOverwritesEveryByte(t *testing.T) {
	buf := make([]byte, 64)
	for i := range buf {
		buf[i] = byte(i * 7)
	}

	zeroize(buf)

	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d = %#x, want 0", i, b)
		}
	}
}

func TestZeroizeKeepsLength(t *testing.T) {
	buf := make([]byte, 32)

	zeroize(buf)

	if len(buf) != 32 {
		t.Fatalf("zeroize changed the length: got %d, want 32", len(buf))
	}
}

func TestCloneBytesKeepsNilNil(t *testing.T) {
	clone := cloneBytes(nil)

	if clone != nil {
		t.Fatalf("clone of a nil slice is not nil: %v", clone)
	}
}

func TestCloneBytesCopiesContent(t *testing.T) {
	src := []byte{0x01, 0x02, 0x03, 0x04}

	clone := cloneBytes(src)

	if clone == nil {
		t.Fatal("clone of a non-nil slice is nil")
	}

	if !bytes.Equal(clone, src) {
		t.Fatalf("clone = %x, want %x", clone, src)
	}
}

func TestCloneBytesDoesNotShareStorage(t *testing.T) {
	src := []byte{0x01, 0x02, 0x03, 0x04}

	clone := cloneBytes(src)
	clone[0] = 0xFF

	if src[0] != 0x01 {
		t.Fatalf("source byte 0 = %#x, want 0x01", src[0])
	}

	src[1] = 0xEE

	if clone[1] != 0x02 {
		t.Fatalf("clone byte 1 = %#x, want 0x02", clone[1])
	}
}

func TestCloneBytesDoesNotModifySource(t *testing.T) {
	src := []byte{0x01, 0x02, 0x03, 0x04}
	before := bytes.Clone(src)

	cloneBytes(src)

	if !bytes.Equal(src, before) {
		t.Fatalf("source was modified: got %x, want %x", src, before)
	}
}

func TestSnapshotFileHandlesNilFile(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("snapshotFile panicked on a nil file: %v", r)
		}
	}()

	snapshot := snapshotFile(nil)

	if snapshot != nil {
		t.Fatalf("snapshot of a nil file is not nil: %v", snapshot)
	}
}

func TestSnapshotFileCopiesAllFields(t *testing.T) {
	original := wellFormedFile(PurposeConsensus)

	snapshot := snapshotFile(original)

	if snapshot == nil {
		t.Fatal("snapshot of a non-nil file is nil")
	}

	if snapshot.Format != original.Format {
		t.Fatalf("format = %q, want %q", snapshot.Format, original.Format)
	}

	if snapshot.Version != original.Version {
		t.Fatalf("version = %d, want %d", snapshot.Version, original.Version)
	}

	if !bytes.Equal(snapshot.ID, original.ID) {
		t.Fatalf("id = %x, want %x", snapshot.ID, original.ID)
	}

	if snapshot.KDF.Algorithm != original.KDF.Algorithm {
		t.Fatalf(
			"kdf algorithm = %q, want %q",
			snapshot.KDF.Algorithm,
			original.KDF.Algorithm,
		)
	}

	if snapshot.KDF.MemoryKiB != original.KDF.MemoryKiB {
		t.Fatalf(
			"memory = %d, want %d",
			snapshot.KDF.MemoryKiB,
			original.KDF.MemoryKiB,
		)
	}

	if snapshot.KDF.Iterations != original.KDF.Iterations {
		t.Fatalf(
			"iterations = %d, want %d",
			snapshot.KDF.Iterations,
			original.KDF.Iterations,
		)
	}

	if snapshot.KDF.Parallelism != original.KDF.Parallelism {
		t.Fatalf(
			"parallelism = %d, want %d",
			snapshot.KDF.Parallelism,
			original.KDF.Parallelism,
		)
	}

	if !bytes.Equal(snapshot.KDF.Salt, original.KDF.Salt) {
		t.Fatalf("salt = %x, want %x", snapshot.KDF.Salt, original.KDF.Salt)
	}

	if snapshot.Cipher.Algorithm != original.Cipher.Algorithm {
		t.Fatalf(
			"cipher algorithm = %q, want %q",
			snapshot.Cipher.Algorithm,
			original.Cipher.Algorithm,
		)
	}

	if !bytes.Equal(snapshot.Cipher.Nonce, original.Cipher.Nonce) {
		t.Fatalf(
			"nonce = %x, want %x",
			snapshot.Cipher.Nonce,
			original.Cipher.Nonce,
		)
	}

	if snapshot.Key.Algorithm != original.Key.Algorithm {
		t.Fatalf(
			"key algorithm = %q, want %q",
			snapshot.Key.Algorithm,
			original.Key.Algorithm,
		)
	}

	if snapshot.Key.Purpose != original.Key.Purpose {
		t.Fatalf(
			"purpose = %q, want %q",
			snapshot.Key.Purpose,
			original.Key.Purpose,
		)
	}

	if !bytes.Equal(snapshot.Key.PublicKey, original.Key.PublicKey) {
		t.Fatalf(
			"public key = %x, want %x",
			snapshot.Key.PublicKey,
			original.Key.PublicKey,
		)
	}

	if !bytes.Equal(snapshot.Key.EncryptedSeed, original.Key.EncryptedSeed) {
		t.Fatalf(
			"encrypted seed = %x, want %x",
			snapshot.Key.EncryptedSeed,
			original.Key.EncryptedSeed,
		)
	}
}

func TestSnapshotFileIsIndependentOfOriginal(t *testing.T) {
	original := wellFormedFile(PurposeTransaction)

	snapshot := snapshotFile(original)

	original.ID[0] = 0x01
	original.KDF.Salt[0] = 0x02
	original.Cipher.Nonce[0] = 0x03
	original.Key.PublicKey[0] = 0x04
	original.Key.EncryptedSeed[0] = 0x05

	if snapshot.ID[0] != 0x00 {
		t.Fatalf("snapshot id byte 0 = %#x, want 0", snapshot.ID[0])
	}

	if snapshot.KDF.Salt[0] != 0x00 {
		t.Fatalf("snapshot salt byte 0 = %#x, want 0", snapshot.KDF.Salt[0])
	}

	if snapshot.Cipher.Nonce[0] != 0x00 {
		t.Fatalf("snapshot nonce byte 0 = %#x, want 0", snapshot.Cipher.Nonce[0])
	}

	if snapshot.Key.PublicKey[0] != 0x00 {
		t.Fatalf(
			"snapshot public key byte 0 = %#x, want 0",
			snapshot.Key.PublicKey[0],
		)
	}

	if snapshot.Key.EncryptedSeed[0] != 0x00 {
		t.Fatalf(
			"snapshot encrypted seed byte 0 = %#x, want 0",
			snapshot.Key.EncryptedSeed[0],
		)
	}
}

func TestSnapshotFileDoesNotModifyOriginal(t *testing.T) {
	original := wellFormedFile(PurposeKeyRotation)

	snapshot := snapshotFile(original)
	snapshot.ID[0] = 0xFF
	snapshot.KDF.Salt[0] = 0xFF
	snapshot.Cipher.Nonce[0] = 0xFF
	snapshot.Key.PublicKey[0] = 0xFF
	snapshot.Key.EncryptedSeed[0] = 0xFF

	if original.ID[0] != 0x00 {
		t.Fatalf("original id byte 0 = %#x, want 0", original.ID[0])
	}

	if original.KDF.Salt[0] != 0x00 {
		t.Fatalf("original salt byte 0 = %#x, want 0", original.KDF.Salt[0])
	}

	if original.Cipher.Nonce[0] != 0x00 {
		t.Fatalf("original nonce byte 0 = %#x, want 0", original.Cipher.Nonce[0])
	}

	if original.Key.PublicKey[0] != 0x00 {
		t.Fatalf(
			"original public key byte 0 = %#x, want 0",
			original.Key.PublicKey[0],
		)
	}

	if original.Key.EncryptedSeed[0] != 0x00 {
		t.Fatalf(
			"original encrypted seed byte 0 = %#x, want 0",
			original.Key.EncryptedSeed[0],
		)
	}
}

func TestSnapshotFileHasNoSharedStorage(t *testing.T) {
	original := wellFormedFile(PurposeContract)

	snapshot := snapshotFile(original)

	if len(original.ID) > 0 &&
		&original.ID[0] == &snapshot.ID[0] {
		t.Fatal("snapshot shares the id backing array with the original")
	}

	if len(original.KDF.Salt) > 0 &&
		&original.KDF.Salt[0] == &snapshot.KDF.Salt[0] {
		t.Fatal("snapshot shares the salt backing array with the original")
	}

	if len(original.Cipher.Nonce) > 0 &&
		&original.Cipher.Nonce[0] == &snapshot.Cipher.Nonce[0] {
		t.Fatal("snapshot shares the nonce backing array with the original")
	}

	if len(original.Key.PublicKey) > 0 &&
		&original.Key.PublicKey[0] == &snapshot.Key.PublicKey[0] {
		t.Fatal("snapshot shares the public key backing array with the original")
	}

	if len(original.Key.EncryptedSeed) > 0 &&
		&original.Key.EncryptedSeed[0] == &snapshot.Key.EncryptedSeed[0] {
		t.Fatal("snapshot shares the encrypted seed backing array with the original")
	}
}

func TestSnapshotFilePreservesNilSlices(t *testing.T) {
	original := &File{
		Format:  FormatName,
		Version: FileFormatVersion,
	}

	snapshot := snapshotFile(original)

	if snapshot.ID != nil {
		t.Fatalf("snapshot id = %v, want nil", snapshot.ID)
	}

	if snapshot.KDF.Salt != nil {
		t.Fatalf("snapshot salt = %v, want nil", snapshot.KDF.Salt)
	}

	if snapshot.Cipher.Nonce != nil {
		t.Fatalf("snapshot nonce = %v, want nil", snapshot.Cipher.Nonce)
	}

	if snapshot.Key.PublicKey != nil {
		t.Fatalf("snapshot public key = %v, want nil", snapshot.Key.PublicKey)
	}

	if snapshot.Key.EncryptedSeed != nil {
		t.Fatalf("snapshot encrypted seed = %v, want nil", snapshot.Key.EncryptedSeed)
	}
}
