package keystore

import "runtime"

// zeroize overwrites every byte of b with zero.
//
// This is a best-effort measure only. The Go runtime, the garbage collector,
// and the compiler may keep additional copies of the buffer in the heap, in
// stack slots, in registers, or in garbage collected memory, and the process
// may swap pages to disk or write them to a core dump. zeroize therefore
// does not guarantee that the data becomes unrecoverable, and it must not be
// described as a secure erase.
//
// The function is deliberately kept out of line so that the compiler is
// less likely to discard the stores, and runtime.KeepAlive keeps b reachable
// until the writes have been performed.
//
// A nil slice is a valid input and is left untouched.
//
//go:noinline
func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}

	runtime.KeepAlive(b)
}

// cloneBytes returns a copy of b that shares no storage with it.
//
// A nil input yields a nil result. A non-nil input yields a non-nil slice
// with its own backing array, so later writes to either slice are
// independent. The source slice is never modified.
func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}

	clone := make([]byte, len(b))
	copy(clone, b)

	return clone
}

// snapshotFile returns a deep copy of f.
//
// Every byte slice of the returned file has its own backing array, so the
// snapshot and the original never share mutable state. The original file is
// not modified.
//
// A nil file yields a nil snapshot.
//
// The caller must not modify f concurrently with the copy. The File type
// carries no synchronization of its own, so a concurrent write during the
// copy is a data race that this function cannot prevent.
func snapshotFile(f *File) *File {
	if f == nil {
		return nil
	}

	return &File{
		Format:  f.Format,
		Version: f.Version,
		ID:      cloneBytes(f.ID),
		KDF: KDFParams{
			Algorithm:   f.KDF.Algorithm,
			MemoryKiB:   f.KDF.MemoryKiB,
			Iterations:  f.KDF.Iterations,
			Parallelism: f.KDF.Parallelism,
			Salt:        cloneBytes(f.KDF.Salt),
		},
		Cipher: CipherParams{
			Algorithm: f.Cipher.Algorithm,
			Nonce:     cloneBytes(f.Cipher.Nonce),
		},
		Key: KeyParams{
			Algorithm:     f.Key.Algorithm,
			Purpose:       f.Key.Purpose,
			PublicKey:     cloneBytes(f.Key.PublicKey),
			EncryptedSeed: cloneBytes(f.Key.EncryptedSeed),
		},
	}
}
