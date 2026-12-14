package keymanager

import "runtime"

// wipe overwrites every byte in b on a best-effort basis.
//
// It cannot guarantee erasure of copies retained by the Go runtime,
// compiler, stack, registers, swap, or other system facilities.
//
//go:noinline
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
