package hash

import "hash"

// Hash384Size is the size of a SHA3-384 hash in bytes.
//
// The constant belongs to the second generation of the chain. It is
// independent of HashSize, the size of a hash of one generation never changes
// the size of a hash of the other generation.
const Hash384Size = 48

// Hash384 is a SHA3-384 hash that carries a domain separation prefix.
//
// The hash is a plain array of 48 bytes. Two hashes are equal when their bytes
// are equal.
//
// Hash384 and Hash are two independent named types. The compiler never turns
// one of them into the other, a value of one generation can never reach a
// field of the other generation without an explicit conversion.
type Hash384 [Hash384Size]byte

// New384 returns a hash that hashes the given prefix followed by the bytes
// written to it.
//
// The prefix is written to the hash when it is created. A call of Reset
// writes the prefix again, the prefix of a hash never changes.
//
// Every call of New384 returns an independent hash. A hash holds no global
// state, it never shares anything with another hash.
//
// A single hash is not safe for concurrent use. A caller that writes to a
// hash from several goroutines at the same time must protect the hash
// itself. The function Sum384 may be called by several goroutines at the
// same time.
//
// The hash does not carry the identifier of its algorithm. A caller that
// holds a hash.Hash must know from the protocol version of the data which
// algorithm the hash holds.
func New384(prefix string) hash.Hash {
	digest := newSHA3_384Digest()
	digest.Write([]byte(prefix))

	return &domainHash384{
		prefix: []byte(prefix),
		digest: digest,
	}
}

// Sum384 returns the SHA3-384 hash of the given prefix followed by the given
// payloads.
//
// The payloads are written in the order they are given. A payload that is
// nil hashes as no bytes at all.
//
// The function adds no length frame to the preimage. The preimage of a domain
// is the prefix followed by the bytes of the domain. A length frame belongs
// to the encoding of the domain and the module that owns the purpose builds
// it. The caller must encode the fields of its preimage so that two
// different sets of fields never produce the same bytes.
//
// The function holds no global state. It may be called by several goroutines
// at the same time.
//
// The payloads are not modified.
func Sum384(prefix string, payloads ...[]byte) Hash384 {
	digest := New384(prefix)

	for _, payload := range payloads {
		digest.Write(payload)
	}

	var sum Hash384
	digest.Sum(sum[:0])

	return sum
}

// newSHA3_384Digest returns a new SHA3-384 digest.
//
// The digest comes from the registry of the package. The package holds no
// second mapping from an algorithm to an implementation.
//
// AlgSHA3_384 is a registered constant and the registry never rejects it. An
// error therefore reports a broken internal invariant of the package. The
// function panics and names the algorithm.
func newSHA3_384Digest() hash.Hash {
	digest, err := AlgSHA3_384.NewDigest()
	if err != nil {
		panic("hash: the algorithm SHA3-384 is not available: " + err.Error())
	}

	return digest
}

// The hash returned by New384 keeps the domain separation prefix it was
// created with.
type domainHash384 struct {
	// prefix is the domain separation prefix of the hash. The bytes are
	// written again every time the hash is reset.
	prefix []byte

	// digest is the SHA3-384 hash the bytes are written to.
	digest hash.Hash
}

// The hash of the second generation implements the hash interface.
var _ hash.Hash = (*domainHash384)(nil)

// Write adds the given bytes to the hash.
func (d *domainHash384) Write(payload []byte) (int, error) {
	return d.digest.Write(payload)
}

// Sum appends the hash of the bytes written so far to the given slice.
//
// The call does not change the bytes written to the hash.
func (d *domainHash384) Sum(target []byte) []byte {
	return d.digest.Sum(target)
}

// Reset clears the bytes written to the hash.
//
// The domain separation prefix is written again, the hash stands for the
// prefix alone.
func (d *domainHash384) Reset() {
	d.digest.Reset()
	d.digest.Write(d.prefix)
}

// Size returns the number of bytes the hash produces.
func (d *domainHash384) Size() int {
	return d.digest.Size()
}

// BlockSize returns the block size of the hash.
func (d *domainHash384) BlockSize() int {
	return d.digest.BlockSize()
}
