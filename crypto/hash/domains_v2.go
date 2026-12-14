package hash

// The domain separation prefixes of the second generation of the chain.
//
// Every prefix names exactly one hash purpose of the chain. Every prefix ends
// with a zero byte, the zero byte ends the prefix and a prefix never runs
// into the payload that follows it.
//
// The prefixes of this file belong to the protocol version V2. The hash
// algorithm of that version is SHA3-384, a digest of one of these prefixes
// is 48 bytes long.
//
// The file registers constants only. It holds no hash function, it builds no
// preimage, it computes no digest, and it imports nothing. The preimage of
// every prefix is defined by the frozen specification of the phase
// 5D-4C-S2-R2 and is built by the module that owns the purpose.
//
// A prefix of the first generation of the chain keeps its own bytes forever.
// The two generations never share a prefix.
const (
	// TransactionHashPrefixV2 separates the hash of a signed transaction of
	// the protocol version V2.
	//
	// The preimage is the prefix, the length of the canonical binary
	// encoding of the signed transaction as a four byte big endian number,
	// and the encoding itself.
	TransactionHashPrefixV2 = "PQCHAIN-TX-HASH-V2\x00"

	// AddressPrefixV2 separates the derivation of an address of the
	// protocol version V2.
	//
	// The preimage is the prefix and the encoding of the public key. The
	// public key has a fixed length, the preimage holds no length field.
	AddressPrefixV2 = "PQCHAIN-ADDRESS-V2\x00"

	// TransactionSigningPrefixV2 separates the signing preimage of a
	// transaction of the protocol version V2.
	//
	// The preimage is the prefix, the length of the canonical binary
	// encoding of the transaction as a four byte big endian number, and the
	// encoding itself. The preimage holds neither the public key nor the
	// signature of the sender.
	TransactionSigningPrefixV2 = "PQCHAIN-TX-SIGN-V2\x00"

	// MerkleLeafPrefixV2 separates the hash of a leaf of the transaction
	// merkle tree of the protocol version V2.
	//
	// The preimage is the prefix, the length of the canonical binary
	// encoding of the signed transaction as a four byte big endian number,
	// and the encoding itself.
	MerkleLeafPrefixV2 = "PQCHAIN-MERKLE-LEAF-V2\x00"

	// MerkleNodePrefixV2 separates the hash of an inner node of the
	// transaction merkle tree of the protocol version V2.
	//
	// The preimage is the prefix, the hash of the left child, and the hash
	// of the right child. Every child hash has a fixed length, the preimage
	// holds no length field.
	MerkleNodePrefixV2 = "PQCHAIN-MERKLE-NODE-V2\x00"

	// MerklePromotePrefixV2 separates the hash of a promoted node of the
	// transaction merkle tree of the protocol version V2.
	//
	// The preimage is the prefix and the hash of the lone child. The child
	// hash has a fixed length, the preimage holds no length field.
	MerklePromotePrefixV2 = "PQCHAIN-MERKLE-PROMOTE-V2\x00"

	// MerkleEmptyPrefixV2 separates the hash of an empty transaction
	// merkle tree of the protocol version V2.
	//
	// The preimage is the prefix alone.
	MerkleEmptyPrefixV2 = "PQCHAIN-MERKLE-EMPTY-V2\x00"

	// SMTLeafPrefixV2 separates the hash of a leaf of the state tree of the
	// protocol version V2.
	//
	// The preimage is the prefix, the address of the account as a fixed
	// length key, the length of the value of the account as a four byte big
	// endian number, and the value itself. The length of the value belongs
	// to the fields of the leaf, the preimage holds no outer length field.
	SMTLeafPrefixV2 = "PQCHAIN-SMT-LEAF-V2\x00"

	// SMTNodePrefixV2 separates the hash of an inner node of the state tree
	// of the protocol version V2.
	//
	// The preimage is the prefix, the depth of the node as an eight byte
	// big endian number, the hash of the left child, and the hash of the
	// right child. Every field has a fixed length, the preimage holds no
	// length field.
	SMTNodePrefixV2 = "PQCHAIN-SMT-NODE-V2\x00"

	// SMTEmptyPrefixV2 separates the hash of an empty subtree of the state
	// tree of the protocol version V2.
	//
	// The preimage is the prefix and the depth of the empty subtree as an
	// eight byte big endian number. The preimage holds no length field.
	SMTEmptyPrefixV2 = "PQCHAIN-SMT-EMPTY-V2\x00"

	// StateRootPrefixV2 separates the hash of the state root of the
	// protocol version V2.
	//
	// The preimage is the prefix, the depth of the root as an eight byte
	// big endian number, and the hash of the root of the state tree. Every
	// field has a fixed length, the preimage holds no length field.
	//
	// The state root is the hash of the root of the state tree. It is never
	// the root of the state tree itself, and an empty state tree is wrapped
	// as well.
	StateRootPrefixV2 = "PQCHAIN-STATE-ROOT-V2\x00"

	// BlockHashPrefixV2 separates the hash of a block header of the
	// protocol version V2.
	//
	// The preimage is the prefix, the length of the canonical binary
	// encoding of the block header as a four byte big endian number, and the
	// encoding itself.
	BlockHashPrefixV2 = "PQCHAIN-BLOCK-HASH-V2\x00"
)
