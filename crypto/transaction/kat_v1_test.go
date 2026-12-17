// This file holds the known answer tests of the V1 transaction protocol.
//
// Every vector of the file uses a fixed input and a literal expected result.
// The expected results were recomputed with an independent implementation of
// SHA3-256, outside the Go module of the project.
//
// The vectors of the file pin the address derivation, the canonical encoding
// of a transaction, the signing preimage, and the transaction identifier.
// They do not freeze the result of an ML-DSA signature. The bytes of a
// signature come from the ML-DSA implementation of the module, they are
// settled in a later phase of the work.
package transaction

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
)

// The domain separation prefixes of the V1 transaction protocol.
//
// The bytes are the prefixes of the protocol, they are written out so that a
// change of a prefix breaks the known answer tests.
const (
	katV1AddressPrefix = "PQCHAIN-ADDRESS-V1\x00"
	katV1SigningPrefix = "PQCHAIN-TX-SIGN-V1\x00"
	katV1HashPrefix    = "PQCHAIN-TX-HASH-V1\x00"
)

// The ML-DSA-65 public key of the address vector.
// The key is the public key of the ML-DSA-65 private key that the seed
// 01 02 03 ... 20 reconstructs. The bytes of the key are pinned here, so
// the address vector does not depend on an ML-DSA implementation.
const katV1PublicKeyHex = "b0ead780af27b7f974532cd85bf3f86010b571826c9faba88183ae27b9746309" +
	"269d3593c7001a3755b41d3eb42b7aeb172cb37bfd219c87f23fd7ebadeeda7a" +
	"60239ac9064c28cb80f3cd95081a9a029e8e88b36231930178225414892ff965" +
	"405f75498fb2cc1b1eeb21d52d50602da1ed2eec3c060ff09f32b80d06742ee4" +
	"f4980b419514c66805f372e021e71fdfffe754a6d59d11d32e4958a9b09d940b" +
	"3f72299bc69489e03dd73cb8f60f32e4f712ae460fea82fe928a0aabd251817b" +
	"5b7436256ab486cc6ad289e0edb917bf1e051f30a3915c8787140fa56f26f225" +
	"be763c57cc3f41a4a9fbb69957730d08e55918e6516b0bc0407bd8e2f6e8c7a5" +
	"aa9c41b17ea0118cefff7f73ae6101259a3bcbf03fdef3d05cbbddc2cc71583f" +
	"7542cb569a61e311428a73b3161faafbcf195f44e5c67de481752b041848c99b" +
	"70fc412617405254d1a4cf173f3df738b76582835059373e3ec5eb736b107345" +
	"ba8fdb0fc6808726baf98f9bcef52cf4673feff24f153bc051466f8f42420951" +
	"3d141359a9ae65317464d2a41bf73d9da81b90b60b1181aba2a28b0b665960aa" +
	"251d24c2235897aff41020b0f1e7e8290d8ce6077aade21e5e37650ef6cf270a" +
	"044ff84f38292cfb2466b184ac8f6b873384ab303addba80c3f42e8d84edb016" +
	"f9486648adbdb00fb27916186975ccffa40a71123d7984e97a70c8d343636886" +
	"9c809bc96f59c6c036809b4051d163e97826e94fe349d5c2f6cf554459dad0ce" +
	"404d4052887896897b19562190661e516f4f283c39ba9030f578585d3ffdcc9a" +
	"28e57625b682c7835151940bf7136614779db34214eb1793b8544c8112b86e7c" +
	"c7b883909d40d6262936c62d002bb642d116392795e50b8a1603e0110d8d046e" +
	"8a05af1eb90cb6d308a2d3fd6b9e227f0ae2f4bdee31d27d2f0c6069acfa21aa" +
	"4fa56c1dd604a1069103f6cc806df72b0c3132fcd4a213b372e43c436b8fb143" +
	"2b0d64827acabfeeee05cce12a26e154d6cbc3d7ef96d6e56625a10afb650a31" +
	"9394b9f63a0b465bce594bd3aac97873873ba1a78f277c000a6a0811929dd397" +
	"e079a00ad0ad4514d1d9cab87a90906dcb11f5be434360959bb3cdc669e1144e" +
	"21652e465c77a3045a7421b26873fbd48991db4d4b66fb05bc2f30fdd7308740" +
	"c26a1f252563ab7db34e1022a869c15dc0f1b51709cfd34e4c1d8932658ca0ac" +
	"e0ec2622477661a015eb9444b6f466b1f362c9112710e66d0681cbafcff7f177" +
	"8e0e416906a75d51883f62d4c0db1990e487b3ca6be526a59ad4a996a0ae275c" +
	"f9543d2999daa6cebc3153f5967642ef8cd502a224efea507ac6f589b8b04b42" +
	"263c54b3c721ebf1b112c8b91f92865c8f1ef696364b43538d63893f54029183" +
	"2816dd6827d737d82ddd85b6637f5111625594c531fdd316cc41f9541b34c511" +
	"64d210d3d98a2e9930244cebab12ac352e4dec35391fc7e9df53dca4d5a173b5" +
	"b5bebc7f2c91ceab605d60a8981b95800351279d419e64b8db1b2a730ac61e9b" +
	"d60da1152115ab2ebed91a19d5f965cd21677d8a9fb8d96607575a72fb54c7c1" +
	"da9b49c6ac82e2f9660a34c15454779f3d713046931e9dc0d42caa03ef2b4461" +
	"5ac54860ec15e068f30f70a150f09e902661c53dc2b89bcf4acbf946529f4427" +
	"b43025661cea10ba0f1d9c0b55fe6cbd9a28118c2c435622ff55070e194e1c7d" +
	"7e2288908540252703006d213cd5183b2268a3ad544cd8a4eb8e1a5ddeaee4d8" +
	"f2826ee5d26d13c86256231c9a3965c88ea2494ef2518efb873907bc120ea5a5" +
	"a6c3237e8efc6d1937833b3ed90effd5147fc695cf47fb9449344bf725c1eb24" +
	"89d1c3b080a62c12301de08fde1746f47efb8caae3e4aadcab98c82b599d23f5" +
	"4d49143a3bbb3736f1bf803a3ccf046ee95a48c6d1f08da8b415bd1f24842a10" +
	"affe8c50203f2d4fa8e228fb289aa01bcb1dc7caf862284e622002ca0d3066bd" +
	"2acf9fafc125ed22b90d39f7f34ca777392cad1358790b8a6177381ba3842d2c" +
	"a010144e58a31a40878e6836c0c446b71e1e45359889525dce511dd41762c38d" +
	"e9d0cb3a05debf6dc9cc3561f82a7e12fdff1d4bd008280975d64a2f7759b959" +
	"f11090f02d1f26b2fd8f9d1cd19b00a807787cff3d10539c6b37f1e7b2f97a61" +
	"e49e234773b3ce0c949b704e15bb3dd11a43a5066731a9837319b31b9d3a4f03" +
	"f8108c3c93b3e0c275feafc51172a611aecf905cb9f8e10d964d05ce8d9b1010" +
	"11b261c49c40b5623f22f8a7945bb808eb3cfceba702f934aa9e6d48291a8b86" +
	"ad0f9d9736002d04d4b6c96f3b1db9a39d0d82d9d8f95699d437443f3225ec65" +
	"913f2fc2c9585b2f69dac102f41959eeec7fff5b6f0cd5238f845801370a3e17" +
	"7b78cf6b3742e02941000bfc199dc62a79ed9a41e19cd275dc2aa9079a51272e" +
	"c5a10fb4f33bf1a0c335b9dff7b6319b80cca53bb9c9d80dca50abde5a77c001" +
	"0515b5ee1042fcdf7c995032e945e0cde5741b73f359ca606f39543704ec6d5f" +
	"c2fa1815329d75abd45452af51b2eb51f5103b6daf6fea0efb0cec3ce2f8675f" +
	"92acfd76a3d110cdd6809513b37694f6a697de2efef04d01128a8dd48bcd90c1" +
	"e21d0a286ed612c21ce66f6f2884b71bd3f8963628054b1ed826cbcc195be72d" +
	"1b6aef1a531ea4557dd92ee2774c3c8a4902b53224c22013afba9e1f1fac83b5" +
	"7a1c351935ef569c8361a4df34d64239c86552f575f1ad74d90cde8be2a93ec1"

// The address of the public key of the address vector.
// The address is the SHA3-256 digest of the address derivation prefix
// followed by the bytes of the public key.
const katV1AddressHex = "819494c2d8934daa05ca5fff81017608d00a93d5e6941308fca22618e7f383c6"

// The canonical encoding of the canonical transaction.
// The transaction holds the version 1, the chain identifier
// pqchain-mainnet, the sender 01 02 ... 20, the recipient 41 42 ... 60,
// the nonce 0102030405060708, the amount 1112131415161718, the fee
// 2122232425262728 and the expiration height 3132333435363738.
const katV1CanonicalEncodingHex = "010f7071636861696e2d6d61696e6e65740102030405060708090a0b0c0d0e0f" +
	"101112131415161718191a1b1c1d1e1f204142434445464748494a4b4c4d4e4f" +
	"505152535455565758595a5b5c5d5e5f60010203040506070811121314151617" +
	"1821222324252627283132333435363738"

// The signing preimage of the canonical transaction.
// The preimage is the signing prefix followed by the canonical encoding
// of the transaction. It holds neither the public key nor the signature.
const katV1SigningPreimageHex = "5051434841494e2d54582d5349474e2d563100010f7071636861696e2d6d6169" +
	"6e6e65740102030405060708090a0b0c0d0e0f101112131415161718191a1b1c" +
	"1d1e1f204142434445464748494a4b4c4d4e4f505152535455565758595a5b5c" +
	"5d5e5f6001020304050607081112131415161718212223242526272831323334" +
	"35363738"

// The canonical encoding of the transaction of the signed vector.
// The transaction is the canonical transaction with the sender replaced
// by the address of the public key of the address vector.
const katV1SignedVectorTransactionHex = "010f7071636861696e2d6d61696e6e6574819494c2d8934daa05ca5fff810176" +
	"08d00a93d5e6941308fca22618e7f383c64142434445464748494a4b4c4d4e4f" +
	"505152535455565758595a5b5c5d5e5f60010203040506070811121314151617" +
	"1821222324252627283132333435363738"

// The transaction identifier of the signed vector.
// The identifier is the SHA3-256 digest of the transaction hash prefix
// followed by the canonical encoding of the whole signed transaction.
const katV1SignedVectorTransactionIDHex = "619a3892901ff26de033333bab641b0862647cf6724f15eaa635c02381b08382"

// The recipient of the synthetic transaction.
// The recipient holds the bytes 41 42 ... 60.
const katV1SyntheticRecipientHex = "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"

// The sender of the synthetic transaction.
// The sender is the address of the synthetic public key.
const katV1SyntheticAddressHex = "c36762b1cef023c0de36da2b13bd47974cd0c04cfb1519d390e9f44f9cadf4ce"

// The transaction identifier of the synthetic signed transaction.
// The identifier is the SHA3-256 digest of the transaction hash prefix
// followed by the canonical encoding of the synthetic signed
// transaction. The synthetic public key and the synthetic signature are
// byte patterns, no ML-DSA implementation is involved.
const katV1SyntheticTransactionIDHex = "4451d576fa8e68987e036809ba99e3c43dba5b0cddf5b1599bc027f3a3930191"

// The signing preimage of the synthetic transaction.
const katV1SyntheticPreimageHex = "5051434841494e2d54582d5349474e2d563100010f7071636861696e2d6d6169" +
	"6e6e6574c36762b1cef023c0de36da2b13bd47974cd0c04cfb1519d390e9f44f" +
	"9cadf4ce4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c" +
	"5d5e5f6001020304050607081112131415161718212223242526272831323334" +
	"35363738"

// katV1DecodeHex decodes a hexadecimal known answer of the file.
func katV1DecodeHex(t *testing.T, encoded string) []byte {
	t.Helper()

	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("hex.DecodeString() error = %v", err)
	}

	return decoded
}

// katV1SyntheticPublicKey returns the public key of the synthetic vector.
//
// The bytes are the pattern (index + 1) mod 251. The pattern is a fixed
// input, it is not produced by an ML-DSA implementation.
func katV1SyntheticPublicKey() []byte {
	key := make([]byte, PublicKeySize)

	for i := range key {
		key[i] = byte((i + 1) % 251)
	}

	return key
}

// katV1SyntheticSignature returns the signature of the synthetic vector.
//
// The bytes are the pattern (7 * index + 11) mod 253. The pattern is a
// fixed input, it is not produced by an ML-DSA implementation.
func katV1SyntheticSignature() []byte {
	signature := make([]byte, SignatureSize)

	for i := range signature {
		signature[i] = byte((i*7 + 11) % 253)
	}

	return signature
}

// katV1CanonicalTransaction returns the canonical transaction of the file.
//
// The fields are the fields of the canonical encoding known answer.
func katV1CanonicalTransaction() Transaction {
	tx := Transaction{
		Version:          TxFormatVersion,
		ChainID:          "pqchain-mainnet",
		Nonce:            0x0102030405060708,
		Amount:           0x1112131415161718,
		Fee:              0x2122232425262728,
		ExpirationHeight: 0x3132333435363738,
	}

	for i := range tx.Sender {
		tx.Sender[i] = byte(i + 1)
	}

	for i := range tx.Recipient {
		tx.Recipient[i] = byte(0x40 + i + 1)
	}

	return tx
}

// The address of a public key is the known answer of the address vector.
//
// The vector uses a pinned public key and a pinned address. The address is
// the SHA3-256 digest of the address derivation prefix followed by the bytes
// of the public key, the test recomputes the digest with the standard
// library to pin the algorithm and the prefix as well.
func TestKATV1AddressFromPublicKey(t *testing.T) {
	publicKey := katV1DecodeHex(t, katV1PublicKeyHex)

	if len(publicKey) != PublicKeySize {
		t.Fatalf(
			"the public key is %d bytes long, want %d bytes",
			len(publicKey),
			PublicKeySize,
		)
	}

	address, err := AddressFromPublicKey(publicKey)
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	if got := hex.EncodeToString(address[:]); got != katV1AddressHex {
		t.Fatalf("the address = %s, want %s", got, katV1AddressHex)
	}

	if len(address) != AddressSize {
		t.Fatalf("the address is %d bytes long, want %d bytes", len(address), AddressSize)
	}

	if address == (Address{}) {
		t.Fatal("the address is the zero address")
	}

	if addressDerivationPrefix != katV1AddressPrefix {
		t.Fatalf(
			"the address derivation prefix = %q, want %q",
			addressDerivationPrefix,
			katV1AddressPrefix,
		)
	}

	if len(katV1AddressPrefix) != 19 {
		t.Fatalf(
			"the address derivation prefix is %d bytes long, want 19 bytes",
			len(katV1AddressPrefix),
		)
	}

	digest := sha3.Sum256(append([]byte(katV1AddressPrefix), publicKey...))

	if hex.EncodeToString(digest[:]) != katV1AddressHex {
		t.Fatalf(
			"the independent digest = %s, want %s",
			hex.EncodeToString(digest[:]),
			katV1AddressHex,
		)
	}

	if address != Address(digest) {
		t.Fatalf("the address = %x, want %x", address, Address(digest))
	}
}

// The canonical encoding of the canonical transaction is the known answer of
// the encoding vector.
//
// The test pins the whole encoding as one hexadecimal string and pins every
// field at its own offset. The offsets are the contract of the protocol.
func TestKATV1CanonicalEncodingFieldLayout(t *testing.T) {
	tx := katV1CanonicalTransaction()

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if len(encoded) != 113 {
		t.Fatalf("the encoded length is %d bytes, want 113 bytes", len(encoded))
	}

	if got := hex.EncodeToString(encoded); got != katV1CanonicalEncodingHex {
		t.Fatalf("the encoding = %s, want %s", got, katV1CanonicalEncodingHex)
	}

	const chainIDSize = 15

	senderOffset := 2 + chainIDSize
	recipientOffset := senderOffset + AddressSize
	nonceOffset := recipientOffset + AddressSize
	amountOffset := nonceOffset + 8
	feeOffset := amountOffset + 8
	expirationOffset := feeOffset + 8

	if expirationOffset+8 != len(encoded) {
		t.Fatalf(
			"the last field ends at %d, want %d bytes",
			expirationOffset+8,
			len(encoded),
		)
	}

	cases := []struct {
		name   string
		offset int
		want   []byte
	}{
		{
			name:   "version",
			offset: 0,
			want:   []byte{0x01},
		},
		{
			name:   "chain ID length",
			offset: 1,
			want:   []byte{0x0f},
		},
		{
			name:   "chain ID",
			offset: 2,
			want:   []byte("pqchain-mainnet"),
		},
		{
			name:   "sender",
			offset: senderOffset,
			want: katV1DecodeHex(
				t,
				"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
			),
		},
		{
			name:   "recipient",
			offset: recipientOffset,
			want:   katV1DecodeHex(t, katV1SyntheticRecipientHex),
		},
		{
			name:   "nonce",
			offset: nonceOffset,
			want:   []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
		},
		{
			name:   "amount",
			offset: amountOffset,
			want:   []byte{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18},
		},
		{
			name:   "fee",
			offset: feeOffset,
			want:   []byte{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28},
		},
		{
			name:   "expiration height",
			offset: expirationOffset,
			want:   []byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := encoded[testCase.offset : testCase.offset+len(testCase.want)]

			if !bytes.Equal(got, testCase.want) {
				t.Fatalf(
					"the encoded %s = %x, want %x",
					testCase.name,
					got,
					testCase.want,
				)
			}
		})
	}
}

// The signing preimage of the canonical transaction is the known answer of
// the preimage vector.
//
// The test pins the whole preimage as one hexadecimal string, it pins the
// length of the preimage, and it pins the prefix and the transaction bytes
// that the preimage is built from.
func TestKATV1SigningPreimage(t *testing.T) {
	tx := katV1CanonicalTransaction()

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	if len(preimage) != 132 {
		t.Fatalf("the preimage is %d bytes long, want 132 bytes", len(preimage))
	}

	if got := hex.EncodeToString(preimage); got != katV1SigningPreimageHex {
		t.Fatalf("the preimage = %s, want %s", got, katV1SigningPreimageHex)
	}

	if signingPreimagePrefix != katV1SigningPrefix {
		t.Fatalf(
			"the signing preimage prefix = %q, want %q",
			signingPreimagePrefix,
			katV1SigningPrefix,
		)
	}

	prefix := []byte(katV1SigningPrefix)

	if len(prefix) != 19 {
		t.Fatalf("the prefix is %d bytes long, want 19 bytes", len(prefix))
	}

	if !bytes.Equal(preimage[:len(prefix)], prefix) {
		t.Fatalf(
			"the preimage starts with %x, want %x",
			preimage[:len(prefix)],
			prefix,
		)
	}

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !bytes.Equal(preimage[len(prefix):], encoded) {
		t.Fatal("the preimage does not hold the canonical encoding of the transaction")
	}

	digest := sha3.Sum256(preimage)

	const wantDigest = "ea163de9710e5d045cbe0a301ee13b9febc1140e314b1fdc001e904d182434bb"

	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("the independent digest = %s, want %s", got, wantDigest)
	}
}

// The transaction identifier of the synthetic signed transaction is the known
// answer of the transaction identifier vector.
//
// The public key and the signature of the transaction are byte patterns. No
// ML-DSA implementation is involved, so the vector stays a standard of the
// protocol and not only of the local ML-DSA implementation.
func TestKATV1TransactionIDOfTheSyntheticSignedTransaction(t *testing.T) {
	publicKey := katV1SyntheticPublicKey()
	signature := katV1SyntheticSignature()

	if len(publicKey) != PublicKeySize {
		t.Fatalf(
			"the public key is %d bytes long, want %d bytes",
			len(publicKey),
			PublicKeySize,
		)
	}

	if len(signature) != SignatureSize {
		t.Fatalf(
			"the signature is %d bytes long, want %d bytes",
			len(signature),
			SignatureSize,
		)
	}

	address, err := AddressFromPublicKey(publicKey)
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	if got := hex.EncodeToString(address[:]); got != katV1SyntheticAddressHex {
		t.Fatalf("the sender = %s, want %s", got, katV1SyntheticAddressHex)
	}

	tx := Transaction{
		Version:          TxFormatVersion,
		ChainID:          "pqchain-mainnet",
		Sender:           address,
		Recipient:        katV1CanonicalTransaction().Recipient,
		Nonce:            0x0102030405060708,
		Amount:           0x1112131415161718,
		Fee:              0x2122232425262728,
		ExpirationHeight: 0x3132333435363738,
	}

	signed := SignedTransaction{Transaction: tx}

	copy(signed.PublicKey[:], publicKey)
	copy(signed.Signature[:], signature)

	encoded, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if len(encoded) != 5374 {
		t.Fatalf("the encoded length is %d bytes, want 5374 bytes", len(encoded))
	}

	transactionLength := len(encoded) - PublicKeySize - SignatureSize

	if transactionLength != 113 {
		t.Fatalf("the transaction holds %d bytes, want 113 bytes", transactionLength)
	}

	identifier, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if got := hex.EncodeToString(identifier[:]); got != katV1SyntheticTransactionIDHex {
		t.Fatalf("the identifier = %s, want %s", got, katV1SyntheticTransactionIDHex)
	}

	if transactionHashPrefix != katV1HashPrefix {
		t.Fatalf(
			"the transaction hash prefix = %q, want %q",
			transactionHashPrefix,
			katV1HashPrefix,
		)
	}

	if len(katV1HashPrefix) != 19 {
		t.Fatalf(
			"the transaction hash prefix is %d bytes long, want 19 bytes",
			len(katV1HashPrefix),
		)
	}

	digest := sha3.Sum256(append([]byte(katV1HashPrefix), encoded...))

	if got := hex.EncodeToString(digest[:]); got != katV1SyntheticTransactionIDHex {
		t.Fatalf(
			"the independent digest = %s, want %s",
			got,
			katV1SyntheticTransactionIDHex,
		)
	}
}

// The transaction identifier of the signed vector is the known answer of the
// signed vector.
//
// The transaction of the vector is pinned byte by byte. The public key and
// the signature of the vector come from the ML-DSA implementation of the
// module, they are not frozen by this file. The digest over them is checked
// with the standard library, so the construction of the transaction
// identifier is pinned even when the signature bytes stay open.
func TestKATV1TransactionIDOfTheSignedVector(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	encoded, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if len(encoded) != 5374 {
		t.Fatalf("the encoded length is %d bytes, want 5374 bytes", len(encoded))
	}

	transactionLength := len(encoded) - PublicKeySize - SignatureSize

	got := hex.EncodeToString(encoded[:transactionLength])

	if got != katV1SignedVectorTransactionHex {
		t.Fatalf(
			"the encoded transaction = %s, want %s",
			got,
			katV1SignedVectorTransactionHex,
		)
	}

	if !bytes.Equal(
		encoded[transactionLength:transactionLength+PublicKeySize],
		signed.PublicKey[:],
	) {
		t.Fatal("the encoded transaction does not hold the public key of the sender")
	}

	if !bytes.Equal(encoded[transactionLength+PublicKeySize:], signed.Signature[:]) {
		t.Fatal("the encoded transaction does not hold the signature of the sender")
	}

	identifier, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if got := hex.EncodeToString(identifier[:]); got != katV1SignedVectorTransactionIDHex {
		t.Fatalf("the identifier = %s, want %s", got, katV1SignedVectorTransactionIDHex)
	}

	digest := sha3.Sum256(append([]byte(katV1HashPrefix), encoded...))

	if got := hex.EncodeToString(digest[:]); got != katV1SignedVectorTransactionIDHex {
		t.Fatalf(
			"the independent digest = %s, want %s",
			got,
			katV1SignedVectorTransactionIDHex,
		)
	}
}
