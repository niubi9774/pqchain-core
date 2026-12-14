package transaction

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
)

// testAddress returns a fixed address that is not the zero address.
func testAddress(seed byte) Address {
	var address Address

	for i := range address {
		address[i] = seed
	}

	return address
}

// testTransaction returns a valid transaction.
func testTransaction() Transaction {
	return Transaction{
		Version:          ProtocolVersion,
		ChainID:          "pqchain-mainnet",
		Sender:           testAddress(0x11),
		Recipient:        testAddress(0x22),
		Nonce:            7,
		Amount:           1000,
		Fee:              10,
		ExpirationHeight: 500,
	}
}

// testSignedTransaction returns a valid signed transaction.
func testSignedTransaction() SignedTransaction {
	signed := SignedTransaction{Transaction: testTransaction()}

	for i := range signed.PublicKey {
		signed.PublicKey[i] = byte(i + 1)
	}

	for i := range signed.Signature {
		signed.Signature[i] = byte(i + 1)
	}

	return signed
}

// canonicalChainID is the chain identifier of the canonical test vector.
const canonicalChainID = "pqchain-mainnet"

// canonicalTransaction returns a transaction with explicit constant field
// values. Its canonical encoding is known byte by byte.
func canonicalTransaction() Transaction {
	tx := Transaction{
		Version:          ProtocolVersion,
		ChainID:          canonicalChainID,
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

// canonicalEncoding returns the expected canonical encoding of the canonical
// test vector. The bytes are spelled out, they are not produced by the
// implementation under test.
func canonicalEncoding() []byte {
	encoded := []byte{
		ProtocolVersion,
		byte(len(canonicalChainID)),
		'p', 'q', 'c', 'h', 'a', 'i', 'n', '-',
		'm', 'a', 'i', 'n', 'n', 'e', 't',
	}

	for i := 0; i < AddressSize; i++ {
		encoded = append(encoded, byte(i+1))
	}

	for i := 0; i < AddressSize; i++ {
		encoded = append(encoded, byte(0x40+i+1))
	}

	encoded = append(encoded,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	)

	encoded = append(encoded,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	)

	encoded = append(encoded,
		0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
	)

	encoded = append(encoded,
		0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
	)

	return encoded
}

func TestProtocolConstants(t *testing.T) {
	if ProtocolVersion != 1 {
		t.Fatalf("ProtocolVersion = %d, want 1", ProtocolVersion)
	}
	if AddressSize != 32 {
		t.Fatalf("AddressSize = %d, want 32", AddressSize)
	}
	if PublicKeySize != 1952 {
		t.Fatalf("PublicKeySize = %d, want 1952", PublicKeySize)
	}
	if SignatureSize != 3309 {
		t.Fatalf("SignatureSize = %d, want 3309", SignatureSize)
	}
	if MaxChainIDSize != 64 {
		t.Fatalf("MaxChainIDSize = %d, want 64", MaxChainIDSize)
	}

	signed := testSignedTransaction()

	if len(signed.Transaction.Sender) != AddressSize {
		t.Fatalf("sender size = %d, want %d", len(signed.Transaction.Sender), AddressSize)
	}
	if len(signed.PublicKey) != PublicKeySize {
		t.Fatalf("public key size = %d, want %d", len(signed.PublicKey), PublicKeySize)
	}
	if len(signed.Signature) != SignatureSize {
		t.Fatalf("signature size = %d, want %d", len(signed.Signature), SignatureSize)
	}
}

func TestTransactionValidateAcceptsValidTransaction(t *testing.T) {
	tx := testTransaction()

	if err := tx.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestTransactionValidateAcceptsZeroNonceAndFee(t *testing.T) {
	tx := testTransaction()
	tx.Nonce = 0
	tx.Fee = 0

	if err := tx.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestTransactionValidateRejectsNilTransaction(t *testing.T) {
	var tx *Transaction

	err := tx.Validate()
	if !errors.Is(err, ErrNilTransaction) {
		t.Fatalf("Validate() error = %v, want ErrNilTransaction", err)
	}
}

func TestTransactionValidateRejectsWrongVersion(t *testing.T) {
	for _, version := range []uint8{0, 2, 255} {
		tx := testTransaction()
		tx.Version = version

		err := tx.Validate()
		if !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("Validate() error = %v, want ErrInvalidVersion", err)
		}
	}
}

func TestTransactionValidateAcceptsValidChainID(t *testing.T) {
	valid := []string{
		"a",
		"z",
		"0",
		"9",
		"pqchain",
		"pqchain-mainnet",
		"pqchain.testnet",
		"pqchain_testnet",
		"a1.b2_c3-d4",
		strings.Repeat("a", MaxChainIDSize),
	}

	for _, chainID := range valid {
		t.Run("valid/"+chainID, func(t *testing.T) {
			tx := testTransaction()
			tx.ChainID = chainID

			if err := tx.Validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}

func TestTransactionValidateRejectsInvalidChainID(t *testing.T) {
	invalid := []struct {
		name    string
		chainID string
	}{
		{"empty", ""},
		{"too long", strings.Repeat("a", MaxChainIDSize+1)},
		{"uppercase", "PQChain"},
		{"mixed case", "pqChain"},
		{"space", "pqchain mainnet"},
		{"trailing space", "pqchain "},
		{"non ascii", "pqchain\u00e9"},
		{"slash", "pqchain/mainnet"},
		{"colon", "pqchain:mainnet"},
		{"leading dot", ".pqchain"},
		{"leading dash", "-pqchain"},
		{"leading underscore", "_pqchain"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			tx := testTransaction()
			tx.ChainID = tc.chainID

			err := tx.Validate()
			if !errors.Is(err, ErrInvalidChainID) {
				t.Fatalf("Validate() error = %v, want ErrInvalidChainID", err)
			}
		})
	}
}

func TestTransactionValidateRejectsZeroAddresses(t *testing.T) {
	t.Run("sender", func(t *testing.T) {
		tx := testTransaction()
		tx.Sender = Address{}

		err := tx.Validate()
		if !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("Validate() error = %v, want ErrInvalidAddress", err)
		}
	})

	t.Run("recipient", func(t *testing.T) {
		tx := testTransaction()
		tx.Recipient = Address{}

		err := tx.Validate()
		if !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("Validate() error = %v, want ErrInvalidAddress", err)
		}
	})
}

func TestTransactionValidateRejectsZeroAmount(t *testing.T) {
	tx := testTransaction()
	tx.Amount = 0

	err := tx.Validate()
	if !errors.Is(err, ErrInvalidAmount) {
		t.Fatalf("Validate() error = %v, want ErrInvalidAmount", err)
	}
}

func TestTransactionValidateRejectsZeroExpiration(t *testing.T) {
	tx := testTransaction()
	tx.ExpirationHeight = 0

	err := tx.Validate()
	if !errors.Is(err, ErrInvalidExpiration) {
		t.Fatalf("Validate() error = %v, want ErrInvalidExpiration", err)
	}
}

func TestSignedTransactionValidateAcceptsValidSignedTransaction(t *testing.T) {
	signed := testSignedTransaction()

	if err := signed.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestSignedTransactionValidateRejectsNilSignedTransaction(t *testing.T) {
	var signed *SignedTransaction

	err := signed.Validate()
	if !errors.Is(err, ErrNilTransaction) {
		t.Fatalf("Validate() error = %v, want ErrNilTransaction", err)
	}
}

func TestSignedTransactionValidateRejectsZeroPublicKey(t *testing.T) {
	signed := testSignedTransaction()
	signed.PublicKey = [PublicKeySize]byte{}

	err := signed.Validate()
	if !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("Validate() error = %v, want ErrInvalidPublicKey", err)
	}
}

func TestSignedTransactionValidateRejectsZeroSignature(t *testing.T) {
	signed := testSignedTransaction()
	signed.Signature = [SignatureSize]byte{}

	err := signed.Validate()
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Validate() error = %v, want ErrInvalidSignature", err)
	}
}

func TestSignedTransactionValidatePropagatesTransactionErrors(t *testing.T) {
	cases := []struct {
		name string
		edit func(tx *Transaction)
		want error
	}{
		{
			name: "version",
			edit: func(tx *Transaction) { tx.Version = 9 },
			want: ErrInvalidVersion,
		},
		{
			name: "chain ID",
			edit: func(tx *Transaction) { tx.ChainID = "" },
			want: ErrInvalidChainID,
		},
		{
			name: "sender",
			edit: func(tx *Transaction) { tx.Sender = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "recipient",
			edit: func(tx *Transaction) { tx.Recipient = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "amount",
			edit: func(tx *Transaction) { tx.Amount = 0 },
			want: ErrInvalidAmount,
		},
		{
			name: "expiration",
			edit: func(tx *Transaction) { tx.ExpirationHeight = 0 },
			want: ErrInvalidExpiration,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed := testSignedTransaction()
			tc.edit(&signed.Transaction)

			err := signed.Validate()
			if !errors.Is(err, tc.want) {
				t.Fatalf("Validate() error = %v, want %v", err, tc.want)
			}
		})
	}
}

// appendUint64 appends an unsigned integer in big-endian byte order. The
// bytes are written by hand, the encoding of the implementation under test is
// not used.
func appendUint64(dst []byte, value uint64) []byte {
	return append(dst,
		byte(value>>56),
		byte(value>>48),
		byte(value>>40),
		byte(value>>32),
		byte(value>>24),
		byte(value>>16),
		byte(value>>8),
		byte(value),
	)
}

// encodeTransaction builds the canonical encoding of a transaction by hand.
// It is used to craft malformed encodings for the decoding tests.
func encodeTransaction(tx Transaction) []byte {
	chainID := []byte(tx.ChainID)

	encoded := make([]byte, 0, 2+len(chainID)+2*AddressSize+4*8)
	encoded = append(encoded, tx.Version, byte(len(chainID)))
	encoded = append(encoded, chainID...)
	encoded = append(encoded, tx.Sender[:]...)
	encoded = append(encoded, tx.Recipient[:]...)
	encoded = appendUint64(encoded, tx.Nonce)
	encoded = appendUint64(encoded, tx.Amount)
	encoded = appendUint64(encoded, tx.Fee)
	encoded = appendUint64(encoded, tx.ExpirationHeight)

	return encoded
}

func TestMarshalBinaryProducesCanonicalEncoding(t *testing.T) {
	tx := canonicalTransaction()

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	want := canonicalEncoding()
	if !bytes.Equal(encoded, want) {
		t.Fatalf("MarshalBinary() = %x, want %x", encoded, want)
	}

	if len(encoded) != 113 {
		t.Fatalf("the encoded length is %d bytes, want 113 bytes", len(encoded))
	}
}

func TestMarshalBinaryEncodesBigEndianIntegers(t *testing.T) {
	tx := canonicalTransaction()

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	const chainIDSize = len(canonicalChainID)

	nonceOffset := 2 + chainIDSize + 2*AddressSize
	amountOffset := nonceOffset + 8
	feeOffset := amountOffset + 8
	expirationOffset := feeOffset + 8

	cases := []struct {
		name   string
		offset int
		want   []byte
	}{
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
			name:   "expiration",
			offset: expirationOffset,
			want:   []byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := encoded[tc.offset : tc.offset+8]
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("the encoded %s = %x, want %x", tc.name, got, tc.want)
			}
		})
	}
}

func TestMarshalBinaryEncodesTheHeader(t *testing.T) {
	tx := canonicalTransaction()

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if encoded[0] != ProtocolVersion {
		t.Fatalf("the encoded version is %d, want %d", encoded[0], ProtocolVersion)
	}

	if encoded[1] != byte(len(canonicalChainID)) {
		t.Fatalf("the encoded chain ID length is %d, want %d", encoded[1], len(canonicalChainID))
	}

	if !bytes.Equal(encoded[2:2+len(canonicalChainID)], []byte(canonicalChainID)) {
		t.Fatalf("the encoded chain ID = %q, want %q", encoded[2:2+len(canonicalChainID)], canonicalChainID)
	}

	if !bytes.Equal(encoded[2+len(canonicalChainID):2+len(canonicalChainID)+AddressSize], tx.Sender[:]) {
		t.Fatal("the encoded sender does not match the sender of the transaction")
	}

	if !bytes.Equal(encoded[2+len(canonicalChainID)+AddressSize:2+len(canonicalChainID)+2*AddressSize], tx.Recipient[:]) {
		t.Fatal("the encoded recipient does not match the recipient of the transaction")
	}
}

func TestMarshalBinaryLengthFollowsTheChainIDLength(t *testing.T) {
	chainIDs := []string{
		"a",
		canonicalChainID,
		strings.Repeat("a", MaxChainIDSize),
	}

	for _, chainID := range chainIDs {
		t.Run(chainID, func(t *testing.T) {
			tx := canonicalTransaction()
			tx.ChainID = chainID

			encoded, err := tx.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary() error = %v", err)
			}

			want := 2 + len(chainID) + 2*AddressSize + 4*8
			if len(encoded) != want {
				t.Fatalf("the encoded length is %d bytes, want %d bytes", len(encoded), want)
			}
		})
	}
}

func TestMarshalBinaryRejectsNilReceiver(t *testing.T) {
	var tx *Transaction

	encoded, err := tx.MarshalBinary()
	if !errors.Is(err, ErrNilTransaction) {
		t.Fatalf("MarshalBinary() error = %v, want ErrNilTransaction", err)
	}

	if encoded != nil {
		t.Fatalf("MarshalBinary() = %x, want nil", encoded)
	}
}

func TestMarshalBinaryRejectsInvalidTransaction(t *testing.T) {
	cases := []struct {
		name string
		edit func(tx *Transaction)
		want error
	}{
		{
			name: "version",
			edit: func(tx *Transaction) { tx.Version = 9 },
			want: ErrInvalidVersion,
		},
		{
			name: "chain ID",
			edit: func(tx *Transaction) { tx.ChainID = "PQCHAIN" },
			want: ErrInvalidChainID,
		},
		{
			name: "sender",
			edit: func(tx *Transaction) { tx.Sender = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "recipient",
			edit: func(tx *Transaction) { tx.Recipient = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "amount",
			edit: func(tx *Transaction) { tx.Amount = 0 },
			want: ErrInvalidAmount,
		},
		{
			name: "expiration",
			edit: func(tx *Transaction) { tx.ExpirationHeight = 0 },
			want: ErrInvalidExpiration,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := canonicalTransaction()
			tc.edit(&tx)

			encoded, err := tx.MarshalBinary()
			if !errors.Is(err, tc.want) {
				t.Fatalf("MarshalBinary() error = %v, want %v", err, tc.want)
			}

			if encoded != nil {
				t.Fatalf("MarshalBinary() = %x, want nil", encoded)
			}
		})
	}
}

func TestMarshalBinaryDoesNotModifyTheTransaction(t *testing.T) {
	tx := canonicalTransaction()
	before := canonicalTransaction()

	if _, err := tx.MarshalBinary(); err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !reflect.DeepEqual(tx, before) {
		t.Fatalf("MarshalBinary() changed the transaction: %+v, want %+v", tx, before)
	}
}

func TestMarshalBinaryReturnsAnIndependentSlice(t *testing.T) {
	tx := canonicalTransaction()

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	want := canonicalEncoding()

	encoded[0] = 0xff
	encoded[2+len(canonicalChainID)] = 0xff

	again, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !bytes.Equal(again, want) {
		t.Fatalf("the second encoding = %x, want %x", again, want)
	}
}

func TestUnmarshalBinaryDecodesTheCanonicalEncoding(t *testing.T) {
	var tx Transaction

	if err := tx.UnmarshalBinary(canonicalEncoding()); err != nil {
		t.Fatalf("UnmarshalBinary() error = %v", err)
	}

	want := canonicalTransaction()
	if !reflect.DeepEqual(tx, want) {
		t.Fatalf("the decoded transaction = %+v, want %+v", tx, want)
	}
}

func TestUnmarshalBinaryRoundTripIsByteStable(t *testing.T) {
	tx := canonicalTransaction()

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	var decoded Transaction
	if err := decoded.UnmarshalBinary(encoded); err != nil {
		t.Fatalf("UnmarshalBinary() error = %v", err)
	}

	reencoded, err := decoded.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !bytes.Equal(reencoded, encoded) {
		t.Fatalf("the re-encoded transaction = %x, want %x", reencoded, encoded)
	}
}

func TestUnmarshalBinaryAcceptsTheChainIDLengthBoundaries(t *testing.T) {
	chainIDs := []string{
		"a",
		strings.Repeat("a", MaxChainIDSize),
	}

	for _, chainID := range chainIDs {
		t.Run(chainID, func(t *testing.T) {
			tx := canonicalTransaction()
			tx.ChainID = chainID

			encoded, err := tx.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary() error = %v", err)
			}

			var decoded Transaction
			if err := decoded.UnmarshalBinary(encoded); err != nil {
				t.Fatalf("UnmarshalBinary() error = %v", err)
			}

			if decoded.ChainID != chainID {
				t.Fatalf("the decoded chain ID = %q, want %q", decoded.ChainID, chainID)
			}

			if !reflect.DeepEqual(decoded, tx) {
				t.Fatalf("the decoded transaction = %+v, want %+v", decoded, tx)
			}
		})
	}
}

func TestUnmarshalBinaryRejectsNilReceiver(t *testing.T) {
	var tx *Transaction

	err := tx.UnmarshalBinary(canonicalEncoding())
	if !errors.Is(err, ErrNilTransaction) {
		t.Fatalf("UnmarshalBinary() error = %v, want ErrNilTransaction", err)
	}
}

func TestUnmarshalBinaryAccepts131ByteEncoding(t *testing.T) {
	tx := canonicalTransaction()
	tx.ChainID = strings.Repeat("a", 33)

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if len(encoded) != 131 {
		t.Fatalf("the encoded length is %d bytes, want 131 bytes", len(encoded))
	}

	var decoded Transaction
	if err := decoded.UnmarshalBinary(encoded); err != nil {
		t.Fatalf("UnmarshalBinary() error = %v", err)
	}

	if !reflect.DeepEqual(decoded, tx) {
		t.Fatalf("the decoded transaction = %+v, want %+v", decoded, tx)
	}

	reencoded, err := decoded.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !bytes.Equal(reencoded, encoded) {
		t.Fatalf("the re-encoded transaction = %x, want %x", reencoded, encoded)
	}
}

func TestUnmarshalBinaryRejectsAnInvalidTotalLength(t *testing.T) {
	lengths := []int{0, 1, 66, 98, 131, 200}

	for _, length := range lengths {
		t.Run(strconv.Itoa(length), func(t *testing.T) {
			var tx Transaction

			err := tx.UnmarshalBinary(make([]byte, length))
			if !errors.Is(err, ErrInvalidEncodingLength) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncodingLength", err)
			}

			if !errors.Is(err, ErrInvalidEncoding) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
			}
		})
	}
}

func TestUnmarshalBinaryRejectsAnInvalidChainIDLengthByte(t *testing.T) {
	for _, chainIDSize := range []byte{0, 65, 255} {
		t.Run(strconv.Itoa(int(chainIDSize)), func(t *testing.T) {
			data := canonicalEncoding()
			data[1] = chainIDSize

			var tx Transaction

			err := tx.UnmarshalBinary(data)
			if !errors.Is(err, ErrInvalidEncoding) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
			}

			if !errors.Is(err, ErrInvalidEncodingLength) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncodingLength", err)
			}

			if !errors.Is(err, ErrInvalidChainID) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidChainID", err)
			}
		})
	}
}

func TestUnmarshalBinaryRejectsTruncatedAndTrailingData(t *testing.T) {
	encoded := canonicalEncoding()

	t.Run("truncated", func(t *testing.T) {
		var tx Transaction

		err := tx.UnmarshalBinary(encoded[:len(encoded)-12])
		if !errors.Is(err, ErrInvalidEncodingLength) {
			t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncodingLength", err)
		}
	})

	t.Run("trailing", func(t *testing.T) {
		var tx Transaction

		err := tx.UnmarshalBinary(append(append([]byte{}, encoded...), 0x00))
		if !errors.Is(err, ErrInvalidEncodingLength) {
			t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncodingLength", err)
		}
	})
}

func TestUnmarshalBinaryRejectsAnInvalidVersion(t *testing.T) {
	for _, version := range []byte{0, 2, 255} {
		t.Run(strconv.Itoa(int(version)), func(t *testing.T) {
			data := canonicalEncoding()
			data[0] = version

			var tx Transaction

			err := tx.UnmarshalBinary(data)
			if !errors.Is(err, ErrInvalidVersion) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidVersion", err)
			}

			if !errors.Is(err, ErrInvalidEncoding) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
			}
		})
	}
}

func TestUnmarshalBinaryRejectsAnInvalidChainID(t *testing.T) {
	chainIDs := []string{
		"PQCHAIN",
		"pqchain mainnet",
		"pqchain\u00e9",
		".pqchain",
		"pqchain/mainnet",
	}

	for _, chainID := range chainIDs {
		t.Run(chainID, func(t *testing.T) {
			tx := canonicalTransaction()
			tx.ChainID = chainID

			var decoded Transaction

			err := decoded.UnmarshalBinary(encodeTransaction(tx))
			if !errors.Is(err, ErrInvalidChainID) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidChainID", err)
			}

			if !errors.Is(err, ErrInvalidEncoding) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
			}
		})
	}
}

func TestUnmarshalBinaryRejectsInvalidFields(t *testing.T) {
	cases := []struct {
		name string
		edit func(tx *Transaction)
		want error
	}{
		{
			name: "sender",
			edit: func(tx *Transaction) { tx.Sender = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "recipient",
			edit: func(tx *Transaction) { tx.Recipient = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "amount",
			edit: func(tx *Transaction) { tx.Amount = 0 },
			want: ErrInvalidAmount,
		},
		{
			name: "expiration",
			edit: func(tx *Transaction) { tx.ExpirationHeight = 0 },
			want: ErrInvalidExpiration,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := canonicalTransaction()
			tc.edit(&tx)

			var decoded Transaction

			err := decoded.UnmarshalBinary(encodeTransaction(tx))
			if !errors.Is(err, tc.want) {
				t.Fatalf("UnmarshalBinary() error = %v, want %v", err, tc.want)
			}

			if !errors.Is(err, ErrInvalidEncoding) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
			}
		})
	}
}

func TestUnmarshalBinaryLeavesTheReceiverUnchangedOnFailure(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{
			name: "short input",
			data: canonicalEncoding()[:70],
		},
		{
			name: "long input",
			data: append(append([]byte{}, canonicalEncoding()...), 0x00),
		},
		{
			name: "wrong version",
			data: func() []byte {
				data := canonicalEncoding()
				data[0] = 9

				return data
			}(),
		},
		{
			name: "wrong chain ID length",
			data: func() []byte {
				data := canonicalEncoding()
				data[1] = 65

				return data
			}(),
		},
		{
			name: "zero sender",
			data: func() []byte {
				tx := canonicalTransaction()
				tx.Sender = Address{}

				return encodeTransaction(tx)
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := canonicalTransaction()
			before := canonicalTransaction()

			err := tx.UnmarshalBinary(tc.data)
			if err == nil {
				t.Fatal("UnmarshalBinary() error = nil, want an error")
			}

			if !reflect.DeepEqual(tx, before) {
				t.Fatalf("UnmarshalBinary() changed the receiver: %+v, want %+v", tx, before)
			}
		})
	}
}

// testSeed returns a deterministic ML-DSA-65 seed. The bytes are fixed, the
// tests never depend on a random key.
func testSeed(marker byte) []byte {
	seed := make([]byte, 32)

	for i := range seed {
		seed[i] = byte(i) + marker
	}

	return seed
}

// testPrivateKey returns the deterministic ML-DSA-65 private key of the given
// seed marker. The seed buffer is cleared once the key is derived.
func testPrivateKey(t *testing.T, marker byte) *mldsa.PrivateKey {
	t.Helper()

	seed := testSeed(marker)
	defer clear(seed)

	key, err := mldsa.NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeed() error = %v", err)
	}

	return key
}

// signedTestTransaction returns a transaction that is signed by the given key
// in the given domain.
func signedTestTransaction(
	t *testing.T,
	key *mldsa.PrivateKey,
	purpose domain.Domain,
) SignedTransaction {
	t.Helper()

	publicKey := key.PublicKey()
	if publicKey == nil {
		t.Fatal("the public key is nil")
	}

	address, err := AddressFromPublicKey(publicKey.Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	tx := canonicalTransaction()
	tx.Sender = address

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	signature, err := key.Sign(preimage, purpose)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}

	signed := SignedTransaction{Transaction: tx}
	copy(signed.PublicKey[:], publicKey.Bytes())
	copy(signed.Signature[:], signature)

	return signed
}

func TestAddressFromPublicKeyDerivesAStableAddress(t *testing.T) {
	publicKey := testPrivateKey(t, 1).PublicKey().Bytes()

	address, err := AddressFromPublicKey(publicKey)
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	if len(address) != AddressSize {
		t.Fatalf("the address is %d bytes long, want %d bytes", len(address), AddressSize)
	}

	if isZeroAddress(address) {
		t.Fatal("the derived address is the zero address")
	}

	again, err := AddressFromPublicKey(publicKey)
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	if again != address {
		t.Fatalf("the derived address = %x, want %x", again, address)
	}
}

func TestAddressFromPublicKeyUsesTheFixedDerivation(t *testing.T) {
	publicKey := testPrivateKey(t, 1).PublicKey().Bytes()

	address, err := AddressFromPublicKey(publicKey)
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	digest := sha3.Sum256(
		append([]byte("PQCHAIN-ADDRESS-V1\x00"), publicKey...),
	)

	if address != Address(digest) {
		t.Fatalf("the derived address = %x, want %x", address, Address(digest))
	}
}

func TestAddressFromPublicKeyChangesWithThePublicKey(t *testing.T) {
	first, err := AddressFromPublicKey(testPrivateKey(t, 1).PublicKey().Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	second, err := AddressFromPublicKey(testPrivateKey(t, 2).PublicKey().Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	if first == second {
		t.Fatal("two different public keys share an address")
	}
}

func TestAddressFromPublicKeyRejectsInvalidPublicKeys(t *testing.T) {
	cases := []struct {
		name      string
		publicKey []byte
	}{
		{name: "nil", publicKey: nil},
		{name: "empty", publicKey: []byte{}},
		{name: "too short", publicKey: make([]byte, PublicKeySize-1)},
		{name: "too long", publicKey: make([]byte, PublicKeySize+1)},
		{name: "zero", publicKey: make([]byte, PublicKeySize)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			address, err := AddressFromPublicKey(tc.publicKey)
			if !errors.Is(err, ErrInvalidPublicKey) {
				t.Fatalf("AddressFromPublicKey() error = %v, want ErrInvalidPublicKey", err)
			}

			if address != (Address{}) {
				t.Fatalf("AddressFromPublicKey() = %x, want the zero address", address)
			}
		})
	}
}

func TestAddressFromPublicKeyHashesTheGivenEncoding(t *testing.T) {
	// The ML-DSA-65 parser of the standard library checks the length of a
	// public key encoding only. An encoding of the right length is parsed,
	// and the address of such an encoding is the digest of its bytes.
	encoded := make([]byte, PublicKeySize)
	for i := range encoded {
		encoded[i] = byte(i)
	}

	address, err := AddressFromPublicKey(encoded)
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	digest := sha3.Sum256(append([]byte("PQCHAIN-ADDRESS-V1\x00"), encoded...))
	if address != Address(digest) {
		t.Fatalf("the derived address = %x, want %x", address, Address(digest))
	}
}

func TestSigningPreimageUsesTheFixedPrefix(t *testing.T) {
	const prefix = "PQCHAIN-TX-SIGN-V1\x00"

	tx := canonicalTransaction()

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	if !bytes.HasPrefix(preimage, []byte(prefix)) {
		t.Fatalf("the preimage does not start with %q", prefix)
	}

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !bytes.Equal(preimage[len(prefix):], encoded) {
		t.Fatal("the preimage does not hold the canonical encoding of the transaction")
	}

	if len(preimage) != len(prefix)+len(encoded) {
		t.Fatalf(
			"the preimage is %d bytes long, want %d bytes",
			len(preimage),
			len(prefix)+len(encoded),
		)
	}
}

func TestSigningPreimageRejectsNilReceiver(t *testing.T) {
	var tx *Transaction

	preimage, err := tx.SigningPreimage()
	if !errors.Is(err, ErrNilTransaction) {
		t.Fatalf("SigningPreimage() error = %v, want ErrNilTransaction", err)
	}

	if preimage != nil {
		t.Fatalf("SigningPreimage() = %x, want nil", preimage)
	}
}

func TestSigningPreimageRejectsInvalidTransactions(t *testing.T) {
	cases := []struct {
		name string
		edit func(tx *Transaction)
		want error
	}{
		{
			name: "version",
			edit: func(tx *Transaction) { tx.Version = 9 },
			want: ErrInvalidVersion,
		},
		{
			name: "chain ID",
			edit: func(tx *Transaction) { tx.ChainID = "PQCHAIN" },
			want: ErrInvalidChainID,
		},
		{
			name: "sender",
			edit: func(tx *Transaction) { tx.Sender = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "recipient",
			edit: func(tx *Transaction) { tx.Recipient = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "amount",
			edit: func(tx *Transaction) { tx.Amount = 0 },
			want: ErrInvalidAmount,
		},
		{
			name: "expiration",
			edit: func(tx *Transaction) { tx.ExpirationHeight = 0 },
			want: ErrInvalidExpiration,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := canonicalTransaction()
			tc.edit(&tx)

			preimage, err := tx.SigningPreimage()
			if !errors.Is(err, tc.want) {
				t.Fatalf("SigningPreimage() error = %v, want %v", err, tc.want)
			}

			if preimage != nil {
				t.Fatalf("SigningPreimage() = %x, want nil", preimage)
			}
		})
	}
}

func TestSigningPreimageChangesWithTheTransaction(t *testing.T) {
	baseTransaction := canonicalTransaction()

	base, err := baseTransaction.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	cases := []struct {
		name string
		edit func(tx *Transaction)
	}{
		{
			name: "chain ID",
			edit: func(tx *Transaction) { tx.ChainID = "pqchain-testnet" },
		},
		{
			name: "sender",
			edit: func(tx *Transaction) { tx.Sender = testAddress(0x33) },
		},
		{
			name: "recipient",
			edit: func(tx *Transaction) { tx.Recipient = testAddress(0x44) },
		},
		{
			name: "nonce",
			edit: func(tx *Transaction) { tx.Nonce = 8 },
		},
		{
			name: "amount",
			edit: func(tx *Transaction) { tx.Amount = 2000 },
		},
		{
			name: "fee",
			edit: func(tx *Transaction) { tx.Fee = 11 },
		},
		{
			name: "expiration",
			edit: func(tx *Transaction) { tx.ExpirationHeight = 501 },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx := canonicalTransaction()
			tc.edit(&tx)

			preimage, err := tx.SigningPreimage()
			if err != nil {
				t.Fatalf("SigningPreimage() error = %v", err)
			}

			if bytes.Equal(preimage, base) {
				t.Fatal("the preimage did not change with the transaction")
			}
		})
	}
}

func TestSigningPreimageReturnsAnIndependentSlice(t *testing.T) {
	tx := canonicalTransaction()

	want, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	preimage[0] = 0xff
	preimage[len(preimage)-1] = 0xff

	again, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	if !bytes.Equal(again, want) {
		t.Fatal("the preimage is not independent of the transaction")
	}

	if !reflect.DeepEqual(tx, canonicalTransaction()) {
		t.Fatal("SigningPreimage() changed the transaction")
	}
}

func TestSignedTransactionVerifyAcceptsAValidSignature(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	if err := signed.Verify(); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
}

func TestSignedTransactionVerifyRejectsATamperedTransaction(t *testing.T) {
	key := testPrivateKey(t, 1)

	cases := []struct {
		name string
		edit func(tx *Transaction)
	}{
		{
			name: "chain ID",
			edit: func(tx *Transaction) { tx.ChainID = "pqchain-testnet" },
		},
		{
			name: "recipient",
			edit: func(tx *Transaction) { tx.Recipient = testAddress(0x44) },
		},
		{
			name: "nonce",
			edit: func(tx *Transaction) { tx.Nonce = 8 },
		},
		{
			name: "amount",
			edit: func(tx *Transaction) { tx.Amount = 2000 },
		},
		{
			name: "fee",
			edit: func(tx *Transaction) { tx.Fee = 11 },
		},
		{
			name: "expiration",
			edit: func(tx *Transaction) { tx.ExpirationHeight = 501 },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed := signedTestTransaction(t, key, domain.Transaction)
			tc.edit(&signed.Transaction)

			err := signed.Verify()
			if !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("Verify() error = %v, want ErrInvalidSignature", err)
			}
		})
	}
}

func TestSignedTransactionVerifyRejectsAWrongSignature(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	signed.Signature[0] ^= 0xff

	err := signed.Verify()
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify() error = %v, want ErrInvalidSignature", err)
	}
}

func TestSignedTransactionVerifyRejectsAnAddressMismatch(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	copy(signed.PublicKey[:], testPrivateKey(t, 2).PublicKey().Bytes())

	err := signed.Verify()
	if !errors.Is(err, ErrPublicKeyAddressMismatch) {
		t.Fatalf("Verify() error = %v, want ErrPublicKeyAddressMismatch", err)
	}
}

func TestSignedTransactionVerifyRejectsInvalidStructures(t *testing.T) {
	key := testPrivateKey(t, 1)

	t.Run("nil receiver", func(t *testing.T) {
		var signed *SignedTransaction

		err := signed.Verify()
		if !errors.Is(err, ErrNilTransaction) {
			t.Fatalf("Verify() error = %v, want ErrNilTransaction", err)
		}
	})

	t.Run("zero public key", func(t *testing.T) {
		signed := signedTestTransaction(t, key, domain.Transaction)
		signed.PublicKey = [PublicKeySize]byte{}

		err := signed.Verify()
		if !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("Verify() error = %v, want ErrInvalidPublicKey", err)
		}
	})

	t.Run("zero signature", func(t *testing.T) {
		signed := signedTestTransaction(t, key, domain.Transaction)
		signed.Signature = [SignatureSize]byte{}

		err := signed.Verify()
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Verify() error = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("invalid transaction", func(t *testing.T) {
		signed := signedTestTransaction(t, key, domain.Transaction)
		signed.Transaction.Amount = 0

		err := signed.Verify()
		if !errors.Is(err, ErrInvalidAmount) {
			t.Fatalf("Verify() error = %v, want ErrInvalidAmount", err)
		}
	})
}

func TestSignedTransactionVerifyIsolatesTheDomain(t *testing.T) {
	key := testPrivateKey(t, 1)

	signed := signedTestTransaction(t, key, domain.Transaction)
	if err := signed.Verify(); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	purposes := []domain.Domain{
		domain.Contract,
		domain.Consensus,
		domain.KeyRotate,
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			other := signedTestTransaction(t, key, purpose)

			err := other.Verify()
			if !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("Verify() error = %v, want ErrInvalidSignature", err)
			}
		})
	}
}

// signedTestEncoding returns the expected canonical encoding of a signed
// transaction.
func signedTestEncoding(t *testing.T, signed SignedTransaction) []byte {
	t.Helper()

	encoded, err := signed.Transaction.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	want := make([]byte, 0, len(encoded)+PublicKeySize+SignatureSize)
	want = append(want, encoded...)
	want = append(want, signed.PublicKey[:]...)
	want = append(want, signed.Signature[:]...)

	return want
}

// transactionEncodedLength returns the length of the canonical encoding of a
// transaction with the given chain identifier.
func transactionEncodedLength(chainID string) int {
	return 2 + len(chainID) + 2*AddressSize + 4*8
}

func TestSignedTransactionMarshalBinaryProducesTheCanonicalEncoding(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	encoded, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	want := signedTestEncoding(t, signed)
	if !bytes.Equal(encoded, want) {
		t.Fatal("the encoding does not match the expected encoding")
	}

	// The layout is the transaction, then the public key, then the
	// signature.
	chainID := signed.Transaction.ChainID
	transactionLength := transactionEncodedLength(chainID)

	if encoded[0] != ProtocolVersion {
		t.Fatalf("the encoded version is %d, want %d", encoded[0], ProtocolVersion)
	}

	if encoded[1] != byte(len(chainID)) {
		t.Fatalf("the encoded chain ID length is %d, want %d", encoded[1], len(chainID))
	}

	if !bytes.Equal(encoded[2:2+len(chainID)], []byte(chainID)) {
		t.Fatalf("the encoded chain ID = %q, want %q", encoded[2:2+len(chainID)], chainID)
	}

	if !bytes.Equal(
		encoded[transactionLength:transactionLength+PublicKeySize],
		signed.PublicKey[:],
	) {
		t.Fatal("the encoding does not hold the public key at the expected offset")
	}

	if !bytes.Equal(
		encoded[transactionLength+PublicKeySize:],
		signed.Signature[:],
	) {
		t.Fatal("the encoding does not hold the signature at the expected offset")
	}

	if len(encoded) != transactionLength+PublicKeySize+SignatureSize {
		t.Fatalf(
			"the encoded length is %d bytes, want %d bytes",
			len(encoded),
			transactionLength+PublicKeySize+SignatureSize,
		)
	}
}

func TestSignedTransactionMarshalBinaryLengths(t *testing.T) {
	cases := []struct {
		name    string
		chainID string
		want    int
	}{
		{
			name:    "shortest chain ID",
			chainID: "a",
			want:    5360,
		},
		{
			name:    "middle chain ID",
			chainID: strings.Repeat("a", 33),
			want:    5392,
		},
		{
			name:    "longest chain ID",
			chainID: strings.Repeat("a", MaxChainIDSize),
			want:    5423,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
			signed.Transaction.ChainID = tc.chainID

			encoded, err := signed.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary() error = %v", err)
			}

			if len(encoded) != tc.want {
				t.Fatalf("the encoded length is %d bytes, want %d bytes", len(encoded), tc.want)
			}
		})
	}
}

func TestSignedTransactionMarshalBinaryIsDeterministic(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	first, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	second, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !bytes.Equal(first, second) {
		t.Fatal("two encodings of the same signed transaction differ")
	}
}

func TestSignedTransactionMarshalBinaryReturnsAnIndependentSlice(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	encoded, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	want := signedTestEncoding(t, signed)

	encoded[0] = 0xff
	encoded[len(encoded)-1] = 0xff

	again, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !bytes.Equal(again, want) {
		t.Fatal("the encoding is not independent of the signed transaction")
	}
}

func TestSignedTransactionMarshalBinaryDoesNotModifyTheObject(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	before := signed

	if _, err := signed.MarshalBinary(); err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !reflect.DeepEqual(signed, before) {
		t.Fatalf("the signed transaction changed: %+v, want %+v", signed, before)
	}
}

func TestSignedTransactionMarshalBinaryRejectsNilReceiver(t *testing.T) {
	var signed *SignedTransaction

	encoded, err := signed.MarshalBinary()
	if !errors.Is(err, ErrNilTransaction) {
		t.Fatalf("MarshalBinary() error = %v, want ErrNilTransaction", err)
	}

	if encoded != nil {
		t.Fatalf("MarshalBinary() = %x, want nil", encoded)
	}
}

func TestSignedTransactionMarshalBinaryRejectsInvalidTransactions(t *testing.T) {
	cases := []struct {
		name string
		edit func(tx *Transaction)
		want error
	}{
		{
			name: "version",
			edit: func(tx *Transaction) { tx.Version = 9 },
			want: ErrInvalidVersion,
		},
		{
			name: "chain ID",
			edit: func(tx *Transaction) { tx.ChainID = "PQCHAIN" },
			want: ErrInvalidChainID,
		},
		{
			name: "sender",
			edit: func(tx *Transaction) { tx.Sender = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "recipient",
			edit: func(tx *Transaction) { tx.Recipient = Address{} },
			want: ErrInvalidAddress,
		},
		{
			name: "amount",
			edit: func(tx *Transaction) { tx.Amount = 0 },
			want: ErrInvalidAmount,
		},
		{
			name: "expiration",
			edit: func(tx *Transaction) { tx.ExpirationHeight = 0 },
			want: ErrInvalidExpiration,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
			tc.edit(&signed.Transaction)

			encoded, err := signed.MarshalBinary()
			if !errors.Is(err, tc.want) {
				t.Fatalf("MarshalBinary() error = %v, want %v", err, tc.want)
			}

			if encoded != nil {
				t.Fatalf("MarshalBinary() = %x, want nil", encoded)
			}
		})
	}
}

func TestSignedTransactionMarshalBinaryRejectsAZeroPublicKey(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	signed.PublicKey = [PublicKeySize]byte{}

	encoded, err := signed.MarshalBinary()
	if !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("MarshalBinary() error = %v, want ErrInvalidPublicKey", err)
	}

	if encoded != nil {
		t.Fatalf("MarshalBinary() = %x, want nil", encoded)
	}
}

func TestSignedTransactionMarshalBinaryRejectsAZeroSignature(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	signed.Signature = [SignatureSize]byte{}

	encoded, err := signed.MarshalBinary()
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("MarshalBinary() error = %v, want ErrInvalidSignature", err)
	}

	if encoded != nil {
		t.Fatalf("MarshalBinary() = %x, want nil", encoded)
	}
}

func TestSignedTransactionUnmarshalBinaryDecodesTheCanonicalEncoding(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	var decoded SignedTransaction
	if err := decoded.UnmarshalBinary(signedTestEncoding(t, signed)); err != nil {
		t.Fatalf("UnmarshalBinary() error = %v", err)
	}

	if !reflect.DeepEqual(decoded, signed) {
		t.Fatalf("the decoded signed transaction = %+v, want %+v", decoded, signed)
	}
}

func TestSignedTransactionUnmarshalBinaryRoundTripIsByteStable(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	encoded, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	var decoded SignedTransaction
	if err := decoded.UnmarshalBinary(encoded); err != nil {
		t.Fatalf("UnmarshalBinary() error = %v", err)
	}

	reencoded, err := decoded.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	if !bytes.Equal(reencoded, encoded) {
		t.Fatal("the re-encoded signed transaction differs from the encoding")
	}
}

func TestSignedTransactionUnmarshalBinaryAcceptsTheChainIDLengths(t *testing.T) {
	chainIDs := []string{
		"a",
		strings.Repeat("a", 33),
		strings.Repeat("a", MaxChainIDSize),
	}

	for _, chainID := range chainIDs {
		t.Run(chainID, func(t *testing.T) {
			signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
			signed.Transaction.ChainID = chainID

			encoded, err := signed.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary() error = %v", err)
			}

			var decoded SignedTransaction
			if err := decoded.UnmarshalBinary(encoded); err != nil {
				t.Fatalf("UnmarshalBinary() error = %v", err)
			}

			if !reflect.DeepEqual(decoded, signed) {
				t.Fatalf("the decoded signed transaction = %+v, want %+v", decoded, signed)
			}
		})
	}
}

func TestSignedTransactionUnmarshalBinaryRejectsInvalidLengths(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	encoded := signedTestEncoding(t, signed)

	cases := []struct {
		name string
		data []byte
	}{
		{
			name: "empty",
			data: []byte{},
		},
		{
			name: "too short",
			data: make([]byte, 5359),
		},
		{
			name: "too long",
			data: make([]byte, 5424),
		},
		{
			name: "truncated",
			data: encoded[:len(encoded)-1],
		},
		{
			name: "trailing",
			data: append(append([]byte{}, encoded...), 0x00),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var decoded SignedTransaction

			err := decoded.UnmarshalBinary(tc.data)
			if !errors.Is(err, ErrInvalidEncodingLength) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncodingLength", err)
			}

			if !errors.Is(err, ErrInvalidEncoding) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
			}
		})
	}
}

func TestSignedTransactionUnmarshalBinaryRejectsAnInvalidChainIDLength(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	encoded := signedTestEncoding(t, signed)

	for _, chainIDSize := range []byte{0, 65, 255} {
		t.Run(strconv.Itoa(int(chainIDSize)), func(t *testing.T) {
			data := append([]byte{}, encoded...)
			data[1] = chainIDSize

			var decoded SignedTransaction

			err := decoded.UnmarshalBinary(data)
			if !errors.Is(err, ErrInvalidEncoding) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
			}

			if !errors.Is(err, ErrInvalidEncodingLength) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncodingLength", err)
			}

			if !errors.Is(err, ErrInvalidChainID) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidChainID", err)
			}
		})
	}
}

func TestSignedTransactionUnmarshalBinaryRejectsAnInvalidVersion(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	encoded := signedTestEncoding(t, signed)

	for _, version := range []byte{0, 2, 255} {
		t.Run(strconv.Itoa(int(version)), func(t *testing.T) {
			data := append([]byte{}, encoded...)
			data[0] = version

			var decoded SignedTransaction

			err := decoded.UnmarshalBinary(data)
			if !errors.Is(err, ErrInvalidVersion) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidVersion", err)
			}

			if !errors.Is(err, ErrInvalidEncoding) {
				t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
			}
		})
	}
}

func TestSignedTransactionUnmarshalBinaryRejectsAnInvalidChainID(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	encoded := signedTestEncoding(t, signed)

	data := append([]byte{}, encoded...)
	data[2] = 'P'

	var decoded SignedTransaction

	err := decoded.UnmarshalBinary(data)
	if !errors.Is(err, ErrInvalidChainID) {
		t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidChainID", err)
	}

	if !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
	}
}

func TestSignedTransactionUnmarshalBinaryRejectsAZeroPublicKey(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	encoded := signedTestEncoding(t, signed)

	transactionLength := transactionEncodedLength(signed.Transaction.ChainID)

	for i := transactionLength; i < transactionLength+PublicKeySize; i++ {
		encoded[i] = 0x00
	}

	var decoded SignedTransaction

	err := decoded.UnmarshalBinary(encoded)
	if !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidPublicKey", err)
	}

	if !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
	}
}

func TestSignedTransactionUnmarshalBinaryRejectsAZeroSignature(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	encoded := signedTestEncoding(t, signed)

	transactionLength := transactionEncodedLength(signed.Transaction.ChainID)

	for i := transactionLength + PublicKeySize; i < len(encoded); i++ {
		encoded[i] = 0x00
	}

	var decoded SignedTransaction

	err := decoded.UnmarshalBinary(encoded)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidSignature", err)
	}

	if !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("UnmarshalBinary() error = %v, want ErrInvalidEncoding", err)
	}
}

func TestSignedTransactionUnmarshalBinaryRejectsNilReceiver(t *testing.T) {
	var signed *SignedTransaction

	err := signed.UnmarshalBinary(make([]byte, 5360))
	if !errors.Is(err, ErrNilTransaction) {
		t.Fatalf("UnmarshalBinary() error = %v, want ErrNilTransaction", err)
	}
}

func TestSignedTransactionUnmarshalBinaryLeavesTheReceiverUnchanged(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	encoded := signedTestEncoding(t, signed)

	transactionLength := transactionEncodedLength(signed.Transaction.ChainID)

	wrongVersion := append([]byte{}, encoded...)
	wrongVersion[0] = 9

	wrongChainID := append([]byte{}, encoded...)
	wrongChainID[2] = 'P'

	wrongChainIDLength := append([]byte{}, encoded...)
	wrongChainIDLength[1] = 0

	zeroPublicKey := append([]byte{}, encoded...)
	for i := transactionLength; i < transactionLength+PublicKeySize; i++ {
		zeroPublicKey[i] = 0x00
	}

	zeroSignature := append([]byte{}, encoded...)
	for i := transactionLength + PublicKeySize; i < len(encoded); i++ {
		zeroSignature[i] = 0x00
	}

	cases := []struct {
		name string
		data []byte
	}{
		{name: "too short", data: make([]byte, 5359)},
		{name: "too long", data: make([]byte, 5424)},
		{name: "truncated", data: encoded[:len(encoded)-1]},
		{name: "trailing", data: append(append([]byte{}, encoded...), 0x00)},
		{name: "wrong version", data: wrongVersion},
		{name: "wrong chain ID", data: wrongChainID},
		{name: "wrong chain ID length", data: wrongChainIDLength},
		{name: "zero public key", data: zeroPublicKey},
		{name: "zero signature", data: zeroSignature},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			receiver := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
			before := receiver

			if err := receiver.UnmarshalBinary(tc.data); err == nil {
				t.Fatal("UnmarshalBinary() error = nil, want an error")
			}

			if !reflect.DeepEqual(receiver, before) {
				t.Fatalf("the receiver changed: %+v, want %+v", receiver, before)
			}
		})
	}
}

func TestSignedTransactionEncodingIsNotACryptographicVerification(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	// The structure stays valid, the signature does not belong to the
	// sender.
	for i := range signed.Signature {
		signed.Signature[i] = 0x01
	}

	if err := signed.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	encoded, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	var decoded SignedTransaction
	if err := decoded.UnmarshalBinary(encoded); err != nil {
		t.Fatalf("UnmarshalBinary() error = %v", err)
	}

	if err := decoded.Verify(); err == nil {
		t.Fatal("Verify() accepted a signature that does not belong to the sender")
	}
}

// ---------------------------------------------------------------------------
// Transaction hash.
// ---------------------------------------------------------------------------

func TestSignedTransactionHashReturnsAStableDigest(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	hash, err := signed.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	if len(hash) != TransactionHashSize {
		t.Fatalf("the hash is %d bytes long, want %d bytes", len(hash), TransactionHashSize)
	}

	if hash == ([TransactionHashSize]byte{}) {
		t.Fatal("the hash is the zero hash")
	}

	again, err := signed.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	if again != hash {
		t.Fatalf("the second hash = %x, want %x", again, hash)
	}

	// The same canonical encoding gives the same hash.
	other := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	otherHash, err := other.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	if otherHash != hash {
		t.Fatalf("the hash of an equal signed transaction = %x, want %x", otherHash, hash)
	}

	// Another signed transaction gives another hash.
	different := signedTestTransaction(t, testPrivateKey(t, 2), domain.Transaction)

	differentHash, err := different.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	if differentHash == hash {
		t.Fatal("two different signed transactions share a hash")
	}
}

func TestSignedTransactionHashChangesWithTheFields(t *testing.T) {
	base := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	baseHash, err := base.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	otherKey := testPrivateKey(t, 2).PublicKey().Bytes()

	cases := []struct {
		name string
		edit func(signed *SignedTransaction)
	}{
		{
			name: "recipient",
			edit: func(signed *SignedTransaction) {
				signed.Transaction.Recipient = testAddress(0x44)
			},
		},
		{
			name: "nonce",
			edit: func(signed *SignedTransaction) {
				signed.Transaction.Nonce = 8
			},
		},
		{
			name: "amount",
			edit: func(signed *SignedTransaction) {
				signed.Transaction.Amount = 2000
			},
		},
		{
			name: "fee",
			edit: func(signed *SignedTransaction) {
				signed.Transaction.Fee = 11
			},
		},
		{
			name: "expiration",
			edit: func(signed *SignedTransaction) {
				signed.Transaction.ExpirationHeight = 501
			},
		},
		{
			name: "chain ID",
			edit: func(signed *SignedTransaction) {
				signed.Transaction.ChainID = "pqchain-testnet"
			},
		},
		{
			name: "public key",
			edit: func(signed *SignedTransaction) {
				copy(signed.PublicKey[:], otherKey)
			},
		},
		{
			name: "signature",
			edit: func(signed *SignedTransaction) {
				signed.Signature[0] ^= 0xff
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
			tc.edit(&signed)

			// The modified signed transaction stays well formed.
			if err := signed.Validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}

			hash, err := signed.Hash()
			if err != nil {
				t.Fatalf("Hash() error = %v", err)
			}

			if hash == baseHash {
				t.Fatalf("the hash did not change with the %s", tc.name)
			}
		})
	}
}

func TestSignedTransactionHashRejectsInvalidInput(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var signed *SignedTransaction

		hash, err := signed.Hash()
		if !errors.Is(err, ErrNilTransaction) {
			t.Fatalf("Hash() error = %v, want ErrNilTransaction", err)
		}

		if hash != ([TransactionHashSize]byte{}) {
			t.Fatalf("Hash() = %x, want the zero hash", hash)
		}
	})

	t.Run("invalid transaction", func(t *testing.T) {
		signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
		signed.Transaction.Amount = 0

		hash, err := signed.Hash()
		if !errors.Is(err, ErrInvalidAmount) {
			t.Fatalf("Hash() error = %v, want ErrInvalidAmount", err)
		}

		if hash != ([TransactionHashSize]byte{}) {
			t.Fatalf("Hash() = %x, want the zero hash", hash)
		}
	})

	t.Run("zero public key", func(t *testing.T) {
		signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
		signed.PublicKey = [PublicKeySize]byte{}

		hash, err := signed.Hash()
		if !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("Hash() error = %v, want ErrInvalidPublicKey", err)
		}

		if hash != ([TransactionHashSize]byte{}) {
			t.Fatalf("Hash() = %x, want the zero hash", hash)
		}
	})

	t.Run("zero signature", func(t *testing.T) {
		signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
		signed.Signature = [SignatureSize]byte{}

		hash, err := signed.Hash()
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Hash() error = %v, want ErrInvalidSignature", err)
		}

		if hash != ([TransactionHashSize]byte{}) {
			t.Fatalf("Hash() = %x, want the zero hash", hash)
		}
	})
}

func TestSignedTransactionHashDoesNotModifyTheObject(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	before := signed

	hash, err := signed.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	if !reflect.DeepEqual(signed, before) {
		t.Fatalf("the signed transaction changed: %+v, want %+v", signed, before)
	}

	if !reflect.DeepEqual(signed.PublicKey, before.PublicKey) {
		t.Fatal("the public key changed")
	}

	if !reflect.DeepEqual(signed.Signature, before.Signature) {
		t.Fatal("the signature changed")
	}

	for i := 0; i < 3; i++ {
		again, err := signed.Hash()
		if err != nil {
			t.Fatalf("Hash() error = %v", err)
		}

		if again != hash {
			t.Fatalf("the hash of the %d run = %x, want %x", i+1, again, hash)
		}
	}
}

func TestSignedTransactionHashUsesTheFixedVector(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	hash, err := signed.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	const want = "619a3892901ff26de033333bab641b0862647cf6724f15eaa635c02381b08382"

	if got := hex.EncodeToString(hash[:]); got != want {
		t.Fatalf("Hash() = %s, want %s", got, want)
	}

	// The hash is the SHA3-256 digest of the domain separation prefix and
	// the canonical encoding of the whole signed transaction.
	encoded, err := signed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	digest := sha3.Sum256(
		append([]byte("PQCHAIN-TX-HASH-V1\x00"), encoded...),
	)

	if hash != digest {
		t.Fatalf("the hash = %x, want %x", hash, digest)
	}

	// The prefix is the transaction hash prefix, not the signing prefix
	// and not the address prefix.
	prefix := []byte("PQCHAIN-TX-HASH-V1\x00")

	if len(prefix) != 19 {
		t.Fatalf("the prefix is %d bytes long, want 19 bytes", len(prefix))
	}

	if string(prefix[:18]) != "PQCHAIN-TX-HASH-V1" {
		t.Fatalf("the prefix = %q, want %q", prefix[:18], "PQCHAIN-TX-HASH-V1")
	}

	if prefix[18] != 0x00 {
		t.Fatalf("the last byte of the prefix is %02x, want 00", prefix[18])
	}

	if string(prefix) == string([]byte(signingPreimagePrefix)) {
		t.Fatal("the transaction hash prefix is the signing preimage prefix")
	}

	if string(prefix) == string([]byte(addressDerivationPrefix)) {
		t.Fatal("the transaction hash prefix is the address derivation prefix")
	}
}

func TestSignedTransactionHashIsNotAVerification(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	// The structure stays valid, the signature does not belong to the
	// sender.
	for i := range signed.Signature {
		signed.Signature[i] = 0x01
	}

	if err := signed.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	hash, err := signed.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	if hash == ([TransactionHashSize]byte{}) {
		t.Fatal("the hash is the zero hash")
	}

	if err := signed.Verify(); err == nil {
		t.Fatal("Verify() accepted a signature that does not belong to the sender")
	}
}

// testTransactionID returns a transaction identifier with a fixed byte
// pattern.
func testTransactionID(seed byte) TransactionID {
	var id TransactionID

	for i := range id {
		id[i] = seed + byte(i)
	}

	return id
}

func TestSignedTransactionIDMatchesTheHash(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	hash, err := signed.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if id != TransactionID(hash) {
		t.Fatalf("ID() = %x, want %x", id, hash)
	}
}

func TestSignedTransactionIDIsStable(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	first, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	second, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if first != second {
		t.Fatalf("ID() = %x and %x, want the same identifier", first, second)
	}

	other := signedTestTransaction(t, testPrivateKey(t, 2), domain.Transaction)

	third, err := other.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if first == third {
		t.Fatalf("ID() = %x for two different transactions", first)
	}
}

func TestSignedTransactionIDRejectsANilTransaction(t *testing.T) {
	var signed *SignedTransaction

	id, err := signed.ID()
	if err == nil {
		t.Fatal("ID() accepted a nil transaction")
	}

	if !errors.Is(err, ErrNilTransaction) {
		t.Fatalf("ID() error = %v, want %v", err, ErrNilTransaction)
	}

	if id != (TransactionID{}) {
		t.Fatalf("ID() = %x, want the zero identifier", id)
	}
}

func TestSignedTransactionIDDoesNotModifyTheTransaction(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	before := signed

	if _, err := signed.ID(); err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if !reflect.DeepEqual(signed, before) {
		t.Fatalf("ID() changed the transaction: %+v, want %+v", signed, before)
	}
}

func TestTransactionIDStringIsCanonical(t *testing.T) {
	id := testTransactionID(1)

	text := id.String()

	if len(text) != 2*TransactionHashSize {
		t.Fatalf("the text is %d characters long, want %d", len(text), 2*TransactionHashSize)
	}

	if strings.HasPrefix(text, "0x") {
		t.Fatalf("the text = %q, want no prefix", text)
	}

	if text != strings.ToLower(text) {
		t.Fatalf("the text = %q, want lowercase characters", text)
	}

	for i := 0; i < len(text); i++ {
		c := text[i]

		valid := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !valid {
			t.Fatalf("the text holds the invalid character %q", c)
		}
	}

	if want := hex.EncodeToString(id[:]); text != want {
		t.Fatalf("the text = %q, want %q", text, want)
	}
}

func TestTransactionIDStringOfTheZeroIdentifier(t *testing.T) {
	text := TransactionID{}.String()

	if len(text) != 2*TransactionHashSize {
		t.Fatalf("the text is %d characters long, want %d", len(text), 2*TransactionHashSize)
	}

	if want := strings.Repeat("0", 2*TransactionHashSize); text != want {
		t.Fatalf("the text = %q, want %q", text, want)
	}
}

func TestTransactionIDMarshalTextMatchesTheString(t *testing.T) {
	id := testTransactionID(3)

	text, err := id.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText() error = %v", err)
	}

	if string(text) != id.String() {
		t.Fatalf("MarshalText() = %q, want %q", text, id.String())
	}

	before := id.String()

	text[0] = 'z'

	if id.String() != before {
		t.Fatal("MarshalText() returned a slice that shares the identifier")
	}
}

func TestTransactionIDUnmarshalTextParsesALowercaseHexadecimalText(t *testing.T) {
	want := testTransactionID(5)

	var id TransactionID

	if err := id.UnmarshalText([]byte(want.String())); err != nil {
		t.Fatalf("UnmarshalText() error = %v", err)
	}

	if id != want {
		t.Fatalf("UnmarshalText() = %x, want %x", id, want)
	}
}

func TestTransactionIDUnmarshalTextRejectsInvalidLengths(t *testing.T) {
	full := testTransactionID(7).String()

	for _, length := range []int{0, 1, 63, 65, 128} {
		text := full

		if length <= len(text) {
			text = text[:length]
		} else {
			text = text + strings.Repeat("0", length-len(text))
		}

		id := testTransactionID(9)
		before := id

		err := id.UnmarshalText([]byte(text))
		if err == nil {
			t.Fatalf("UnmarshalText() accepted a text of %d bytes", length)
		}

		if !errors.Is(err, ErrInvalidTransactionID) {
			t.Fatalf("UnmarshalText() error = %v, want %v", err, ErrInvalidTransactionID)
		}

		if id != before {
			t.Fatalf("UnmarshalText() changed the receiver to %x, want %x", id, before)
		}
	}
}

func TestTransactionIDUnmarshalTextRejectsInvalidCharacters(t *testing.T) {
	full := testTransactionID(11).String()

	cases := map[string]string{
		"uppercase":   strings.ToUpper(full),
		"prefix":      "0x" + full[2:],
		"space":       full[:10] + " " + full[11:],
		"newline":     full[:10] + "\n" + full[11:],
		"tab":         full[:10] + "\t" + full[11:],
		"punctuation": full[:10] + "g" + full[11:],
		"dash":        full[:10] + "-" + full[11:],
	}

	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			id := testTransactionID(13)
			before := id

			err := id.UnmarshalText([]byte(text))
			if err == nil {
				t.Fatalf("UnmarshalText() accepted %q", text)
			}

			if !errors.Is(err, ErrInvalidTransactionID) {
				t.Fatalf("UnmarshalText() error = %v, want %v", err, ErrInvalidTransactionID)
			}

			if id != before {
				t.Fatalf("UnmarshalText() changed the receiver to %x, want %x", id, before)
			}
		})
	}
}

func TestTransactionIDUnmarshalTextRejectsANilReceiver(t *testing.T) {
	var id *TransactionID

	err := id.UnmarshalText([]byte(testTransactionID(15).String()))
	if err == nil {
		t.Fatal("UnmarshalText() accepted a nil receiver")
	}

	if !errors.Is(err, ErrNilTransactionID) {
		t.Fatalf("UnmarshalText() error = %v, want %v", err, ErrNilTransactionID)
	}
}

func TestTransactionIDIsComparableAndUsableAsAMapKey(t *testing.T) {
	first := testTransactionID(17)
	second := testTransactionID(18)

	if first == second {
		t.Fatal("two different identifiers compare equal")
	}

	if first != first {
		t.Fatal("an identifier does not compare equal to itself")
	}

	entries := map[TransactionID]string{
		first:  "first",
		second: "second",
	}

	if len(entries) != 2 {
		t.Fatalf("the map holds %d entries, want 2", len(entries))
	}

	var parsed TransactionID

	if err := parsed.UnmarshalText([]byte(second.String())); err != nil {
		t.Fatalf("UnmarshalText() error = %v", err)
	}

	value, ok := entries[parsed]
	if !ok {
		t.Fatalf("the map holds no entry for %x", parsed)
	}

	if value != "second" {
		t.Fatalf("the entry is %q, want %q", value, "second")
	}
}

func TestTransactionIDTextIsUniqueAndCanonical(t *testing.T) {
	ids := []TransactionID{
		testTransactionID(19),
		testTransactionID(20),
		testTransactionID(21),
		{},
	}

	seen := make(map[string]TransactionID, len(ids))

	for _, id := range ids {
		text := id.String()

		if len(text) != 2*TransactionHashSize {
			t.Fatalf("the text is %d characters long, want %d", len(text), 2*TransactionHashSize)
		}

		if previous, ok := seen[text]; ok {
			t.Fatalf("the text %q stands for %x and %x", text, previous, id)
		}

		seen[text] = id

		var parsed TransactionID

		if err := parsed.UnmarshalText([]byte(text)); err != nil {
			t.Fatalf("UnmarshalText() error = %v", err)
		}

		if parsed != id {
			t.Fatalf("the text %q stands for %x, want %x", text, parsed, id)
		}
	}
}

func TestSignedTransactionIDUsesTheFixedVector(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	const want = "619a3892901ff26de033333bab641b0862647cf6724f15eaa635c02381b08382"

	if got := id.String(); got != want {
		t.Fatalf("ID() = %s, want %s", got, want)
	}

	var parsed TransactionID

	if err := parsed.UnmarshalText([]byte(want)); err != nil {
		t.Fatalf("UnmarshalText() error = %v", err)
	}

	if parsed != id {
		t.Fatalf("UnmarshalText() = %x, want %x", parsed, id)
	}
}

func TestVerifyIDAcceptsTheMatchingIdentifier(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if err := signed.VerifyID(id); err != nil {
		t.Fatalf("VerifyID() error = %v, want nil", err)
	}
}

func TestVerifyIDAcceptsTheIdentifierOfTheTransaction(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	hash, err := signed.Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}

	if err := signed.VerifyID(TransactionID(hash)); err != nil {
		t.Fatalf("VerifyID() error = %v, want nil", err)
	}
}

func TestVerifyIDRejectsAnIdentifierOfAnotherTransaction(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)
	other := signedTestTransaction(t, testPrivateKey(t, 2), domain.Transaction)

	otherID, err := other.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	err = signed.VerifyID(otherID)
	if err == nil {
		t.Fatal("VerifyID() accepted the identifier of another transaction")
	}

	if !errors.Is(err, ErrTransactionIDMismatch) {
		t.Fatalf("VerifyID() error = %v, want %v", err, ErrTransactionIDMismatch)
	}

	if errors.Is(err, ErrNilTransaction) {
		t.Fatalf("VerifyID() error = %v, want no %v", err, ErrNilTransaction)
	}
}

func TestVerifyIDRejectsTheZeroIdentifier(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if id == (TransactionID{}) {
		t.Fatal("the identifier of the transaction is the zero identifier")
	}

	err = signed.VerifyID(TransactionID{})
	if err == nil {
		t.Fatal("VerifyID() accepted the zero identifier")
	}

	if !errors.Is(err, ErrTransactionIDMismatch) {
		t.Fatalf("VerifyID() error = %v, want %v", err, ErrTransactionIDMismatch)
	}
}

func TestVerifyIDRejectsANilTransaction(t *testing.T) {
	var signed *SignedTransaction

	err := signed.VerifyID(TransactionID{})
	if err == nil {
		t.Fatal("VerifyID() accepted a nil transaction")
	}

	if !errors.Is(err, ErrNilTransaction) {
		t.Fatalf("VerifyID() error = %v, want %v", err, ErrNilTransaction)
	}
}

func TestVerifyIDPreservesTheUnderlyingError(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SignedTransaction)
		target error
	}{
		{
			name: "amount",
			mutate: func(signed *SignedTransaction) {
				signed.Transaction.Amount = 0
			},
			target: ErrInvalidAmount,
		},
		{
			name: "expiration",
			mutate: func(signed *SignedTransaction) {
				signed.Transaction.ExpirationHeight = 0
			},
			target: ErrInvalidExpiration,
		},
		{
			name: "public key",
			mutate: func(signed *SignedTransaction) {
				for i := range signed.PublicKey {
					signed.PublicKey[i] = 0
				}
			},
			target: ErrInvalidPublicKey,
		},
		{
			name: "signature",
			mutate: func(signed *SignedTransaction) {
				for i := range signed.Signature {
					signed.Signature[i] = 0
				}
			},
			target: ErrInvalidSignature,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

			testCase.mutate(&signed)

			err := signed.VerifyID(testTransactionID(1))
			if err == nil {
				t.Fatal("VerifyID() accepted an invalid transaction")
			}

			if !errors.Is(err, testCase.target) {
				t.Fatalf("VerifyID() error = %v, want %v", err, testCase.target)
			}

			if errors.Is(err, ErrTransactionIDMismatch) {
				t.Fatalf("VerifyID() error = %v, want no %v", err, ErrTransactionIDMismatch)
			}
		})
	}
}

func TestVerifyIDRejectsTheIdentifierAfterAFieldChanged(t *testing.T) {
	cases := map[string]func(*SignedTransaction){
		"recipient": func(signed *SignedTransaction) {
			for i := range signed.Transaction.Recipient {
				signed.Transaction.Recipient[i] = 0x40 + byte(i)
			}
		},
		"nonce": func(signed *SignedTransaction) {
			signed.Transaction.Nonce = 9
		},
		"amount": func(signed *SignedTransaction) {
			signed.Transaction.Amount = 2000
		},
		"fee": func(signed *SignedTransaction) {
			signed.Transaction.Fee = 20
		},
		"expiration": func(signed *SignedTransaction) {
			signed.Transaction.ExpirationHeight = 600
		},
		"chain id": func(signed *SignedTransaction) {
			signed.Transaction.ChainID = "pqchain-testnet"
		},
		"public key": func(signed *SignedTransaction) {
			signed.PublicKey[0] = 0x00
		},
		"signature": func(signed *SignedTransaction) {
			signed.Signature[0] = 0x00
		},
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

			id, err := signed.ID()
			if err != nil {
				t.Fatalf("ID() error = %v", err)
			}

			mutate(&signed)

			if err := signed.Validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}

			err = signed.VerifyID(id)
			if err == nil {
				t.Fatal("VerifyID() accepted a stale identifier")
			}

			if !errors.Is(err, ErrTransactionIDMismatch) {
				t.Fatalf("VerifyID() error = %v, want %v", err, ErrTransactionIDMismatch)
			}
		})
	}
}

func TestVerifyIDDoesNotModifyTheTransaction(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	before := signed

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if err := signed.VerifyID(id); err != nil {
		t.Fatalf("VerifyID() error = %v, want nil", err)
	}

	if !reflect.DeepEqual(signed, before) {
		t.Fatalf("VerifyID() changed the transaction: %+v, want %+v", signed, before)
	}
}

func TestVerifyIDIsNotACryptographicVerification(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	// The structure stays valid, the signature does not belong to the
	// sender.
	for i := range signed.Signature {
		signed.Signature[i] = 0x01
	}

	if err := signed.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if err := signed.VerifyID(id); err != nil {
		t.Fatalf("VerifyID() error = %v, want nil", err)
	}

	if err := signed.Verify(); err == nil {
		t.Fatal("Verify() accepted a signature that does not belong to the sender")
	}
}

func TestVerifyIDReturnsTheSentinelOnMismatch(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	if err := signed.VerifyID(id); err != nil {
		t.Fatalf("VerifyID() error = %v, want nil", err)
	}

	wrong := testTransactionID(23)

	err = signed.VerifyID(wrong)
	if err == nil {
		t.Fatal("VerifyID() accepted a wrong identifier")
	}

	if !errors.Is(err, ErrTransactionIDMismatch) {
		t.Fatalf("VerifyID() error = %v, want %v", err, ErrTransactionIDMismatch)
	}

	if errors.Is(err, ErrNilTransaction) {
		t.Fatalf("VerifyID() error = %v, want no %v", err, ErrNilTransaction)
	}
}

func TestVerifyIDIsStable(t *testing.T) {
	signed := signedTestTransaction(t, testPrivateKey(t, 1), domain.Transaction)

	id, err := signed.ID()
	if err != nil {
		t.Fatalf("ID() error = %v", err)
	}

	for i := 0; i < 3; i++ {
		if err := signed.VerifyID(id); err != nil {
			t.Fatalf("VerifyID() error = %v, want nil", err)
		}
	}

	wrong := testTransactionID(29)

	for i := 0; i < 3; i++ {
		err := signed.VerifyID(wrong)
		if err == nil {
			t.Fatal("VerifyID() accepted a wrong identifier")
		}

		if !errors.Is(err, ErrTransactionIDMismatch) {
			t.Fatalf("VerifyID() error = %v, want %v", err, ErrTransactionIDMismatch)
		}
	}
}
