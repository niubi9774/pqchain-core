// Package transaction implements the PQChain transaction protocol V1 data
// model.
//
// The package defines the transaction structure, its signed form, and the
// structural validation of both.
//
// The package defines the canonical binary encoding of a transaction, the
// derivation of an address from an ML-DSA-65 public key, the signing
// preimage of a transaction, and the verification of a signed transaction.
//
// The package performs no consensus check. A transaction that passes the
// validation is well formed, it is neither a valid transaction of a live
// chain nor an executable one.
package transaction

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/mldsa"
)

const (
	// TxFormatVersion is the version of the transaction wire format.
	//
	// The identifier is the version of the format of an encoded
	// transaction. It is not the protocol version of the chain and it is
	// not the version of a hash algorithm.
	//
	// The constant holds no explicit type. A caller compares it with the
	// Version field of a transaction and it writes it as a byte of an
	// encoding.
	TxFormatVersion = 1

	// AddressSize is the size of an address in bytes.
	AddressSize = 32

	// PublicKeySize is the size of an ML-DSA-65 public key in bytes.
	PublicKeySize = mldsa.PublicKeySize

	// SignatureSize is the size of an ML-DSA-65 signature in bytes.
	SignatureSize = mldsa.SignatureSize

	// MaxChainIDSize is the maximum size of a chain identifier in bytes.
	MaxChainIDSize = 64

	// TransactionHashSize is the size of a transaction hash in bytes.
	TransactionHashSize = 32
)

const (
	// encodedHeaderSize is the size of the encoded version byte and of the
	// encoded chain identifier length byte.
	encodedHeaderSize = 2

	// encodedUint64Size is the size of an encoded unsigned integer.
	encodedUint64Size = 8

	// encodedFixedSize is the size of an encoded transaction without its
	// chain identifier.
	//
	// It holds the version byte, the chain identifier length byte, the two
	// addresses, and the four unsigned integers.
	encodedFixedSize = encodedHeaderSize + 2*AddressSize + 4*encodedUint64Size

	// minEncodedSize is the size of the shortest possible encoding.
	minEncodedSize = encodedFixedSize + 1

	// maxEncodedSize is the size of the longest possible encoding.
	maxEncodedSize = encodedFixedSize + MaxChainIDSize

	// signedEncodedFixedSize is the size of an encoded signed transaction
	// without the chain identifier of its transaction.
	signedEncodedFixedSize = encodedFixedSize + PublicKeySize + SignatureSize

	// minSignedEncodedSize is the size of the shortest possible encoding.
	minSignedEncodedSize = signedEncodedFixedSize + 1

	// maxSignedEncodedSize is the size of the longest possible encoding.
	maxSignedEncodedSize = signedEncodedFixedSize + MaxChainIDSize

	// addressDerivationPrefix separates the address derivation from every
	// other use of the hash function.
	addressDerivationPrefix = "PQCHAIN-ADDRESS-V1\x00"

	// signingPreimagePrefix separates the signing preimage from every other
	// use of the byte string.
	signingPreimagePrefix = "PQCHAIN-TX-SIGN-V1\x00"

	// transactionHashPrefix separates the transaction hash from every other
	// use of the hash function.
	transactionHashPrefix = "PQCHAIN-TX-HASH-V1\x00"
)

// Address is the address of a transaction party.
type Address [AddressSize]byte

// Transaction is an unsigned PQChain transaction.
type Transaction struct {
	// Version is the transaction format version of the transaction.
	//
	// The field holds the version of the wire format of an encoded
	// transaction. It is not the protocol version of the chain.
	Version uint8

	// ChainID identifies the chain the transaction belongs to.
	ChainID string

	// Sender is the address of the sender.
	Sender Address

	// Recipient is the address of the recipient.
	Recipient Address

	// Nonce is the replay protection counter of the sender.
	Nonce uint64

	// Amount is the transferred value.
	Amount uint64

	// Fee is the fee the sender pays.
	Fee uint64

	// ExpirationHeight is the last block height at which the
	// transaction may be included.
	ExpirationHeight uint64
}

// SignedTransaction is a transaction with the public key and the signature
// of its sender.
type SignedTransaction struct {
	// Transaction is the signed transaction.
	Transaction Transaction

	// PublicKey is the ML-DSA-65 public key of the sender.
	PublicKey [PublicKeySize]byte

	// Signature is the ML-DSA-65 signature of the sender.
	Signature [SignatureSize]byte
}

// TransactionID is the canonical identifier of a signed transaction.
//
// A transaction identifier is the hash of a signed transaction. It is a
// fixed size array, it holds no pointer and no slice, it compares directly
// and it may be used as a map key.
type TransactionID [TransactionHashSize]byte

// Validate checks the structural rules of a transaction.
//
// The protocol version must be the supported one and the chain identifier
// must be well formed. The sender and the recipient must not be the zero
// address, the amount must be greater than zero, and the expiration height
// must be greater than zero.
//
// The nonce and the fee have no invalid value in this protocol version.
//
// Validate performs no cryptographic check and no consensus check. It does
// not prove that the transaction is executable.
func (tx *Transaction) Validate() error {
	if tx == nil {
		return fmt.Errorf("%w: nil transaction", ErrNilTransaction)
	}

	if tx.Version != TxFormatVersion {
		return fmt.Errorf(
			"%w: got %d, want %d",
			ErrInvalidVersion,
			tx.Version,
			TxFormatVersion,
		)
	}

	if err := validateChainID(tx.ChainID); err != nil {
		return err
	}

	if isZeroAddress(tx.Sender) {
		return fmt.Errorf("%w: the sender address is zero", ErrInvalidAddress)
	}

	if isZeroAddress(tx.Recipient) {
		return fmt.Errorf("%w: the recipient address is zero", ErrInvalidAddress)
	}

	if tx.Amount == 0 {
		return fmt.Errorf("%w: the amount is zero", ErrInvalidAmount)
	}

	if tx.ExpirationHeight == 0 {
		return fmt.Errorf("%w: the expiration height is zero", ErrInvalidExpiration)
	}

	return nil
}

// Validate checks the structural rules of a signed transaction.
//
// The transaction itself must be valid, and neither the public key nor the
// signature may be the zero value.
//
// Validate performs no cryptographic signature verification. It does not
// prove that the signature belongs to the sender or that it is valid.
func (tx *SignedTransaction) Validate() error {
	if tx == nil {
		return fmt.Errorf("%w: nil signed transaction", ErrNilTransaction)
	}

	if err := tx.Transaction.Validate(); err != nil {
		return fmt.Errorf("signed transaction: %w", err)
	}

	if isZeroBytes(tx.PublicKey[:]) {
		return fmt.Errorf("%w: the public key is zero", ErrInvalidPublicKey)
	}

	if isZeroBytes(tx.Signature[:]) {
		return fmt.Errorf("%w: the signature is zero", ErrInvalidSignature)
	}

	return nil
}

// MarshalBinary encodes the transaction into its canonical binary form.
//
// The fields are encoded in a fixed order: the version byte, the length of
// the chain identifier, the chain identifier, the sender, the recipient, the
// nonce, the amount, the fee, and the expiration height. The four unsigned
// integers are encoded in big-endian byte order.
//
// The transaction is validated before it is encoded. The transaction is not
// modified and the returned slice is independent of it.
func (tx *Transaction) MarshalBinary() ([]byte, error) {
	if tx == nil {
		return nil, fmt.Errorf("%w: nil transaction", ErrNilTransaction)
	}

	if err := tx.Validate(); err != nil {
		return nil, err
	}

	chainID := []byte(tx.ChainID)

	encoded := make([]byte, encodedFixedSize+len(chainID))

	encoded[0] = tx.Version
	encoded[1] = byte(len(chainID))
	copy(encoded[encodedHeaderSize:], chainID)

	offset := encodedHeaderSize + len(chainID)
	copy(encoded[offset:], tx.Sender[:])
	offset += AddressSize
	copy(encoded[offset:], tx.Recipient[:])
	offset += AddressSize
	binary.BigEndian.PutUint64(encoded[offset:], tx.Nonce)
	offset += encodedUint64Size
	binary.BigEndian.PutUint64(encoded[offset:], tx.Amount)
	offset += encodedUint64Size
	binary.BigEndian.PutUint64(encoded[offset:], tx.Fee)
	offset += encodedUint64Size
	binary.BigEndian.PutUint64(encoded[offset:], tx.ExpirationHeight)

	return encoded, nil
}

// UnmarshalBinary decodes a transaction from its canonical binary form.
//
// The input must hold the whole encoding and nothing else. Its length must
// match the encoded chain identifier length, and the decoded transaction must
// be valid.
//
// The receiver is left untouched when the decoding fails. The decoded
// transaction is only assigned to the receiver after every check passed.
func (tx *Transaction) UnmarshalBinary(data []byte) error {
	if tx == nil {
		return fmt.Errorf("%w: nil transaction", ErrNilTransaction)
	}

	if len(data) < minEncodedSize || len(data) > maxEncodedSize {
		return fmt.Errorf(
			"%w: %w: the encoded length is %d bytes, want %d to %d bytes",
			ErrInvalidEncodingLength,
			ErrInvalidEncoding,
			len(data),
			minEncodedSize,
			maxEncodedSize,
		)
	}

	version, chainIDSize, err := decodeHeader(data)
	if err != nil {
		return err
	}

	if len(data) != encodedFixedSize+chainIDSize {
		return fmt.Errorf(
			"%w: %w: the encoded length is %d bytes, want %d bytes for a chain ID of %d bytes",
			ErrInvalidEncodingLength,
			ErrInvalidEncoding,
			len(data),
			encodedFixedSize+chainIDSize,
			chainIDSize,
		)
	}

	decoded := Transaction{Version: version}

	offset := encodedHeaderSize
	decoded.ChainID = string(data[offset : offset+chainIDSize])
	offset += chainIDSize
	copy(decoded.Sender[:], data[offset:offset+AddressSize])
	offset += AddressSize
	copy(decoded.Recipient[:], data[offset:offset+AddressSize])
	offset += AddressSize
	decoded.Nonce = binary.BigEndian.Uint64(data[offset : offset+encodedUint64Size])
	offset += encodedUint64Size
	decoded.Amount = binary.BigEndian.Uint64(data[offset : offset+encodedUint64Size])
	offset += encodedUint64Size
	decoded.Fee = binary.BigEndian.Uint64(data[offset : offset+encodedUint64Size])
	offset += encodedUint64Size
	decoded.ExpirationHeight = binary.BigEndian.Uint64(data[offset : offset+encodedUint64Size])

	if err := decoded.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidEncoding, err)
	}

	*tx = decoded

	return nil
}

// decodeHeader reads and checks the version byte and the chain identifier
// length byte of an encoded transaction.
//
// Every problem of the header is reported, so that a caller recognizes the
// version error and the length error of a malformed encoding at the same
// time.
func decodeHeader(data []byte) (uint8, int, error) {
	version := data[0]
	chainIDSize := int(data[1])

	var problems []error

	if version != TxFormatVersion {
		problems = append(problems, fmt.Errorf(
			"%w: the encoded version is %d, want %d",
			ErrInvalidVersion,
			version,
			TxFormatVersion,
		))
	}

	if chainIDSize < 1 || chainIDSize > MaxChainIDSize {
		problems = append(problems,
			fmt.Errorf(
				"%w: the encoded chain ID length is %d bytes, want 1 to %d bytes",
				ErrInvalidChainID,
				chainIDSize,
				MaxChainIDSize,
			),
			fmt.Errorf(
				"%w: the encoded chain ID length is %d bytes, want 1 to %d bytes",
				ErrInvalidEncodingLength,
				chainIDSize,
				MaxChainIDSize,
			),
		)
	}

	if len(problems) > 0 {
		return 0, 0, fmt.Errorf("%w: %w", ErrInvalidEncoding, errors.Join(problems...))
	}

	return version, chainIDSize, nil
}

// MarshalBinary encodes the signed transaction into its canonical binary
// form.
//
// The encoding is the canonical encoding of the transaction, followed by the
// public key of the sender, followed by the signature of the sender.
//
// The signed transaction is validated before it is encoded. The validation is
// a structural check only, it is no cryptographic verification of the
// signature.
//
// The signed transaction is not modified and the returned slice is
// independent of it.
func (tx *SignedTransaction) MarshalBinary() ([]byte, error) {
	if tx == nil {
		return nil, fmt.Errorf("%w: nil signed transaction", ErrNilTransaction)
	}

	if err := tx.Validate(); err != nil {
		return nil, fmt.Errorf("signed transaction: %w", err)
	}

	encoded, err := tx.Transaction.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("signed transaction: %w", err)
	}

	signed := make([]byte, 0, len(encoded)+PublicKeySize+SignatureSize)
	signed = append(signed, encoded...)
	signed = append(signed, tx.PublicKey[:]...)
	signed = append(signed, tx.Signature[:]...)

	return signed, nil
}

// UnmarshalBinary decodes a signed transaction from its canonical binary
// form.
//
// The input must hold the whole encoding and nothing else. Its length must
// match the encoded chain identifier of the transaction, the transaction must
// be valid, and the signed transaction must be well formed.
//
// The receiver is left untouched when the decoding fails. The decoded signed
// transaction is only assigned to the receiver after every check passed.
//
// The decoding is a structural check only, it is no cryptographic
// verification of the signature.
func (tx *SignedTransaction) UnmarshalBinary(data []byte) error {
	if tx == nil {
		return fmt.Errorf("%w: nil signed transaction", ErrNilTransaction)
	}

	if len(data) < minSignedEncodedSize || len(data) > maxSignedEncodedSize {
		return fmt.Errorf(
			"%w: %w: the encoded length is %d bytes, want %d to %d bytes",
			ErrInvalidEncodingLength,
			ErrInvalidEncoding,
			len(data),
			minSignedEncodedSize,
			maxSignedEncodedSize,
		)
	}

	chainIDSize := int(data[1])
	if chainIDSize < 1 || chainIDSize > MaxChainIDSize {
		return fmt.Errorf(
			"%w: %w: %w: the encoded chain ID length is %d bytes, want 1 to %d bytes",
			ErrInvalidEncoding,
			ErrInvalidEncodingLength,
			ErrInvalidChainID,
			chainIDSize,
			MaxChainIDSize,
		)
	}

	transactionLength := encodedFixedSize + chainIDSize
	if len(data) != transactionLength+PublicKeySize+SignatureSize {
		return fmt.Errorf(
			"%w: %w: the encoded length is %d bytes, want %d bytes",
			ErrInvalidEncodingLength,
			ErrInvalidEncoding,
			len(data),
			transactionLength+PublicKeySize+SignatureSize,
		)
	}

	var decoded Transaction
	if err := decoded.UnmarshalBinary(data[:transactionLength]); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidEncoding, err)
	}

	signed := SignedTransaction{Transaction: decoded}
	copy(
		signed.PublicKey[:],
		data[transactionLength:transactionLength+PublicKeySize],
	)
	copy(
		signed.Signature[:],
		data[transactionLength+PublicKeySize:],
	)

	if err := signed.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidEncoding, err)
	}

	*tx = signed

	return nil
}

// AddressFromPublicKey derives the PQChain address of an ML-DSA-65 public
// key.
//
// The address is the SHA3-256 digest of the domain separation prefix and
// the public key encoding. It is always 32 bytes long.
//
// The public key must be a valid ML-DSA-65 public key of PublicKeySize
// bytes. A public key that is not parsable is rejected with
// ErrInvalidPublicKey.
func AddressFromPublicKey(publicKey []byte) (Address, error) {
	_, address, err := parsePublicKey(publicKey)
	if err != nil {
		return Address{}, err
	}

	return address, nil
}

// SigningPreimage returns the byte string a transaction is signed over.
//
// The preimage is the domain separation prefix followed by the canonical
// binary encoding of the transaction. It holds neither the public key nor
// the signature of the sender.
//
// The transaction must be valid. The returned slice is independent of the
// transaction.
func (tx *Transaction) SigningPreimage() ([]byte, error) {
	if tx == nil {
		return nil, fmt.Errorf("%w: nil transaction", ErrNilTransaction)
	}

	encoded, err := tx.MarshalBinary()
	if err != nil {
		return nil, err
	}

	preimage := make([]byte, 0, len(signingPreimagePrefix)+len(encoded))
	preimage = append(preimage, signingPreimagePrefix...)
	preimage = append(preimage, encoded...)

	return preimage, nil
}

// Hash returns the hash of the signed transaction.
//
// The hash is the SHA3-256 digest of the domain separation prefix and the
// canonical binary encoding of the signed transaction. The encoding holds
// the transaction, the public key, and the signature.
//
// Hash computes a deterministic digest. It performs no cryptographic
// verification of the signature.
//
// The signed transaction is not modified.
func (tx *SignedTransaction) Hash() ([TransactionHashSize]byte, error) {
	if tx == nil {
		return [TransactionHashSize]byte{}, fmt.Errorf(
			"%w: nil signed transaction",
			ErrNilTransaction,
		)
	}

	encoded, err := tx.MarshalBinary()
	if err != nil {
		return [TransactionHashSize]byte{}, fmt.Errorf("signed transaction: %w", err)
	}

	return sha3.Sum256(
		append([]byte(transactionHashPrefix), encoded...),
	), nil
}

// ID returns the canonical identifier of the signed transaction.
//
// The identifier is the hash of the signed transaction. The method reuses
// Hash and never recomputes the digest on its own.
//
// ID computes a deterministic identifier. It performs no cryptographic
// verification of the signature.
//
// The signed transaction is not modified.
func (tx *SignedTransaction) ID() (TransactionID, error) {
	hash, err := tx.Hash()
	if err != nil {
		return TransactionID{}, fmt.Errorf("signed transaction: %w", err)
	}

	return TransactionID(hash), nil
}

// VerifyID checks that the signed transaction carries the expected
// transaction identifier.
//
// The expected identifier is compared to the identifier of the signed
// transaction. The method reuses ID and never recomputes the digest on its
// own.
//
// VerifyID checks the consistency of the identifier and of the transaction
// only. It performs no cryptographic verification of the ML-DSA signature.
// A signed transaction with a matching identifier may still hold an
// invalid signature.
//
// The signed transaction is not modified.
func (tx *SignedTransaction) VerifyID(expected TransactionID) error {
	if tx == nil {
		return fmt.Errorf("%w: nil signed transaction", ErrNilTransaction)
	}

	actual, err := tx.ID()
	if err != nil {
		return fmt.Errorf("signed transaction: %w", err)
	}

	if actual != expected {
		return fmt.Errorf(
			"%w: the transaction identifier is %s, want %s",
			ErrTransactionIDMismatch,
			actual,
			expected,
		)
	}

	return nil
}

// String returns the canonical text of the transaction identifier.
//
// The text is the lowercase hexadecimal encoding of the identifier. It is
// exactly 64 characters long and it holds no prefix.
func (id TransactionID) String() string {
	return hex.EncodeToString(id[:])
}

// MarshalText returns the canonical text of the transaction identifier.
//
// The returned slice is independent from the identifier.
func (id TransactionID) MarshalText() ([]byte, error) {
	return []byte(id.String()), nil
}

// UnmarshalText parses the canonical text of a transaction identifier.
//
// The text is exactly 64 characters long. It only holds the lowercase
// hexadecimal digits 0 to 9 and a to f. Uppercase digits, a prefix,
// whitespace, and any other character are rejected.
//
// The identifier is only updated once the whole text is parsed. A failure
// leaves the receiver unchanged.
func (id *TransactionID) UnmarshalText(text []byte) error {
	if id == nil {
		return fmt.Errorf("%w: nil transaction ID", ErrNilTransactionID)
	}

	if len(text) != 2*TransactionHashSize {
		return fmt.Errorf(
			"%w: the text is %d bytes long, want %d bytes",
			ErrInvalidTransactionID,
			len(text),
			2*TransactionHashSize,
		)
	}

	var decoded TransactionID

	for i := 0; i < len(text); i += 2 {
		high, ok := decodeLowerHexDigit(text[i])
		if !ok {
			return fmt.Errorf(
				"%w: the text holds the invalid character %q",
				ErrInvalidTransactionID,
				text[i],
			)
		}

		low, ok := decodeLowerHexDigit(text[i+1])
		if !ok {
			return fmt.Errorf(
				"%w: the text holds the invalid character %q",
				ErrInvalidTransactionID,
				text[i+1],
			)
		}

		decoded[i/2] = high<<4 | low
	}

	*id = decoded

	return nil
}

// Verify checks the signature of a signed transaction.
//
// The signed transaction must be well formed, the address derived from its
// public key must be the sender of the transaction, and the signature must
// verify over the signing preimage of the transaction in the transaction
// domain.
//
// Verify never accesses a private key and never unlocks anything.
func (tx *SignedTransaction) Verify() error {
	if tx == nil {
		return fmt.Errorf("%w: nil signed transaction", ErrNilTransaction)
	}

	if err := tx.Validate(); err != nil {
		return fmt.Errorf("signed transaction: %w", err)
	}

	publicKey, address, err := parsePublicKey(tx.PublicKey[:])
	if err != nil {
		return fmt.Errorf("signed transaction: %w", err)
	}

	if address != tx.Transaction.Sender {
		return fmt.Errorf(
			"%w: the address derived from the public key is not the sender",
			ErrPublicKeyAddressMismatch,
		)
	}

	preimage, err := tx.Transaction.SigningPreimage()
	if err != nil {
		return fmt.Errorf("signed transaction: %w", err)
	}

	if err := publicKey.Verify(
		preimage,
		tx.Signature[:],
		domain.Transaction,
	); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}

	return nil
}

// parsePublicKey parses an ML-DSA-65 public key and derives its address.
//
// The helper keeps the verification of a signed transaction free of a
// second parse of the public key.
func parsePublicKey(encoded []byte) (*mldsa.PublicKey, Address, error) {
	if len(encoded) != PublicKeySize {
		return nil, Address{}, fmt.Errorf(
			"%w: the public key is %d bytes long, want %d bytes",
			ErrInvalidPublicKey,
			len(encoded),
			PublicKeySize,
		)
	}

	if isZeroBytes(encoded) {
		return nil, Address{}, fmt.Errorf("%w: the public key is zero", ErrInvalidPublicKey)
	}

	publicKey, err := mldsa.NewPublicKey(encoded)
	if err != nil {
		return nil, Address{}, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}

	digest := sha3.Sum256(
		append([]byte(addressDerivationPrefix), publicKey.Bytes()...),
	)

	return publicKey, Address(digest), nil
}

// validateChainID checks the format of a chain identifier.
//
// A chain identifier is 1 to 64 bytes long. It only holds lowercase ASCII
// letters, digits, dots, underscores, and dashes. Its first character is a
// lowercase letter or a digit.
func validateChainID(chainID string) error {
	if len(chainID) == 0 {
		return fmt.Errorf("%w: the chain ID is empty", ErrInvalidChainID)
	}

	if len(chainID) > MaxChainIDSize {
		return fmt.Errorf(
			"%w: the chain ID is %d bytes long, at most %d are allowed",
			ErrInvalidChainID,
			len(chainID),
			MaxChainIDSize,
		)
	}

	for i := 0; i < len(chainID); i++ {
		if !isChainIDCharacter(chainID[i]) {
			return fmt.Errorf(
				"%w: the chain ID holds the invalid character %q",
				ErrInvalidChainID,
				chainID[i],
			)
		}
	}

	if !isChainIDFirstCharacter(chainID[0]) {
		return fmt.Errorf(
			"%w: the chain ID starts with the invalid character %q",
			ErrInvalidChainID,
			chainID[0],
		)
	}

	return nil
}

// isChainIDCharacter reports whether c may appear in a chain identifier.
func isChainIDCharacter(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z':
		return true
	case c >= '0' && c <= '9':
		return true
	case c == '.' || c == '_' || c == '-':
		return true
	default:
		return false
	}
}

// isChainIDFirstCharacter reports whether c may start a chain identifier.
func isChainIDFirstCharacter(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z':
		return true
	case c >= '0' && c <= '9':
		return true
	default:
		return false
	}
}

// isZeroAddress reports whether an address holds only zero bytes.
func isZeroAddress(address Address) bool {
	for _, b := range address {
		if b != 0 {
			return false
		}
	}

	return true
}

// isZeroBytes reports whether a byte slice holds only zero bytes.
func isZeroBytes(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}

	return true
}

// decodeLowerHexDigit decodes a lowercase hexadecimal digit.
//
// The helper rejects the uppercase digits on purpose. The canonical text of
// a transaction identifier is lowercase only.
func decodeLowerHexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}
