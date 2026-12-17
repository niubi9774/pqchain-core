package merkle

import (
	stdmldsa "crypto/mldsa"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/pqchain/pqchain/crypto/domain"
	"github.com/pqchain/pqchain/crypto/hash"
	"github.com/pqchain/pqchain/crypto/mldsa"
	"github.com/pqchain/pqchain/crypto/transaction"
)

// katChainID is the chain identifier of the known answer transactions.
const katChainID = "pqchain-kat"

// katLeafHashes holds the known leaf hashes of the known answer
// transactions. The values were computed with OpenSSL and with the hashlib
// module of Python, independently of this package.
var katLeafHashes = []string{
	"9a0d82415ee2857265559aa234b95ac7f083c0d304272cf5c532ddc5f02c5115",
	"a9ff4e50e3e6ca15bd8a0cae61bfe4bce64d0c23a6142f61a3403cb91af074be",
	"46dcf0cffa406c7604e676eb8c8e71467f639df98bb8f8ce5c9681a9634b54d9",
	"a78ad34323132e905ed767c3f0a2a30f1074d463579efe94bc9402d05d1d9e64",
	"01ea740a93a708db434eeb1d4a097ef23ca70d9f92f7e681964dafc918c05f75",
	"f71db78bc4a558705b70a5aad6484712370f7a6a66850242205891be93d89a60",
	"0bcca3eefa1b74bb953a7f666ede5c596d5aed26a6269028a7244ab74aa2f70e",
}

// katRootHashes holds the known roots of the known answer transactions. The
// values were computed with OpenSSL and with the hashlib module of Python,
// independently of this package.
var katRootHashes = map[int]string{
	0: "d04421456ace3fc4af1436ad5c7609aad27471cfc2aca193901b80877b056fa5",
	1: "9a0d82415ee2857265559aa234b95ac7f083c0d304272cf5c532ddc5f02c5115",
	2: "3dde3aa4fa3f7422d47e6d76d9d9ab8a7a54c67de643ff3415268e946d491830",
	3: "c5f4f8e9878de465f5d622c0edfdf888bd9a6690ea226d0437ad11872de62ecc",
	5: "c253ee7ad3829a4d6ebc20424714f0110f90631bd8de6580c291911d0c4710b7",
	7: "e04d712fe1e2bdd6b1b95ce35cba9f72c9c4c75f1050c356ddae5d779ae8bc7a",
}

// katPromoteHash is the known hash of the promoted leaf of the tree with
// three known answer transactions.
const katPromoteHash = "aafd70bb813fd76bad366dd426b80c492d839a2ae458c24dce747d6a941c0fde"

// katTransaction returns the known answer transaction with the given index.
//
// The transaction carries fixed bytes for the public key and for the
// signature. The merkle tree commits to the encoding of a signed
// transaction, it does not verify the signature.
func katTransaction(index int) *transaction.SignedTransaction {
	var sender transaction.Address
	for i := range sender {
		sender[i] = byte(index + 1)
	}

	var recipient transaction.Address
	for i := range recipient {
		recipient[i] = byte(0xA0 + index)
	}

	signed := &transaction.SignedTransaction{
		Transaction: transaction.Transaction{
			Version:          transaction.TxFormatVersion,
			ChainID:          katChainID,
			Sender:           sender,
			Recipient:        recipient,
			Nonce:            uint64(index),
			Amount:           uint64(1000 + index),
			Fee:              uint64(10 + index),
			ExpirationHeight: uint64(500 + index),
		},
	}

	for i := range signed.PublicKey {
		signed.PublicKey[i] = byte(0x11 + index)
	}

	for i := range signed.Signature {
		signed.Signature[i] = byte(0x22 + index)
	}

	return signed
}

// katTransactions returns the first count known answer transactions.
func katTransactions(count int) []*transaction.SignedTransaction {
	txs := make([]*transaction.SignedTransaction, count)
	for i := range txs {
		txs[i] = katTransaction(i)
	}

	return txs
}

// decodeHash decodes a hex encoded hash.
func decodeHash(t *testing.T, value string) hash.Hash {
	t.Helper()

	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q) error = %v", value, err)
	}

	if len(decoded) != hash.HashSize {
		t.Fatalf(
			"the hash %q holds %d bytes, want %d",
			value,
			len(decoded),
			hash.HashSize,
		)
	}

	var result hash.Hash
	copy(result[:], decoded)

	return result
}

// signedTransaction returns a transaction with a real and deterministic
// signature.
func signedTransaction(t *testing.T, marker byte) *transaction.SignedTransaction {
	t.Helper()

	seed := make([]byte, stdmldsa.PrivateKeySize)
	for i := range seed {
		seed[i] = marker
	}
	defer clear(seed)

	key, err := mldsa.NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeed() error = %v", err)
	}

	publicKey := key.PublicKey()
	if publicKey == nil {
		t.Fatal("the public key is nil")
	}

	address, err := transaction.AddressFromPublicKey(publicKey.Bytes())
	if err != nil {
		t.Fatalf("AddressFromPublicKey() error = %v", err)
	}

	tx := transaction.Transaction{
		Version:          transaction.TxFormatVersion,
		ChainID:          katChainID,
		Sender:           address,
		Recipient:        katTransaction(0).Transaction.Recipient,
		Nonce:            uint64(marker),
		Amount:           1000,
		Fee:              10,
		ExpirationHeight: 500,
	}

	preimage, err := tx.SigningPreimage()
	if err != nil {
		t.Fatalf("SigningPreimage() error = %v", err)
	}

	signature, err := key.Sign(preimage, domain.Transaction)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}

	signed := &transaction.SignedTransaction{Transaction: tx}
	copy(signed.PublicKey[:], publicKey.Bytes())
	copy(signed.Signature[:], signature)

	return signed
}

func TestEmptyRootMatchesTheKnownAnswer(t *testing.T) {
	got := EmptyRoot()
	if want := decodeHash(t, katRootHashes[0]); got != want {
		t.Fatalf("EmptyRoot() = %x, want %x", got, want)
	}

	if got == (hash.Hash{}) {
		t.Fatal("EmptyRoot() is the zero hash")
	}
}

func TestLeafHashMatchesTheKnownAnswers(t *testing.T) {
	for index, expected := range katLeafHashes {
		tx := katTransaction(index)

		got, err := LeafHash(tx)
		if err != nil {
			t.Fatalf("LeafHash(%d) error = %v", index, err)
		}

		if want := decodeHash(t, expected); got != want {
			t.Fatalf("LeafHash(%d) = %x, want %x", index, got, want)
		}
	}
}

func TestRootMatchesTheKnownAnswers(t *testing.T) {
	for _, count := range []int{0, 1, 2, 3, 5, 7} {
		txs := katTransactions(count)

		got, err := Root(txs)
		if err != nil {
			t.Fatalf("Root(%d) error = %v", count, err)
		}

		if want := decodeHash(t, katRootHashes[count]); got != want {
			t.Fatalf("Root(%d) = %x, want %x", count, got, want)
		}
	}
}

func TestNodeAndPromoteHashesMatchTheKnownAnswers(t *testing.T) {
	leaf0 := decodeHash(t, katLeafHashes[0])
	leaf1 := decodeHash(t, katLeafHashes[1])
	leaf2 := decodeHash(t, katLeafHashes[2])

	if got, want := nodeHash(leaf0, leaf1), decodeHash(t, katRootHashes[2]); got != want {
		t.Fatalf("nodeHash() = %x, want %x", got, want)
	}

	if got, want := promoteHash(leaf2), decodeHash(t, katPromoteHash); got != want {
		t.Fatalf("promoteHash() = %x, want %x", got, want)
	}
}

func TestLeafHashUsesThePrefixOfTheHashPackage(t *testing.T) {
	tx := katTransaction(0)

	encoded, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}

	want := hash.Sum256(hash.MerkleLeafPrefix, encoded)

	got, err := LeafHash(tx)
	if err != nil {
		t.Fatalf("LeafHash() error = %v", err)
	}

	if got != want {
		t.Fatalf("LeafHash() = %x, want %x", got, want)
	}
}

func TestRootMatchesTheTreeOfTheHashPackage(t *testing.T) {
	txs := katTransactions(5)

	leaves := make([]hash.Hash, len(txs))
	for i, tx := range txs {
		encoded, err := tx.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary() error = %v", err)
		}

		leaves[i] = hash.Sum256(hash.MerkleLeafPrefix, encoded)
	}

	current := leaves
	for len(current) > 1 {
		next := make([]hash.Hash, 0, (len(current)+1)/2)

		for i := 0; i+1 < len(current); i += 2 {
			next = append(next, hash.Sum256(
				hash.MerkleNodePrefix,
				current[i][:],
				current[i+1][:],
			))
		}

		if len(current)%2 == 1 {
			next = append(next, hash.Sum256(
				hash.MerklePromotePrefix,
				current[len(current)-1][:],
			))
		}

		current = next
	}

	got, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	if got != current[0] {
		t.Fatalf("Root() = %x, want %x", got, current[0])
	}
}

func TestRootKeepsTheOrderOfTheTransactions(t *testing.T) {
	first, err := Root(katTransactions(3))
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	reversed, err := Root([]*transaction.SignedTransaction{
		katTransaction(2),
		katTransaction(1),
		katTransaction(0),
	})
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	if first == reversed {
		t.Fatal("the root does not depend on the order of the transactions")
	}

	swapped, err := Root([]*transaction.SignedTransaction{
		katTransaction(1),
		katTransaction(0),
	})
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	ordered, err := Root([]*transaction.SignedTransaction{
		katTransaction(0),
		katTransaction(1),
	})
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	if swapped == ordered {
		t.Fatal("the root does not depend on the order of the transactions")
	}
}

func TestRootKeepsDuplicateTransactions(t *testing.T) {
	duplicated := []*transaction.SignedTransaction{
		katTransaction(0),
		katTransaction(0),
	}

	root, err := Root(duplicated)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	single, err := Root(katTransactions(1))
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	if root == single {
		t.Fatal("the duplicate transaction is not counted twice")
	}

	distinct, err := Root(katTransactions(2))
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	if root == distinct {
		t.Fatal("the root of the duplicates matches the root of two different transactions")
	}

	proof, err := Prove(duplicated, 1)
	if err != nil {
		t.Fatalf("Prove() error = %v", err)
	}

	if proof.LeafCount != 2 {
		t.Fatalf("the proof holds %d transactions, want 2", proof.LeafCount)
	}
}

func TestLeafHashChangesWithTheFieldsOfTheTransaction(t *testing.T) {
	base, err := LeafHash(katTransaction(0))
	if err != nil {
		t.Fatalf("LeafHash() error = %v", err)
	}

	mutations := map[string]func(tx *transaction.SignedTransaction){
		"chain ID":          func(tx *transaction.SignedTransaction) { tx.Transaction.ChainID = "pqchain-other" },
		"sender":            func(tx *transaction.SignedTransaction) { tx.Transaction.Sender[0] ^= 0xFF },
		"recipient":         func(tx *transaction.SignedTransaction) { tx.Transaction.Recipient[0] ^= 0xFF },
		"nonce":             func(tx *transaction.SignedTransaction) { tx.Transaction.Nonce = 99 },
		"amount":            func(tx *transaction.SignedTransaction) { tx.Transaction.Amount = 2000 },
		"fee":               func(tx *transaction.SignedTransaction) { tx.Transaction.Fee = 99 },
		"expiration height": func(tx *transaction.SignedTransaction) { tx.Transaction.ExpirationHeight = 999 },
		"public key":        func(tx *transaction.SignedTransaction) { tx.PublicKey[0] ^= 0xFF },
		"signature":         func(tx *transaction.SignedTransaction) { tx.Signature[0] ^= 0xFF },
	}

	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := katTransaction(0)
			mutate(changed)

			leaf, err := LeafHash(changed)
			if err != nil {
				t.Fatalf("LeafHash() error = %v", err)
			}

			if leaf == base {
				t.Fatal("the leaf hash does not change")
			}
		})
	}
}

func TestRootFailsOnANilTransaction(t *testing.T) {
	txs := []*transaction.SignedTransaction{katTransaction(0), nil}

	root, err := Root(txs)
	if err == nil {
		t.Fatal("Root() error = nil")
	}

	if root != (hash.Hash{}) {
		t.Fatalf("Root() = %x, want the zero hash", root)
	}

	if !errors.Is(err, ErrInvalidTransaction) {
		t.Fatalf("Root() error = %v, want ErrInvalidTransaction", err)
	}

	if !errors.Is(err, transaction.ErrNilTransaction) {
		t.Fatalf("Root() error = %v, want transaction.ErrNilTransaction", err)
	}
}

func TestRootFailsOnAnInvalidTransaction(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(tx *transaction.SignedTransaction)
		wantErr error
	}{
		{
			name:    "the version is unknown",
			mutate:  func(tx *transaction.SignedTransaction) { tx.Transaction.Version = 2 },
			wantErr: transaction.ErrInvalidVersion,
		},
		{
			name:    "the chain ID is empty",
			mutate:  func(tx *transaction.SignedTransaction) { tx.Transaction.ChainID = "" },
			wantErr: transaction.ErrInvalidChainID,
		},
		{
			name:    "the sender is the zero address",
			mutate:  func(tx *transaction.SignedTransaction) { tx.Transaction.Sender = transaction.Address{} },
			wantErr: transaction.ErrInvalidAddress,
		},
		{
			name:    "the recipient is the zero address",
			mutate:  func(tx *transaction.SignedTransaction) { tx.Transaction.Recipient = transaction.Address{} },
			wantErr: transaction.ErrInvalidAddress,
		},
		{
			name:    "the amount is zero",
			mutate:  func(tx *transaction.SignedTransaction) { tx.Transaction.Amount = 0 },
			wantErr: transaction.ErrInvalidAmount,
		},
		{
			name:    "the expiration height is zero",
			mutate:  func(tx *transaction.SignedTransaction) { tx.Transaction.ExpirationHeight = 0 },
			wantErr: transaction.ErrInvalidExpiration,
		},
		{
			name: "the public key is zero",
			mutate: func(tx *transaction.SignedTransaction) {
				tx.PublicKey = [transaction.PublicKeySize]byte{}
			},
			wantErr: transaction.ErrInvalidPublicKey,
		},
		{
			name: "the signature is zero",
			mutate: func(tx *transaction.SignedTransaction) {
				tx.Signature = [transaction.SignatureSize]byte{}
			},
			wantErr: transaction.ErrInvalidSignature,
		},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			invalid := katTransaction(1)
			test.mutate(invalid)

			txs := []*transaction.SignedTransaction{katTransaction(0), invalid}

			root, err := Root(txs)
			if err == nil {
				t.Fatal("Root() error = nil")
			}

			if root != (hash.Hash{}) {
				t.Fatalf("Root() = %x, want the zero hash", root)
			}

			if !errors.Is(err, ErrInvalidTransaction) {
				t.Fatalf("Root() error = %v, want ErrInvalidTransaction", err)
			}

			if !errors.Is(err, test.wantErr) {
				t.Fatalf("Root() error = %v, want %v", err, test.wantErr)
			}
		})
	}
}

func TestRootDoesNotChangeTheTransactions(t *testing.T) {
	txs := katTransactions(3)

	before := make([]transaction.SignedTransaction, len(txs))
	for i, tx := range txs {
		before[i] = *tx
	}

	if _, err := Root(txs); err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	for i, tx := range txs {
		if *tx != before[i] {
			t.Fatalf("the transaction %d was changed", i)
		}
	}
}

func TestLeafHashDoesNotChangeTheTransaction(t *testing.T) {
	tx := katTransaction(0)
	before := *tx

	if _, err := LeafHash(tx); err != nil {
		t.Fatalf("LeafHash() error = %v", err)
	}

	if *tx != before {
		t.Fatal("the transaction was changed")
	}
}

func TestRootAcceptsRealSignedTransactions(t *testing.T) {
	txs := []*transaction.SignedTransaction{
		signedTransaction(t, 1),
		signedTransaction(t, 2),
	}

	root, err := Root(txs)
	if err != nil {
		t.Fatalf("Root() error = %v", err)
	}

	if root == (hash.Hash{}) {
		t.Fatal("Root() is the zero hash")
	}

	for i, tx := range txs {
		encoded, err := tx.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary() error = %v", err)
		}

		want := hash.Sum256(hash.MerkleLeafPrefix, encoded)

		got, err := LeafHash(tx)
		if err != nil {
			t.Fatalf("LeafHash(%d) error = %v", i, err)
		}

		if got != want {
			t.Fatalf("LeafHash(%d) = %x, want %x", i, got, want)
		}
	}
}
