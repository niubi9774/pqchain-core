// Package state defines the read only view of the state of the chain.
//
// The package holds the model of an account state and the interface of a
// state snapshot.
//
// A snapshot is an immutable view of the chain at one logical state
// version. The package holds no storage, it holds no database, and it holds
// no global state.
//
// The package defines no writer. A snapshot never changes the state of the
// chain.
package state

import "github.com/pqchain/pqchain/crypto/transaction"

// Snapshot is a read only view of the state of the chain.
//
// A snapshot stands for one logical state version. Every method of a
// snapshot returns the result of that version. The results of Account and
// of Height stay consistent for the whole life of the snapshot, they never
// mix two versions.
//
// The interface holds no write method. It never changes the state of the
// chain, and it never advances the height of the chain.
//
// An implementation may be read by several goroutines at the same time.
type Snapshot interface {
	// Account returns the state of the account of the given address.
	//
	// The second result reports whether the account exists. An account
	// that exists and holds a zero balance is reported with true, only a
	// missing account is reported with false.
	//
	// The third result reports a read error. An error means the state
	// could not be read, it never means that the account is missing. When
	// an error is returned, the state and the existence of the account
	// hold no meaning.
	Account(address transaction.Address) (AccountState, bool, error)

	// Height returns the block height of the snapshot.
	Height() uint64
}
