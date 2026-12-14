package state

// AccountState is the state of an account of the chain.
//
// The state holds the value of the account and the replay protection
// counter of the account.
//
// A zero balance is a valid state. A zero nonce is a valid state. Both
// values are unsigned integers, the package holds no floating point amount
// and no other amount type.
//
// The state is a plain value. Nothing in the package changes it. The nonce
// is never incremented implicitly, the caller of a snapshot decides when a
// new nonce is used.
type AccountState struct {
	// Balance is the value the account holds.
	Balance uint64

	// Nonce is the next transaction nonce expected by the account.
	//
	// A transaction is eligible for execution only when its nonce equals
	// this value. A newly created account starts with nonce zero.
	Nonce uint64
}
