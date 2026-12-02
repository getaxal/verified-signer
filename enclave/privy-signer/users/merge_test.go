package users

import (
	"testing"

	"github.com/getaxal/verified-signer/enclave/privy-signer/data"
)

// Privy may echo the user's whole account set on a create-wallet response rather than
// only the wallet just created. The merge has to keep every wallet a user holds -- they
// are selected by address at signing time, so a dropped wallet is an unsignable one --
// while not duplicating wallets already on the user.
func TestMergeLinkedAccounts(t *testing.T) {
	existing := data.LinkedAccount{
		WalletID: "w0", Type: "wallet", Address: "0xaaa1",
		ChainType: "ethereum", Delegated: true, WalletIndex: 0,
	}

	t.Run("keeps both wallets when a second is created", func(t *testing.T) {
		user := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{existing}}

		mergeLinkedAccounts(user, []*data.LinkedAccount{{
			WalletID: "w1", Type: "wallet", Address: "0xbbb2",
			ChainType: "ethereum", Delegated: true, WalletIndex: 1,
		}})

		if len(user.LinkedAccounts) != 2 {
			t.Fatalf("len(LinkedAccounts) = %d, want 2: %+v", len(user.LinkedAccounts), user.LinkedAccounts)
		}
		if user.GetEthDelegatedWalletByAddress("0xaaa1") == nil {
			t.Error("wallet 0 was dropped by the merge")
		}
		if user.GetEthDelegatedWalletByAddress("0xbbb2") == nil {
			t.Error("wallet 1 was not added by the merge")
		}
	})

	t.Run("does not duplicate a wallet the response echoes back", func(t *testing.T) {
		user := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{existing}}

		// The full account set, as Privy would return it after creating w1.
		mergeLinkedAccounts(user, []*data.LinkedAccount{
			{WalletID: "w0", Type: "wallet", Address: "0xaaa1", ChainType: "ethereum", Delegated: true, WalletIndex: 0},
			{WalletID: "w1", Type: "wallet", Address: "0xbbb2", ChainType: "ethereum", Delegated: true, WalletIndex: 1},
		})

		if len(user.LinkedAccounts) != 2 {
			t.Fatalf("len(LinkedAccounts) = %d, want 2: %+v", len(user.LinkedAccounts), user.LinkedAccounts)
		}
	})

	t.Run("keeps every eth wallet, not just the first delegated one", func(t *testing.T) {
		user := &data.PrivyUser{}

		mergeLinkedAccounts(user, []*data.LinkedAccount{
			{WalletID: "w0", Type: "wallet", Address: "0xaaa1", ChainType: "ethereum", Delegated: true},
			{WalletID: "w1", Type: "wallet", Address: "0xbbb2", ChainType: "ethereum", Delegated: true},
			{WalletID: "w2", Type: "wallet", Address: "0xccc3", ChainType: "ethereum", Delegated: true},
		})

		if len(user.LinkedAccounts) != 3 {
			t.Fatalf("len(LinkedAccounts) = %d, want 3: %+v", len(user.LinkedAccounts), user.LinkedAccounts)
		}
		for _, addr := range []string{"0xaaa1", "0xbbb2", "0xccc3"} {
			if user.GetEthDelegatedWalletByAddress(addr) == nil {
				t.Errorf("wallet %s was dropped by the merge", addr)
			}
		}
	})

	// Accounts with no wallet id: there is nothing to match them on but what they are.
	email := data.LinkedAccount{Type: "email", Address: "user@example.com", VerifiedAt: 100, LatestVerifiedAt: 100}
	phantom := data.LinkedAccount{
		Type: "wallet", Address: "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T", ChainType: "solana",
		WalletClientType: "phantom", ConnectorType: "solana_adapter",
	}
	passkey := data.LinkedAccount{Type: "passkey"}

	count := func(user *data.PrivyUser, want data.LinkedAccount) int {
		n := 0
		for _, acc := range user.LinkedAccounts {
			if acc.WalletID == "" && acc.Type == want.Type && acc.ChainType == want.ChainType && acc.Address == want.Address {
				n++
			}
		}
		return n
	}

	t.Run("does not duplicate an account without an id that the response echoes back", func(t *testing.T) {
		user := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{email, phantom, existing}}

		// The whole user, as Privy answers a create, with the wallet it just made.
		response := []*data.LinkedAccount{
			{Type: "email", Address: "user@example.com", VerifiedAt: 100, LatestVerifiedAt: 250},
			{Type: phantom.Type, Address: phantom.Address, ChainType: phantom.ChainType, WalletClientType: "phantom", ConnectorType: "solana_adapter"},
			{WalletID: "w0", Type: "wallet", Address: "0xaaa1", ChainType: "ethereum", Delegated: true},
			{WalletID: "w1", Type: "wallet", Address: "0xbbb2", ChainType: "ethereum", Delegated: true, WalletIndex: 1},
		}

		// Folding the same response in a second time must change nothing either.
		for pass := 1; pass <= 2; pass++ {
			mergeLinkedAccounts(user, response)

			if len(user.LinkedAccounts) != 4 {
				t.Fatalf("pass %d: len(LinkedAccounts) = %d, want 4: %+v", pass, len(user.LinkedAccounts), user.LinkedAccounts)
			}
			if got := count(user, email); got != 1 {
				t.Errorf("pass %d: email accounts = %d, want 1", pass, got)
			}
			if got := count(user, phantom); got != 1 {
				t.Errorf("pass %d: linked external wallets = %d, want 1", pass, got)
			}
		}
	})

	t.Run("adds an account without an id that the user does not hold yet", func(t *testing.T) {
		user := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{email, existing}}

		other := data.LinkedAccount{Type: "email", Address: "second@example.com"}
		mergeLinkedAccounts(user, []*data.LinkedAccount{&email, &other, &phantom})

		if len(user.LinkedAccounts) != 4 {
			t.Fatalf("len(LinkedAccounts) = %d, want 4: %+v", len(user.LinkedAccounts), user.LinkedAccounts)
		}
		if count(user, other) != 1 || count(user, phantom) != 1 {
			t.Errorf("an account the user did not hold was not added: %+v", user.LinkedAccounts)
		}
		if got := count(user, email); got != 1 {
			t.Errorf("email accounts = %d, want 1", got)
		}
	})

	// The response does not have to list accounts in the order the user holds them. An account
	// is matched on its own address, not on being the next one of its type.
	t.Run("tells accounts of one type apart by address", func(t *testing.T) {
		user := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{email, phantom}}

		otherEmail := data.LinkedAccount{Type: "email", Address: "second@example.com"}
		otherWallet := data.LinkedAccount{
			Type: "wallet", Address: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", ChainType: "solana",
			WalletClientType: "solflare", ConnectorType: "solana_adapter",
		}

		// The new accounts come first, ahead of the ones the user already holds.
		mergeLinkedAccounts(user, []*data.LinkedAccount{&otherWallet, &phantom, &otherEmail, &email})

		if len(user.LinkedAccounts) != 4 {
			t.Fatalf("len(LinkedAccounts) = %d, want 4: %+v", len(user.LinkedAccounts), user.LinkedAccounts)
		}
		for name, acc := range map[string]data.LinkedAccount{
			"held email": email, "new email": otherEmail, "held wallet": phantom, "new wallet": otherWallet,
		} {
			if got := count(user, acc); got != 1 {
				t.Errorf("%s is on the user %d times, want 1", name, got)
			}
		}
	})

	// An address belongs to a chain. The same text on another chain is another account.
	t.Run("tells one address on two chains apart", func(t *testing.T) {
		onSolana := data.LinkedAccount{Type: "wallet", Address: "shared-address", ChainType: "solana"}
		onEthereum := data.LinkedAccount{Type: "wallet", Address: "shared-address", ChainType: "ethereum"}

		user := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{onSolana}}

		mergeLinkedAccounts(user, []*data.LinkedAccount{&onEthereum, &onSolana})

		if len(user.LinkedAccounts) != 2 || count(user, onSolana) != 1 || count(user, onEthereum) != 1 {
			t.Errorf("want one account on each chain, got %+v", user.LinkedAccounts)
		}
	})

	// Several account types carry nothing this record decodes to tell two of them apart. Two
	// that look alike are still two: the merge adds as many as the user is short of, and does
	// not take the second for an echo of the first.
	t.Run("counts accounts that look alike instead of taking them for one", func(t *testing.T) {
		user := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{passkey}}

		mergeLinkedAccounts(user, []*data.LinkedAccount{&passkey, &passkey})
		if got := count(user, passkey); got != 2 {
			t.Fatalf("passkeys = %d, want 2 (one held, two in the response)", got)
		}

		mergeLinkedAccounts(user, []*data.LinkedAccount{&passkey, &passkey})
		if got := count(user, passkey); got != 2 {
			t.Errorf("passkeys = %d, want 2 after the same response again", got)
		}

		// Fewer in the response than on the user takes nothing away.
		mergeLinkedAccounts(user, []*data.LinkedAccount{&passkey})
		if got := count(user, passkey); got != 2 {
			t.Errorf("passkeys = %d, want 2: a merge never removes an account", got)
		}
	})

	t.Run("tolerates nil entries", func(t *testing.T) {
		user := &data.PrivyUser{LinkedAccounts: []data.LinkedAccount{existing}}
		mergeLinkedAccounts(user, []*data.LinkedAccount{nil})

		if len(user.LinkedAccounts) != 1 {
			t.Fatalf("len(LinkedAccounts) = %d, want 1", len(user.LinkedAccounts))
		}
	})
}

// A record handed out earlier must never change underneath whoever holds it. A merge returns
// a new record and leaves the one it started from exactly as it was, both where it refreshes
// a wallet and where it adds one.
func TestWithAccounts_LeavesTheRecordItStartsFromUnchanged(t *testing.T) {
	undelegated := data.LinkedAccount{WalletID: "w0", Type: "wallet", Address: "0xaaa1", ChainType: "ethereum"}

	// Room to spare, as a slice decoded from JSON often has. Appending to it in place would
	// write into storage the earlier record shares.
	accounts := make([]data.LinkedAccount, 1, 4)
	accounts[0] = undelegated

	before := &data.PrivyUser{PrivyID: "did:privy:u1", LinkedAccounts: accounts}

	after := withAccounts(before, []*data.LinkedAccount{
		{WalletID: "w0", Type: "wallet", Address: "0xaaa1", ChainType: "ethereum", Delegated: true},
		{WalletID: "w1", Type: "wallet", Address: "0xbbb2", ChainType: "ethereum", Delegated: true},
	})

	if len(after.LinkedAccounts) != 2 || !after.LinkedAccounts[0].Delegated {
		t.Fatalf("merged record = %+v, want w0 refreshed and w1 added", after.LinkedAccounts)
	}

	if len(before.LinkedAccounts) != 1 {
		t.Fatalf("the earlier record now has %d accounts, want 1", len(before.LinkedAccounts))
	}
	if before.LinkedAccounts[0] != undelegated {
		t.Errorf("the earlier record's wallet was changed in place: %+v", before.LinkedAccounts[0])
	}

	// Past the end of the earlier record, in the storage it would share with an in-place append.
	if spare := before.LinkedAccounts[:2][1]; spare != (data.LinkedAccount{}) {
		t.Errorf("the merge wrote %+v into storage the earlier record owns", spare)
	}
}
