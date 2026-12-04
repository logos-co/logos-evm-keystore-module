# logos-evm-keystore-module

A Logos `core` module (Rust, rust-first cdylib) that is the **keystore** for the
Logos multi-chain EVM wallet: scrypt-encrypted vaults, BIP39/BIP32 HD derivation,
and secp256k1 signing. It does **no networking**, and private keys never cross the
module boundary — only addresses, signed payloads, and (re-encrypted) keystore
JSON do.

Built on well-established crates: [`alloy`](https://github.com/alloy-rs/alloy)
(signing, tx encoding), [`eth-keystore`](https://crates.io/crates/eth-keystore)
(Web3 Secure Storage scrypt vaults), and `coins-bip39`/`coins-bip32` (HD wallets).

## Contract (`KeystoreModule`)

**Configuration:** `configure` names who holds the three roles —
`{ approvers?, custodians?, managers? }` → `{ ok, approvers, custodians, managers }`. Each role is a **set**, so
a terminal signer can approve alongside `evm_signer_ui` rather than by displacing it; write one
name or a list of them. It is **total**: a role the document does not name is held by
nobody, and an empty set admits no caller. Until it is called the built-in defaults stand
(`evm_signer_ui` approves; `evm_keystore_ui_backend`, the keys app's backend, mutates, and the app's
view is refused like any other caller; `signer_manager_module` asks for signatures), so a deployment
that configures nothing still works. A malformed document is refused whole and
leaves the roles in force untouched.

Configuration arrives by **method call**, never as a file in the module's persistence
directory: that directory belongs to the module instance, may be sandboxed away from every
other process, and does not exist until the module has written to it. `configure` is
**ungated for now** — any caller can name itself custodian — which is a deliberate,
temporary exposure rather than an oversight; see
[`docs/specs.md`](docs/specs.md#configureconfig_json-string---string).

**Accounts (Tier D — the custodian only):** `create_mnemonic`, `import_mnemonic`,
`create_unrelated_account`, `import_private_key`, `import_keystore_json`,
`export_keystore_json`, `change_password`, `change_wallet_password`, `opens_wallet`,
`set_label`, `set_group_label`, `delete_account`, `delete_bitcoin_account`, `remove_wallet`,
`restore_unlock_root`, `move_older_keystore`.

`create_unrelated_account` is the only way this crate **generates** a key from randomness,
and it requires an explicit `acknowledgeUnrecoverable`. It is not the only way to end up
with a key no recovery phrase restores — `import_private_key` and `import_keystore_json`
take caller-supplied material and carry no acknowledgement. Provenance keeps the three
apart (`random`, `imported-key`, `imported-json`) so a UI can say which it is. The
acknowledgement *generates* the key (`ack::Unrecoverable`), so a path that skipped it has
nothing to persist and does not compile. `new_account` is removed: it minted such a key
silently on a keystore that looked empty, and whether that was safe rested on a directory
scan being complete — which is not decidable by inspection.

**HD derivation (Tier D):** `derive_next_account`, `derive_account_at`,
`preview_addresses`, `preview_mnemonic`, `forget_derivation`, `remove_group`.

**Reads (ungated):** `list_accounts`, `has_address`, `get_labels`, `get_group_labels`,
`list_groups`, `list_derivation_keys`, `get_provenance`, `get_account_wallets`,
`caller_identity` — the last of which also reports the role names in force: approvers,
custodians and managers.

`get_account_wallets` is the canonical join of provenance and wallet names for account
pickers: `{ ok, wallets: { "<address>": { wallet, index? } } }`. Accounts of an unnamed
wallet are omitted rather than given an account's name as the wallet's.

A wallet is named like an account is: `set_wallet_name` names the wallet — every account
file of one seed — and `set_group_label` one account file, each empty unless the person gives
a name; an empty string clears. `get_group_labels` answers from the names alone — so a name
survives the record and the key it belonged to, which is the row a UI most needs to name.
Duplicates are storable on purpose; uniqueness is the reader's problem. A wallet unlocked in the
Signer app is named with no password, and its name is shared with the signer manager, so every
app shows the same one. Until it is named, and again once its name is cleared, a wallet goes by
one default (`walletDefaultName` in `list_groups`), which the signer manager has too. `change_wallet_password` puts all of a wallet's files under one password.

**A locked wallet lists nothing.** The records, accounts and names are kept one document per
seed, sealed under this module's key for that seed from the signer manager (`data_key(seed,
"index")`), which it gives once the person unlocks the wallet in the Signer app. Until then
none of the reads above shows that wallet (`list_groups` counts it as `lockedWallets`), and
vaults are named at random rather than by their address. A seed's unlock root stays readable
behind its password, in `seeds.json`, so the wallet can still be unlocked. Without a signer
manager everything stays readable, as before. See *The sealed index* in `docs/specs.md`.

**An older build's wallet is added again, not offered.** A wallet added before the keystore kept
an unlock root, or a key imported before seeds were sealed, was never enrolled with the signer
manager and can't be from what is here. It stays listed (`list_groups` names it in `addAgain`),
but `signer_accounts` leaves it out until `restore_unlock_root` records its root from the phrase,
or its check from the key's password, and enrols it.

**This build keeps its keystore in `keystore/v2/`.** Older builds wrote the module's `keystore/`
itself. What they left there is not read: `older_keystore` counts it (accounts, wallet keys, kept
phrases, device wallets, documents), and `move_older_keystore` moves it in when the keys app asks —
files renamed into `v2/`, the index joined to this one's by seed, so both keep their wallets.
Files no build of this keystore wrote stay where they are, and are listed as `left`.

**Setting a name proves custody; clearing one does not.** A label is what a reader shows
*in place of* an address, so writing one is a claim — naming an account needs that
account's vault password, and naming a wallet that has accounts needs the password of one
of them (the *group* password is refused there: it proves you can make accounts, not that
you own the ones the header speaks for). A wallet with no accounts but a key on disk is
named by that key's password instead: it has no account to hold, and the name will come to
stand over whatever the key mints. Only a wallet that **holds nothing** — the precondition
`remove_group` refuses on — names nothing and is free. Clearing needs no secret either: it
can only move the display back toward the raw address, and it is the one way to strip a
stale name off a vault whose password is lost.

`remove_group` removes a wallet's **record** and its **name**, and refuses while the
wallet still holds a derivation key or an account — so it is never a second way to delete
a key. It exists because `forget_derivation` removes the *key* and reports not-found when
there is none, which left a wallet that is not derivable and holds no accounts listed and
unremovable by anything. Five accounts therefore cost six calls to remove, and that is
correct: five of them are spendable keys. Re-parenting them to "origin not recorded"
instead would rewrite a true `derived` provenance to `unknown` to make a row disappear.

Every read of a keystore *sidecar* keeps three states apart: **absent** is "nothing
configured yet", **readable** is its contents, and **present-but-unreadable refuses** —
no vault lands with no record of where it came from. The keystore *directory* is the same
for its root, and everywhere below it a directory that cannot be read is **reported**
rather than refused: the scan describes what is on disk, it does not gate anything, so
one bad directory no longer makes the store unlistable, unsignable and unrepairable.

One authority decides where anything may be written and what everything found there
is (`rust-lib/src/layout.rs`): `Slot` is the only path builder — for scratch space as
much as for a vault, so a writer cannot dodge it by taking a path from the shared temp
directory — and the scan that classifies the directory is total over *entries* rather
than over files, so an unrecognised directory is as visible as an unrecognised file.
Nothing lands where a guard is not looking, and nothing is dropped in silence. Every
guard asks that same authority — signing, deleting and deriving resolve through the
scan rather than through `Path::exists`, which follows symlinks, so material can never
be live and usable while the wallet reports it absent. What the scan reports it can
also remove, by name: `settle` for what the layout explains and `remove_unexplained`
for what it does not — including a directory nobody may read, which is the shape that
used to wedge the store. Whether unexplained material could be a whole-wallet derivation
key is judged from its name, its bytes and whether it could be looked inside at all —
never from which directory holds it. That judgement is a **report**; nothing refuses on
it, which is why it no longer has to be complete to be correct. Every write goes
through the same shapes (`rust-lib/src/atomic.rs`) — a document is staged under a
random name and renamed, a vault is encrypted into a named staging directory and
renamed out of it, because
`eth_keystore::encrypt_key` writes straight to its destination and an in-place write
would truncate a live vault. The staging guard drops on every exit this process can
take; the scan covers the one it cannot.

**Bitcoin** (phase K0 of the Shared Keystore Plan): a derivation group can also be a Bitcoin
wallet, BIP84 native segwit or BIP86 taproot, whose vault keeps its account key and a random
database key. A `psbt` leg names the wallet's `group`; the keystore reads the PSBT itself,
refuses an input it would not sign, writes the lines the signer shows (each payment, change it
checked by derivation, the fee it computed) and signs with rust-bitcoin. See
[`docs/specs.md`](docs/specs.md#bitcoin-wallets-bip84-bip86) and `tools/regtest`.

**Signing** goes through the human-approval tiers — `request_approval` /
`approval_status` / `fetch_result` / `ack_result` / `cancel_approval` for any named
module, and `pending` / `acknowledge` / `approve` / `reject` for the configured
approver. No method signs on demand.

**A signer** (phase K1 of the Shared Keystore Plan): the keystore implements
[`logos.signer/1`](https://github.com/logos-co/logos-signer-interface), so the signer manager
lists its accounts beside each hardware wallet's and has it sign. `signer_info` and
`signer_accounts` describe it; `sign` / `sign_status` / `sign_result` / `cancel_sign` sign hashes
the manager prepared, with the account's password or inside an unlock; `unlock` / `lock` hold an
account's key in locked memory until a time or a count of requests runs out; `database_key`
releases a Bitcoin wallet's database key for an approved open.
`device_database_key` does the same for a Bitcoin wallet whose key is on a device: the keystore
keeps that wallet's database key in a vault of its own, made at its first open under a password
the person sets. `device_wallets` lists them, and `forget_device_wallet` (Tier D) forgets one. Those answer the configured
manager alone (Tier M). `import_bitcoin` makes a Bitcoin wallet from a phrase (Tier D), and keeps
the phrase in a vault of its own when the person asks (`keepPhrase`), as `import_mnemonic` now
does for an EVM wallet; either makes a wallet from a phrase kept earlier (`keptPhrase`).
`show_phrase` and `forget_phrase` (Tier D) and `list_phrases` (ungated, ids only) cover kept
phrases. The
approval flow above keeps working until its callers move to the manager.

Events: `accounts_changed`, `approval_offered`, `approval_settled`, and the signer interface's
`signer_accounts_changed`, sent with every `accounts_changed`. All structured
values cross the IPC boundary as JSON strings. `accounts_changed` fires after every
mutation that changes what a reader displays — a rename included — and its `count` is
advisory, because a rename does not move it.

See [`docs/specs.md`](docs/specs.md) for the full reference, including the BIP-32 /
BIP-44 derivation contract and what an `extkey` derivation group does and does not
reach.

## Build & test

```bash
# crypto core (no Logos runtime needed)
cd rust-lib && cargo test --no-default-features

# full module (Qt plugin) + .lgx package
nix build .#install   # -> result/modules/keystore_module/
nix build .#lgx
```

The crypto core is feature-gated away from the Logos glue so it stays
`cargo test`-able on its own; the builder compiles the glue via the default
`logos_module` feature. See the wallet plan for the full architecture.

### Recovery seed groups

`list_groups` includes a local `seedId` for wallets derived from the same BIP39 seed.
Ethereum, Bitcoin native SegWit and Bitcoin Taproot branches share this ID, including
branches on different networks. A different BIP39 passphrase creates a different seed group.
Each file also carries the seed's master `fingerprint`, the Wallet ID every app shows; an EVM
file that didn't record one takes another file's of the same seed.
The existing wallet IDs, derivation paths, keys, passwords and signer descriptors stay intact.

The metadata stores a random local ID and a salted check of a fixed derived public address;
it stores no recovery phrase or root private key. Saving an encrypted recovery phrase remains
optional. Older wallets have no seed ID until a subsequent import verifies their public
Ethereum address or full Bitcoin account xpub against the supplied seed. Short master
fingerprints and labels are never used as evidence of common origin.

`import_seed_wallet` (custodian only) takes `sourceGroup`, `family` (`evm`, `bitcoin`, or
`bitcoin_taproot`) and the corresponding import parameters. It requires either the phrase
or a saved phrase ID and its password, plus the original BIP39 passphrase if applicable.
It verifies that these belong to the source wallet before writing anything. An unsupported
backend cannot silently ignore this check because the UI uses a distinct API method.
Successful imports link matching legacy wallets; failed imports restore their prior metadata.

`list_groups` includes a public `preview` for Bitcoin groups: `address`, `path` (the first receive
path, ending in `/0/0`) and `firstReceiving: true`, or an `error` when the public record cannot
be used. It derives from the stored account xpub without opening any encrypted key file.
