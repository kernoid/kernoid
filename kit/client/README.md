<!-- SPDX-License-Identifier: MIT -->
# kernoid-client

The Rust SDK of [kernoid](https://kernoid.dev): its protocols for clients, async on tokio.

- **JMAP** (RFC 8620) over HTTPS – the session, method calls with result references, uploads and downloads of any
  size with progress, push over EventSource; typed calls for mail (threads, sending through Drafts, the vacation
  response), files (versions, sharing, links, search), calendars (with scheduling), contacts, principals and
  notifications; the account's everyday settings (`account`).
- **End-to-end encryption** ([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md))
  on `kernoid-crypt`'s OpenPGP: unlocking the account's key, reading and sending encrypted mail, finding the keys of recipients,
  vaults – and vaults on spaces (`e2e::Vaults`) through `kernoid-spaces`.
- **Attachments** of events and tasks, and the photos of contacts (`attachments`).
- **Logging in** with an app password, or with OpenID Connect (`oidc`): PKCE, the built-in client of kernoid's apps,
  the scope `urn:kernoid:data`, renewing the access token with the refresh token, the device flow (RFC 8628).
- **Finding a server** of a domain through `_jmap._tcp` SRV records (`srv`).
- **iCalendar and vCard files** to and from JSCalendar and JSContact, through [`kernoid-pim`](../pim) (`transfer`).

It sends the credentials – HTTP Basic, or the access token – only to the origin it logged in to; plain HTTP only to this
machine unless asked for. TLS through rustls on AWS-LC with the system's trust store, the post-quantum key exchange
X25519MLKEM768 preferred.

```rust
let url = kernoid_client::session_url(None, "alice@example.org")?;
let client = kernoid_client::Client::connect(&url, "alice@example.org", &app_password, &Default::default()).await?;
let account = client.primary(kernoid_client::MAIL)?;
let mailboxes = kernoid_client::mail::mailboxes(&client, &account).await?;
```

## The system's key store (`keystore`)

With the feature `keystore`, `kernoid_client::keystore` is [kernoid-crypt](../crypt)'s key store: secrets by a service and an
account in the Keychain, the Credential Manager or the Secret Service. A program that needs only that takes
`kernoid-crypt` with `default-features = false` and the feature `keystore`.

## Calendars, tasks and contacts without a server (`collections`)

With the feature `collections`, `collections::{calendars, tasks, contacts}` do on end-to-end encrypted spaces what `calendars`, `tasks` and
`contacts` do on a server, with the same types and names ([KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md), 23): on
the spaces of the account's vaults (`e2e::Vaults::collections`), of a node among peers (`Collections::of_node`), or a program's own.
Save a form against what it was opened with (`Collections::open`, `update_opened`): what arrived meanwhile stays. An
event read with `raw_event` from one side is taken by `import` on the other. kernoid's apps do not show such collections yet.

```rust
let collections = vaults.collections();
let work = collections::calendars::calendars(&collections).await?.remove(0);
let id = collections::calendars::create(&collections, &work, &form, "alice@example.org").await?;
collections.sync(&work.account).await?;
```

## A folder among devices, without a server (`peer`)

With the feature `peer`, `sync::device::Device` keeps a folder in step with other devices directly, over a LAN or a VPN: end-to-end
encrypted, no account, no kernoid. It founds a space or takes an invitation, listens where it is told to, and runs until
it is stopped; other processes ask it for its status or an invitation (`sync::device::ask`). It is synchronous: run
it on a thread. The device's keys are sealed with one in the system's key store (with the feature `keystore`), in a file or under
a passphrase (`sync::keys`); old versions and what was deleted are cleared from it after a while (`sync::room`).
`kernoid-tui sync` is a program around it ([how](https://kernoid.dev/peer-sync/)). The protocol has not been
reviewed independently yet.

## A folder kept in step (`sync`)

With the feature `sync`, `sync::Folder` keeps a local folder in step with a file store
([KPR 0005](https://github.com/kernoid/kernoid/blob/main/kpr/0005-files.md)). Whatever shows the files – a folder, the
system's file manager through a native shell – decides nothing itself; what changed, what to transfer and what
conflicts is decided here.

```rust
let mut folder = kernoid_client::sync::Folder::open("/home/alice/kernoid", &store, &data_dir.join("files.db"))?;
let report = folder.sync(&client).await?;                                   // again after every push of `FileNode`
let report = folder.sync_with(&client, Some(&mut e2e)).await?;               // vaults too, with the account's key
let report = folder.sync_all(&client, Some(&mut e2e), Some(&vaults)).await?; // and vaults on spaces
if let Err(Error::Refused(why)) = folder.sync(&client).await {               // ask, then for the next round:
    folder.confirm(Confirm::FetchAgain);                                     // or Confirm::Deleted
}
```

- **Changes** from the store's journal (`FileNode/changes`); the whole store when there is no state yet or it is too
  old. The folder is scanned; size and modification time tell a change.
- **Conflicts:** a file changed on both sides keeps the server's version under its name and the local one as a copy
  beside it (`notes (conflict 2026-10-30 1412).txt`), which goes up in the next round – never merged, never lost.
  Contents are compared first: files that are the same on both sides, as after an interrupted round, make no copy. What
  is saved here while a round runs is looked at again right before anything takes its place.
- **Deletions** carry over – on the server into the store's trash –, but never take a change of the other side along.
  That is so in a folder shared with the account too, whose trash it does not see. Without the right to delete, or where an
  older server cannot do that, the server's file stays and the report says so (`Report::failed`); nothing is destroyed.
  What lies in a trash is never fetched, nor taken for moved or renamed there.
- **Links** in the folder are left out, and nothing is written through one.
- **The folder itself** is known by its id on the file system and by a mark in it (`.kernoid-folder`). Gone, another one
  or empty – a disk that is not mounted looks like that –, the round is refused (`Error::Refused`) and nothing is
  deleted; `Folder::confirm` says what it means: it was emptied, or it is to be filled again. In a copy or a backup
  known by its mark, what is missing is fetched again. A folder that cannot be read whole ends the round.
- **Moves** stay moves: a node moved on the server is moved here, a file moved here (its inode at another path, size
  and time unchanged) is moved on the server – it keeps its versions and shares and is not sent again. Not into or out
  of a vault, and not on Windows yet.
- **Transfers** go on after a break: a download from where it stopped (an HTTP range), a file over 8 MiB up in pieces
  joined on the server (`Blob/upload`, RFC 9404).
- **Vaults** with the account's key: names and contents decrypted here, encrypted before they go. While a vault's key
  is not at hand, the vault is left as it is on both sides.
- **Names** a file system cannot hold are left out (`Report::skipped`): on Windows its reserved names and characters,
  and where the file system takes two names for one – upper and lower case, composed and decomposed letters, found out
  in the folder itself – the second of them.
- **State** in SQLite (built in), outside the folder.

Limits: a file in a vault is encrypted and decrypted in memory as a whole. On Windows files have no ids here, so one
moved or renamed goes as a new file and a deletion.

MIT – see [LICENSE](LICENSE).
