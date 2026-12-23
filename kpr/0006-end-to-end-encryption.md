<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0006 – End-to-end and post-quantum encryption

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines what kernoid encrypts against later decryption by quantum computers (post-quantum TLS,
content at rest), and how mail, files, calendars and contacts can be encrypted end to end so that only their owners
can read them – not the operator and not the server. End-to-end encryption uses OpenPGP with its post-quantum
algorithms; keys are made and unlocked only by clients.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

## 1. Rule: always on or a setting

1. What adds security and disturbs no other system is always on and has no setting.
2. What could break the use with other software is a setting – of the account, the directory or the collection – and
   the tenant's policy may forbid or require it (section 8).

End-to-end encryption is a setting: clients without OpenPGP cannot read encrypted mail, events, contacts or files,
and the server can no longer search, preview or scan them. What only makes it work (keys, their directory, headers
announcing them) is always on.

| Always on | Setting |
|---|---|
| Post-quantum key exchange in TLS (2) | End-to-end encrypted mail of an account (5) |
| Content sealed with 256-bit keys (3) | The kind of an account's key: `pqc` or `compatible` (4.1) |
| Keys made only by clients; secret keys stored only as clients protected them (4.2) | Vaults (6) |
| Publishing the public keys of accounts that have them: WKD, Autocrypt (4.4) | Encrypted calendars and address books (7) |
| Encrypting mail to recipients whose keys are known, when sent from kernoid's apps (5.3) | Recovery through the tenant (8.2) |

## 2. Post-quantum key exchange in TLS

Every TLS connection kernoid makes or accepts – HTTPS, SMTP in and out, IMAP, POP3, LDAP, PostgreSQL, ACME, and those
of the operator and the terminal app – MUST prefer the hybrid group **X25519MLKEM768** over X25519. Peers without it
connect with X25519; it is a preference, not a requirement. A build that loses the preference fails its tests.

Signatures stay classic: certificates, DKIM, OpenID Connect tokens and SAML have no post-quantum algorithms their
counterparts accept. A recorded signature cannot be forged later, so this matters only once quantum computers exist.

## 3. Content at rest

Content is sealed as KPR 0001, 6 says. 256-bit symmetric keys keep about 128
bits of security against Grover's algorithm. End-to-end encrypted content (sections 5–7) is sealed this way as well.

## 4. Keys of accounts

### 4.1 OpenPGP

End-to-end encryption is OpenPGP (RFC 9580) with its post-quantum algorithms (RFC 9980). Server and clients use one
and the same OpenPGP implementation – the server for what it does itself (5.2, 4.4), the clients through the library
`kernoid-crypt` (its feature `openpgp`), compiled to WebAssembly for the web app and natively for other apps. Secret
keys of other algorithms (RSA, NIST curves, X448) are not accepted.

An account's key is of one of two kinds, chosen when it is made:

| Kind | Primary key | Encryption subkey | For |
|---|---|---|---|
| `pqc` (default) | v6, ML-DSA-65+Ed25519 | ML-KEM-768+X25519 | programs that implement RFC 9980 |
| `compatible` | v4, Ed25519 | X25519 (ECDH, Curve25519) | correspondents whose programs know only v4 keys |

Only `pqc` protects recorded mail against later decryption. An account may make a new key at any time; the old one is
**retired**: kept to decrypt, never used to encrypt.

### 4.2 Who holds the secret key

- Keys MUST be made by the client. The secret key never reaches the server unprotected; the server has no function
  that accepts one.
- The client stores **protected copies** of the secret key on the server, each the OpenPGP secret key protected as
  RFC 9580, 3.7 defines (Argon2 with AEAD), each under another passphrase, identified by a label:
  - `passkey:<credential id>` – the passphrase is the output of the passkey's PRF extension (WebAuthn Level 3) for a
    salt stored with the copy; logging in with that passkey unlocks the key.
  - `recovery` – a recovery code of 32 random characters, shown once by the client; the way back when every passkey is
    lost.
  - `device:<id>` – a passphrase the client keeps on the device.
  - `tenant` – section 8.2, only if the tenant's policy asks for it.
- A copy is data of the account, not an event. The event `account.openpgp_key_added` says that a key exists, with its
  fingerprint and kind.
- Without a copy it can unlock, an account can no longer read what was encrypted to it. The client MUST say so before
  it makes the key.

### 4.3 JMAP extension

The capability `https://kernoid.dev/jmap/openpgp` is offered in the caller's own account only. The account's settings
with its tenant's policy are the singleton `E2eSettings` (`/get`, `/set` of `mail`).

- `OpenPgpKey/get` – the account's own keys: public key, kind, fingerprint, created, retired, protected copies.
- `OpenPgpKey/set` – add a key with its copies (at least one; every address of the key MUST be the account's), retire
  one (`retired: true`), add or remove a copy (`copies/<label>`). Keys are never destroyed. The last copy of the key in
  use cannot be removed, nor the `tenant` copy while the tenant recovers keys.
- `OpenPgpKey/lookup` – public keys for a list of addresses: local accounts from the directory; others through their
  domain's Web Key Directory, asked over HTTPS (KPR 0024, 9). Public key servers
  are not used: they would learn whom an account writes to.

### 4.4 Publishing keys

- **Web Key Directory** (draft-koch-openpgp-webkey-service): kernoid answers `/.well-known/openpgpkey/…` for the
  addresses of accounts with a key – the direct method on the instance's own domains, the advanced method on
  `openpgpkey.<domain>` for the tenant's mail domains (the DNS check of KPR 0002 names the record). Unknown addresses
  and accounts without a key get the same `404`.
- **Autocrypt** (Autocrypt Level 1): mail sent through kernoid by an account with a key carries an `Autocrypt:` header
  with its public key, added by the queue before DKIM signs. Autocrypt Level 1 names only v4 Curve25519 keys; for
  `pqc` keys the header is not sent.

## 5. Mail

### 5.1 The setting

An account switches end-to-end encrypted mail on; the tenant's policy may forbid or require it (section 8). It needs
a key (section 4).

| | Off | On |
|---|---|---|
| Stored mail | sealed with the tenant's key | in addition encrypted to the account's key (5.2) |
| Search on the server | headers and text | addresses and dates; text only in the apps (5.4) |
| IMAP, POP3 | any client | clients with OpenPGP and the account's secret key |
| Sieve, spam filter, malware scan, invitations | unchanged | unchanged – they act on arrival, before 5.2 |

Switching it off encrypts no new mail; what is encrypted stays encrypted.

### 5.2 Encryption on arrival

With the setting on, delivery over SMTP (KPR 0002) encrypts each message to the account's current key **after**
Sieve, the spam filter and the malware scan and **before** it is stored:

- The message becomes PGP/MIME (RFC 3156): `multipart/encrypted` with the original message inside.
- **Header protection** (RFC 9788): the subject inside, `[...]` outside; addresses, date, `Message-ID`, `In-Reply-To`
  and `References` stay outside, as delivery, threads and sorting need them.
- The **summary** (subject, preview, whether it has attachments) is encrypted to the same key as a separate OpenPGP
  message, the JMAP property `kernoid:encryptedSummary`.
- Mail that arrives already encrypted (PGP/MIME or inline) is stored as it is.
- When the setting is switched on, a worker job encrypts mail already stored. An email's content never changes
  (RFC 8621, 4), so each is **replaced**: a new email with the same mailboxes, keywords and time of receipt, the old
  one destroyed in the same transaction (IMAP clients see an expunge and a new message). Drafts are left as written.
- Messages stored by clients (JMAP `Email/set`, `Email/import`, IMAP `APPEND`) are not encrypted: a client unaware of
  end-to-end encryption sends what it stored. kernoid's apps encrypt their own copies (5.3).

### 5.3 Sending

- kernoid's apps encrypt automatically when every recipient has a key (4.3), sign what they encrypt, and keep the
  copy in Sent and drafts encrypted to the sender's key. Mail to someone without a key goes unencrypted, and the app
  shows that.
- Mail from accounts with a key carries Autocrypt (4.4).

### 5.4 Reading

The apps decrypt in the client: the summary for lists, the message for reading (parsed with `kernoid-mime`, the same
parser as the server). Text search over encrypted mail happens in the app over what it decrypted.

**Whom an app names as the sender.** A message has a `From` outside, which SPF, DKIM and DMARC looked at, and one
inside the encryption, which nobody checked. The signature is checked against the keys of the address outside, so:

- The addresses are compared, without regard to ASCII case; display names are not. If both fields name the same
  addresses, or there is none inside, the sender is theirs.
- If they differ, the app MUST show the sender outside, MUST NOT show the one inside as the sender, and SHOULD warn that
  the message names another one.
- Each entry of a field needs an address of its own. A field with an entry that has none, or with an address twice,
  puts a name beside the sender's that nobody vouches for: inside, it counts as differing; outside, as not verified.
- "Signed by the sender" is said only of the sender shown, and only if that is a single address, one of whose keys made
  the signature. A message without a `From` outside is signed by nobody the app can name.

This is one function for every client, `kernoid_crypt::openpgp::mime::sender`.

## 6. Files: vaults

A **vault** is a directory whose content only its members can read. It is chosen when the directory is made and
cannot be switched later.

Every new vault is a space of the relay (section 10), kept end to end by the apps through streams (section 10); their
directory in the file store only names the space (`kernoid:space`), and `VaultKey/*` carries each member's recovery
code of the space, encrypted to the member account's OpenPGP key. The rest of this section defines **OpenPGP
vaults**. None is made any more: no app offers it, and `kernoid:newVault` without a `space` is refused
(`invalidProperties`). Those there are stay readable and writable, are shared as before, and can be moved onto a space
(section 10).

- A vault has its own OpenPGP key (kind `pqc`), made by the client. Its secret key is stored encrypted to the key of
  each account that may read the vault (`file_vault_keys`). Sharing a vault (KPR 0005) with an account means a
  member's app encrypts the vault key to that account's key; until one does, the grant has no effect. For a group,
  each member gets a copy, made by a member's app.
- **Content** is an OpenPGP message encrypted to the vault key, stored in parts like any content and sealed with the
  tenant's key as well. Versions are encrypted the same way.
- **Names** are encrypted: the node's `name` is an id the client chooses (`k-<uuid>`, unique among siblings), the real
  name an OpenPGP message in `kernoid:encryptedName` – also for the vault itself.
- A vault does not lie in another. Nothing is moved or copied into, out of or between vaults, except into the Trash
  and back. A copy within a vault keeps the encrypted name.
- The policy `required` (8.1) for vaults means nothing new may be stored outside one.
- JMAP: `kernoid:vault` (the vault a node lies in; its own id on the root), `kernoid:vaultKey` (the public key, on the
  root), `kernoid:encryptedName`; `VaultKey/get` (`ids`: the caller's wrapped key or null, and the accounts that have one) and
  `VaultKey/set` (`update` with `members/<account id>`: a wrapped key, or null). Giving a key to another account needs
  the right to share.
- WebDAV does not show vaults; content search and the malware scan do not see inside.

## 7. Encrypted calendars and address books

A calendar or address book can be made **encrypted** when it is made: its entries are OpenPGP messages encrypted to
the collection's key, which is shared like a vault's key.

- Entries are the apps' JSCalendar or JSContact JSON, encrypted and signed, stored apart from plain entries
  (`sealed_items`), counted against the quota, and reported through the store's state. Plain iCalendar and vCard are
  refused in such a collection, by every protocol. Only a new, empty collection that is not the default can become
  encrypted.
- JMAP: `kernoid:collectionKey` on `Calendar` and `AddressBook`; `kernoid:newEncrypted` (`publicKey`, `sealed`) on
  create; `SealedItem/get`, `SealedItem/set` (`collectionId`; `data`) – reading needs `read`, writing `write`;
  `CollectionKey/get`, `CollectionKey/set` (`members/<account id>`, for who administers the collection).
  The collection is one of the account named, checked in the same transaction as the change; any other is `notFound`.
  All members of one update are written or none, and the store's state moves, so that a new member hears of its key.
- **Sharing** (KPR 0004, 9 and 14): a member's app that administers the collection grants access and wraps the key for
  each account that has none, each member of a group too; an account without an OpenPGP key gets it when it is shared
  again. Whoever it is not shared with any more loses access, and the app removes their copy of the key. The
  collection's key stays the same, so a copy someone kept still opens entries they would get by other ways. **OPEN:** a
  new key once someone is taken out (7.1).
- CalDAV and CardDAV do not show such collections. The server cannot know when an event takes place: instances,
  free/busy and queries by time are computed by the apps, and no invitations are sent from such a calendar.

### 7.1 A new key once someone is taken out (proposal)

Proposed, not built; to be reviewed before it is. It uses the OpenPGP of section 4 and nothing else.

**Generations.** A collection's keys are numbered, the one it was made with is 0. Every entry and every wrapped key
names its generation; the newest is the current one. The server MUST take entries under the current generation only,
and refuse others (`keyChanged`).

**Who makes it.** The app of someone who administers the collection, right after it took someone out. An app of theirs
that finds a holder of a wrapped key without access – somebody left a group – offers it. The server cannot: it never
has a key.

1. **Access is revoked** and the wrapped keys of those taken out are deleted, as today.
2. **The new key begins.** In one change the app sends the new public key, its secret wrapped for each who has access
   and a key of their own, and the generation it takes to be the current one. The server refuses it (`stateMismatch`)
   if that is no longer so – two apps cannot both make one – and wrapped keys for anybody without access. From here on
   everybody writes under the new key; an app that is refused fetches it, seals its change anew and sends it again.
3. **Old entries are sealed anew**, in batches of at most `maxObjectsInSet`, each batch one transaction. An entry
   sealed anew is marked as such (`reseal`), and the server takes it only in place of an entry of an older generation.
   Whoever changed the entry meanwhile did it under the new key, so their change stands and the app passes over it.
   `ifInState` is not used here: it is of the whole account, and any other change would fail the batch. Ordinary
   changes keep using it, and MUST wait and try again while a batch is running.
4. **The end.** With the last entry of a generation, sealed anew or deleted, the server removes that generation's
   wrapped keys in the same transaction.

**After a break-off** the server still says which entries are of an older generation. Any app that may write and holds
both keys goes on from there; nothing has to be remembered on a device. Members keep the older wrapped keys until step
4 and read everything meanwhile. If someone else is taken out before the end, the next generation begins at once, and
all older entries go to it.

**What the server offers:**

| Where | What |
|---|---|
| `Calendar`, `TaskList`, `AddressBook` | `kernoid:collectionKey` is the current public key; `kernoid:keyGeneration` |
| `CollectionKey/get` | the caller's wrapped keys by generation; how many entries each older generation still has |
| `CollectionKey/set` | `next`: `after` (the generation it follows), `publicKey`, `members` |
| `SealedItem/get` | `generation`; only entries of older generations, if asked |
| `SealedItem/set` | `generation` on `create` and `update`; `reseal` on `update`, for which the quota is counted but does not refuse |

An app that does not know generations cannot write once there is a second one, and reads what is under the newest key.

**What it protects** is the future: whoever was taken out can read nothing written from step 2 on, wherever they get
it from, and, once step 4 is reached, nothing in a copy of the database made later. It does **not** protect what they
read or kept, backups made before, or the times and sizes the server sees.

**To be reviewed:**

- *Whose key it is.* A wrapped key is not signed today (section 6 likewise): a server that lies could hand members a
  key of its own making, and with keys that change nobody would wonder. A new key's wrapped copies SHOULD carry a
  statement signed with the maker's account key – collection, generation, fingerprints of the new key and the one
  before, those it is for –, which apps check before they write under it. Whether the maker may administer the
  collection, and which account key is theirs, they still know from the server.
- *Who wrote an entry.* Entries are signed. Sealed anew they SHOULD keep the author's signature: the signed message is
  taken out and encrypted with a new session key, never the old session key wrapped again, which who left may know.

## 8. The tenant's policy

### 8.1 Allowed, required, forbidden

For each setting – mail, vaults, encrypted calendars and address books – the tenant sets `allowed` (default),
`required` or `forbidden` (event `tenant.e2e_policy_set`). `required` for mail means accounts with mail must make a
key at their next login in the web app; until then mail arrives unencrypted. `forbidden` does not touch what is
already encrypted.

### 8.2 Recovery through the tenant

A tenant may require that its accounts' secret keys can be recovered by the tenant. The tenant has a **recovery key**
(made by an administrator's app; its secret key never on the server), and each account's app stores the protected
copy `tenant` – the secret key encrypted to the recovery key. An administrator restores an account's key with the
recovery key's secret in their own app; the copy is given only to who holds `accounts.manage` and every permission the
account holds. It is off by default; the web app tells each account when its tenant has it
on.

## 9. kernoid's apps

In kernoid's own apps end-to-end encryption needs no setting; the settings of this document exist for other
software (IMAP, CalDAV, CardDAV, WebDAV clients).

## 10. Vaults on spaces

kernoid's file stores (KPR 0005) are **managed**: the server reads the data. A **vault** is the end-to-end encrypted
form: a space shown as a folder of a file store. Vaults are implemented by `kernoid_spaces::vault` and
used by the SDK (`Vaults`), the web app (as WebAssembly), the apps, the terminal app and the file sync.

1. **Model.** The vault's root directory is the space stream. Every directory and file is a stream linked below its
   directory. A directory's events name what lies in it: `entry` (stream, name, directory or file, in the vault's trash
   or not) and `gone`; the space stream also carries the vault's name (`vault`). A file's events are its versions
   (`version`: the parts of its original, size, type, time). Contents are originals in parts of 16 MiB. Moving links
   the stream below its new directory and leaves the old one. Removing for good purges the streams where the device
   may (`purge`). Renaming the vault is an event of the space stream.
2. **The file store keeps only the vault's directory**, which names the space (JMAP property `kernoid:space`, column
   `file_nodes.space_id`). The directory holds nothing; its name is an id. The server MUST check that the space is one
   the creator founded at this relay. When the directory is destroyed, the worker removes the space
   (`relay_space_removals`). The JMAP session names the relay (capability `https://kernoid.dev/jmap/space-vaults`,
   `relayUrl`).
3. **Members are accounts.** Each member is a person of the space, named by the account's id. Creating and sharing a
   vault give the account a recovery code of its person (`Streams::add_person`), encrypted to the account's OpenPGP key
   and kept by the server (`VaultKey/set`, `file_vault_keys`). Every device of the account comes in with it
   (`Vaults::enter`, `Streams::recover`). Ending a membership removes the person and its code; what is written
   afterwards is out of its reach.
4. **Levels follow the grant.** The members follow whom the vault's directory is shared with and how far
   (`kernoid_spaces::vault::set_members`): read is a person without permissions; edit is `write`; edit and share is
   `write`, `members` and `purge`. A change of level means the person leaves and comes in again with a new code; its
   devices find themselves removed, forget the vault and come in again (`kernoid_spaces::vault::sync`).
5. **Groups.** Sharing with a group makes each of its members a member at the group's level (principals name a group's
   members in `kernoid:members`).
6. **Reconciling.** Grants changed elsewhere (administration API, another app) reach the members the next time a device
   that may add members opens the vault (`Vaults::reconcile`). A device that may only read is offered no action that
   changes the vault.
7. **OpenPGP vaults** (section 6) are no longer made: the server takes `kernoid:newVault` with a space alone. Existing
   ones stay readable and are copied into a new vault by a member's app (`Vaults::move_vault`: name, directories, files,
   members). The OpenPGP vault stays until whoever moved it removes it.
8. **In the browser** the same code runs as WebAssembly in a worker: SQLite in memory, saved whole to IndexedDB after
   each change; the relay is reached by synchronous requests (`kernoid_spaces::transport::Transport`). The page founds
   with its session cookie, which the relay accepts with the CSRF header and an `Origin` of the instance.
9. **Sealed at rest.** A device keeps its vaults' store – keys of streams and persons, names, what was read – sealed:
   in a file under XChaCha20-Poly1305 with a key from the system's key store (`kernoid_spaces::vault::sealed`), in the
   browser under AES-GCM with a non-extractable `CryptoKey`.
10. **File sync.** A vault's entries are paths of the synced folder, a file's version its blob; deleting moves the
    entry into the vault's trash.
11. **Among peers.** A vault can be a space without a server (KPR 0012, 16), and with it a folder on each device
    (`kernoid_spaces::vault::tree`, `kernoid_client::sync::space`). Every device comes to the same tree from the same
    events:
    - An entry named in several directories lies where it was named last. Directories moved into each other are untied:
      of the ring, the one with the lowest id goes to the top.
    - A `version` names the one it was made from (`base`) and the SHA-256 of the content (`hash`). The last version is the
      file's. The device that made one which the last one does not descend from keeps it as a copy beside the file.
    - An `entry` into the trash names the version seen (`seen`). If the file has one that does not descend from it, the
      file is not in the trash. A directory whose contents went there first (`emptied`) is not in the trash if something
      in it is not.
    - Files of one name in one directory: the oldest has the name, others are shown with a part of their id, the same
      content once. Directories of one name are shown as one.
    - Nothing is written through a symbolic link in the folder, and a folder that is gone, or empty and another one than
      before, deletes nothing.

    Each device clears old versions and the trash of its own copy after a time, under the rules of KPR 0012, 22.

    **OPEN:** clearing old versions of a vault behind a relay; permissions and links of files; a directory `emptied` in this way is still
    shown in the trash by `vault::list`, which looks at one directory only.
12. **System file managers.** Each file-manager integration is a device of its own: the app hands it a sealed store,
    the login kept for it and a sealed file of codes, into which it writes the code of each vault it enters. An item
    is identified as `s|<vault's directory>|<stream>`; a change in the vaults makes the integration read everything
    again (the anchor carries a digest).

## 11. Decisions

- OpenPGP is the only way of encrypting mail end to end; S/MIME is not offered.

## Security considerations

- Encryption on arrival (5.2) protects stored mail against later access – a stolen backup, a seized server, an
  operator who looks later. It does not protect against an operator who changes the server to copy mail as it
  arrives; only mail the sender encrypted does.
- The web app is delivered by the server it protects against; an operator could change its code. The strict
  Content-Security-Policy (KPR 0001) keeps third parties out; against the operator only apps not loaded from the
  server help.
- The post-quantum algorithms of the OpenPGP implementation (ML-KEM, ML-DSA) have had no external audit; they are part
  of kernoid's audit before 1.0. The ML-DSA implementation used signs in variable time; signing happens only in the
  user's own client, so nobody can time it on request. Secret keys of other algorithms are refused because their
  arithmetic in the implementation's dependencies is not constant-time.
- A member who leaves a vault keeps what they had; there is no new vault key.
- Whoever added a person to a vault knew its recovery code.
- Creating a vault requires a login by token or the web app's session; the relay accepts no app passwords.

## Open questions

- Which mail clients read RFC 9980 keys; Autocrypt for `pqc` keys.
- An encrypted reply does not join the thread of a plain original (its outer subject is `[...]`); an account too full
  for both copies is not encrypted until it has room.
- Whether the ML-DSA implementation signs in constant time.
- Apple's File Provider reads the integration's files only from an app group's container, which needs a signing team.

## References

- RFC 2119, RFC 8174 – key words
- RFC 3156 – MIME Security with OpenPGP
- RFC 8620, RFC 8621 – JMAP, JMAP Mail
- RFC 9580 – OpenPGP
- RFC 9788 – Header Protection for Cryptographically Protected Email
- RFC 9980 – Post-Quantum Cryptography in OpenPGP
- draft-koch-openpgp-webkey-service – OpenPGP Web Key Directory
- Autocrypt Level 1 (https://autocrypt.org/level1.html)
- W3C Web Authentication Level 3 (PRF extension)
- draft-irtf-cfrg-xchacha – XChaCha20-Poly1305
- KPR 0001, KPR 0002, KPR 0005, KPR 0012
