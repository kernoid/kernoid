---
title: Terminal app
nav_order: 5.95
permalink: /tui/
---

# Terminal app

`kernoid-tui` is kernoid's app for the terminal: mail, files, calendars, contacts and tasks, by keyboard. Like the
[web app]({{ '/app/' | relative_url }}) it talks to kernoid only through JMAP – it shares no code with the server and
works against any kernoid installation. It is under the AGPL-3.0-or-later like the server, and built on kernoid's
Rust SDK (`kernoid-client`, MIT), which other apps can use as well.

Everything works with the keyboard, and with the mouse: a click chooses a tab or a row – a second click on it opens
it, as Enter does –, the wheel moves through a list or scrolls a message. While the app has the mouse, Shift and drag
selects text in most terminals (to copy a link's address).

| Part | What it does |
|---|---|
| Mail | the mailboxes of the account and of shared mailboxes it may use; conversations (threads) – or single emails, `t` switches – with full-text search; reading a whole conversation (HTML emails as plain text – nothing is loaded or run), attachments saved to disk, writing, replying, replying to all and forwarding (with the attachments) in your editor, attaching files, keeping drafts, flagging, marking read or unread, moving, deleting (to the trash; in the trash for good); the vacation response, written in your editor like a message; end-to-end encrypted mail read and sent ([below](#end-to-end-encrypted-mail)); new mail appears by itself |
| Files | the account's own files, the tenant's drives and what others share; folders, search by name and content (the hits with where they are), downloads and uploads of any size with progress (a file of the same name gets the upload as new content, the old one stays as a version), a file's versions – saving an earlier one, or restoring it –, details, sharing folders with people and groups (read, edit, or edit and share – as in the web app), links for people without an account (to view – and, for a folder, to add files, or only to add them: a drop box –, with an expiry and a password; the address shown once), new folders, renaming, copying and moving – within a store, or to another (own files, drives, what others share) –, deleting (to the trash of the store, also where it does not show); vaults on spaces ([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md), 10) opened with your key unlocked – their folders, files saved decrypted, uploads, new folders, renaming, deleting into the vault's trash; the vault is kept in `$XDG_STATE_HOME/kernoid` (or `~/.local/state/kernoid`), sealed with a key in the system's key store (the Keychain on macOS, the Credential Manager on Windows, elsewhere the Secret Service over D-Bus – GNOME Keyring, KeePassXC and others; the key under the service `kernoid-tui vaults`, with the server and the account's address as its name); a store of a version before is taken over, and one that its key does not open is set aside as `….aside-…`, never deleted). Making a vault and sharing one is for the web app and the apps |
| Calendar | the account's calendars and those shared with it, two weeks at a time; repeating events as their instances, all-day events, place, participants with their answers, description; making, changing and deleting events – participants are invited by email; one event of a series on its own, or the whole series –, answering invitations (accept, maybe, decline); events the organizer called off are shown cancelled; an event saved as an `.ics` file, the events of one imported; end-to-end encrypted calendars |
| Contacts | the cards of the account's address books with search; name, organisations, addresses and phone numbers – as many as a card has, with labels such as `(work)` or `(mobile)` –, notes; making, changing and deleting contacts; writing an email to a contact; the contacts listed saved as a `.vcf` file, the contacts of one imported; end-to-end encrypted address books |
| Tasks | what is overdue and due today over all lists, and each list, one's own and shared ones, end-to-end encrypted lists among them; adding a task in one line, or in your editor with notes, due date, priority, reminder, repetition and privacy; ticking off and reopening, subtasks, moving to another list, one task of a series on its own or the whole series; making, renaming and deleting lists; reminders while the app is open – where the server offers tasks |

Notices of kernoid and its programs ([Notifications]({{ '/notifications/' | relative_url }})) come while the app is
open: on top stands how many are unread, `!` lists them.

Not yet (`OPEN`): finding the server through DNS on Windows (there is no
`/etc/resolv.conf`; give `--server`).

To keep a folder in step among your own machines without any kernoid server, see
[Folders without a server]({{ '/peer-sync/' | relative_url }}) (`kernoid-tui sync`; `kernoid-tui sync --help` lists its commands).

To log in without an app password, see [As a device](#as-a-device-without-a-password).

## Building

It lives in `tui/` – a Cargo workspace of its own, apart from the server's, with its own `Cargo.lock`; the SDK it
uses in `kit/client/`, the end-to-end library in `kit/crypt/` (feature `openpgp`). Rust from
`rust-toolchain.toml`; no OpenSSL (TLS through rustls, certificates checked by the operating system's verifier).

```sh
cd tui
cargo build --release --locked
./target/release/kernoid-tui --help
```

## Logging in

The app logs in like a mail program: with the account's address and an **app password**, made in the account settings
(`POST /v1/account/app-passwords`) or by the operator (`kernoid account app-password add <account> <name>`). The
account's own password works too, but only for an account that needs no second factor.

```sh
kernoid-tui --address alice@firma.example --server https://login.firma.example
```

- **Server:** `--server` (or `KERNOID_SERVER`) names the instance – the host that serves `/.well-known/jmap`. Without
  it, the app tries the domain of the address (`https://firma.example/.well-known/jmap`), and when that serves no
  JMAP, the servers the domain's SRV records name (`_jmap._tcp.firma.example`, RFC 8620, 2.2), asked of the name
  servers in `/etc/resolv.conf`. DNS can be forged, so a server outside the domain is asked about on the terminal before
  the password goes there – once: a yes is kept in `$XDG_STATE_HOME/kernoid/servers` (or
  `~/.local/state/kernoid/servers`); without a terminal, name it with `--server`. If the domain answers without a valid
  certificate, no other server is tried. An operator publishes, for instance,
  `_jmap._tcp.firma.example. 3600 IN SRV 0 1 443 login.firma.example.` The app sends the password only to the host it
  logs in to: links in the session that name another host are followed on that host.
- **Password:** never as an argument. In this order: the environment variable `KERNOID_PASSWORD`, the output of
  `--password-command` (its first line), or asked for on the terminal. A command reaches the system keychain or a
  password manager:

  ```sh
  # macOS keychain: store once, then let the app read it
  security add-generic-password -s kernoid -a alice@firma.example -w
  kernoid-tui -a alice@firma.example --password-command 'security find-generic-password -s kernoid -a alice@firma.example -w'
  # Linux (libsecret): secret-tool store --label kernoid service kernoid account alice@firma.example
  kernoid-tui -a alice@firma.example --password-command 'secret-tool lookup service kernoid account alice@firma.example'
  # pass
  kernoid-tui -a alice@firma.example --password-command 'pass show kernoid/alice'
  ```

- **Recovery code:** end-to-end encrypted mail, calendars, contacts and tasks need the account's key, unlocked with its recovery code – from the
  environment variable `KERNOID_RECOVERY_CODE`, or asked for in the app, never as an argument
  ([below](#end-to-end-encrypted-mail)).
- **HTTPS only:** plain HTTP is allowed to this machine (`localhost`, `*.localhost`, loopback addresses) – for trying
  kernoid out – and elsewhere only with `--allow-http`, as the password would travel readable.
- `--check` logs in, lists the accounts of the session and quits – to check the settings.

### As a device, without a password

`--device` (or `device = true` in the settings file) logs in without an app password, as a device (RFC 8628): the app
shows a code and a page of the server, `https://login.firma.example/login/device`; open it on any device – the phone
will do –, log in there with a passkey, the password and a second factor, as the account needs, enter the code and
allow the login. The app then logs in with kernoid's own client of the apps, like the desktop and mobile apps.

```sh
kernoid-tui --device --server https://login.firma.example
```

The login is kept in the system's key store (the service `kernoid-tui-login`, the server as the account) – its
refresh token, renewed while the app runs –, so the next start needs no code. It ends when the session ends on the
account page, after 30 days unused, or with `--forget-login`, which logs in anew.

### Settings file

`~/.config/kernoid/tui.toml` (or `$XDG_CONFIG_HOME/kernoid/tui.toml`, or the file `KERNOID_TUI_CONFIG` or `--config`
names) saves typing; the command line wins over it.

```toml
address = "alice@firma.example"
server = "https://login.firma.example"
password_command = "security find-generic-password -s kernoid -a alice@firma.example -w"
downloads = "/Users/alice/Downloads/kernoid"   # default: the download directory (XDG_DOWNLOAD_DIR on Linux)
# allow_http = false
# device = false                               # true: log in as a device, without a password
```

## Keys

`?` shows them in the app.

| Where | Keys |
|---|---|
| Everywhere | `1`–`5` or `Tab`: Mail, Files, Calendar, Contacts, Tasks · `!` notices (`Enter` read/unread, `a` archive, `x` remove) · `g` or `F5`: load again (in Files also the session: stores shared since) · `?` help · `q` or `Ctrl-C` quit |
| Lists | `j`/`k` or arrows · `Enter` or `l` open · `h` or `←` back · `PgUp`/`PgDn` |
| Mail | `c` write · `/` search (`Esc` clears) · `r` reply · `R` reply to all · `f` forward · `m` move · `d` delete · `u` read/unread · `s` flag · `t` conversations or single emails · `e` go on writing a draft · `a` next account (in the mailboxes) · `K` unlock the key for end-to-end encrypted mail (again: lock it) |
| Reading | `Space`/`PgDn` scroll · `n`/`p` next/previous · `A` attachments (`Enter` saves) · `Esc` back |
| Files | `Enter` open a folder, or a file's versions · `←`/`Backspace` up · `d` download · `u` upload · `v` versions (`Enter` save, `r` restore) · `i` details · `S` share a folder · `n` new folder · `R` rename · `D` delete |
| Sharing | `a` add a person or group (by name or address) · `Enter` next level · `x` remove · `s` save · `Esc` cancel |
| Calendar | `[`/`]` or `←`/`→` a week back or on · `t` today · `Enter` details · `n` new · `e` edit (a series: all of it) · `E` edit this one of a series · `D` delete (a series: `o` this one, `y` all) · `a` accept · `m` maybe · `x` decline · `N` new calendar, end-to-end encrypted · `K` unlock the key for encrypted calendars · `X` save as `.ics` · `I` import an `.ics` file |
| Contacts | `/` search · `n` new · `e` or `Enter` edit · `D` delete · `c` write to the contact · `N` new address book, end-to-end encrypted · `K` unlock the key for encrypted ones · `X` save the contacts listed as `.vcf` · `I` import a `.vcf` file |
| Tasks | `Space` or `x` done, or open again · `Enter` details · `a` add in one line · `s` add a subtask · `n` new, in the editor · `e` edit (a series: all of it) · `E` edit this one of a series · `m` move to another list · `D` delete (a series: `o` this one, `y` all) · `z` show or fold the completed · `←` to the lists · `K` unlock the key for encrypted lists |
| Task lists | `Enter` or `→` to the tasks · `n` new · `N` new, end-to-end encrypted · `R` rename · `D` delete, with its tasks |

Downloads ask where to save, starting with the download directory; a name that is taken there gets a number. A file
is written as `<name>.part` and renamed once complete.

## Writing

Messages are written in `$VISUAL` or `$EDITOR` (`vi` without either), as text: header lines, a blank line, the
message.

```text
From: Alice Example <alice@firma.example>
To: Bob <bob@firma.example>
Cc:
Bcc:
Subject: Plans for Friday
Attach: ~/Documents/agenda.pdf

Hi Bob, …
```

`From` is one of the addresses the account may send as. Each `Attach:` line names a file to attach; a forward lists
the original's attachments as `Attached:` lines – remove one to leave it out. Once the editor closes, the app asks:
`s` send, `d` keep as a draft, `e` edit again, `c` drop. Sending stores the message in Drafts and submits it; once
sent it moves to Sent (RFC 8621, 7.5). The text goes into a file of the system's temporary directory, readable only
by you, removed once the editor closed.

`e` on a draft opens it to go on writing. What is then kept or sent takes the place of the draft it was (nothing in
JMAP changes an email); a draft written elsewhere with formatting is plain text from then on.

## End-to-end encrypted mail

Where the account has a key for end-to-end encryption ([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md),
made in the web app), the app reads and sends encrypted mail as the web app does – with the same library,
`kit/crypt` (feature `openpgp`).

- **Unlocking:** the key is unlocked with its recovery code: from `KERNOID_RECOVERY_CODE` at the start, or typed
  (hidden) when an encrypted email is opened, or with `K`. Case, spaces and dashes do not matter. The unlocked key
  stays in the app's memory until it quits (or `K` locks it again); the code opens retired keys too, for mail
  encrypted to them before. Passkeys cannot unlock it in the terminal.
- **List:** encrypted emails show `🔒` and their subject and preview from the encrypted summary – while the key is
  locked, `🔒 encrypted`.
- **Reading:** the message is downloaded, decrypted and read here; the server's `Email/parse` never sees it. The
  `E2E` line says whether it is signed by a key of its sender. If the message names another sender inside the
  encryption than the one it was delivered from, the latter is shown, and a `Warning` line names the other. Attachments are saved decrypted (readable only by
  you).
- **Sending:** a message goes out end-to-end encrypted and signed when the key is unlocked, it is sent from your
  own account as an address of the key, and every recipient in `To` and `Cc` has a key (looked up through kernoid:
  local accounts and the Web Key Directory of other domains). The message is built here, files included, encrypted
  to the recipients and to you, imported into Drafts with its summary encrypted to you, and submitted with an
  envelope – the server sees neither text nor attachments. Otherwise it goes as before; the question after the
  editor closes says which, and why not. A message with `Bcc` goes unencrypted: an OpenPGP message names every
  recipient's key, so the others would see them. Drafts kept while the key is unlocked (from your own account, without `Bcc`) are encrypted to you.
- **Forwarding and drafts:** the attachments of an encrypted email go along when it is forwarded, and stay with a
  draft that is changed – from memory, decrypted here.
- **What was encrypted stays so:** a reply, a forward or a changed draft of an encrypted email has its text, and perhaps
  its attachments. If the new message, or the draft, cannot be encrypted, the question after the editor says so, and
  sending or keeping it asks once more, naming what would be readable and why: only `u` goes on, `Enter` and every other
  key go back.

`OPEN`: search over the text of encrypted mail, a device's own copy of the key (`device:<id>`, KPR 0006, 4.2).

## Conversations

The list shows a mailbox's conversations, newest first: the people in each, the number of its messages, the subject
of the newest. Opening one shows all its messages, oldest first – also those in other mailboxes, such as your
replies in Sent; a reply answers the newest. Moving, deleting, flagging and marking read act on the conversation's
messages in the mailbox shown; your replies in Sent stay where they are.

## Events, tasks and contacts

They are written in the editor too:

```text
Title: Budget review
Calendar: Calendar
Start: 2026-10-29 10:00
End: 2026-10-29 11:00
All day: no
Time zone: Europe/Berlin
Repeat: none
Location: Room 2
Participants: bob@firma.example, carol@x.example

Please bring the numbers.
```

`#` lines are hints (the calendars to choose from, the repetitions). All-day events take dates (`2026-10-29`); the
end is the last day. A new event gets this machine's time zone. Participants are invited by email when it is saved,
and hear of changes and of its deletion; changing an event keeps their answers unless its time changes. Only the
organizer changes an event – those invited answer it; deleting an invitation removes it from your calendar without
telling the organizer (decline for that). Contacts have `Name`, `Email`, `Phone`, `Organization`, `Address book` and
a note after the blank line. Something the server did not take, or that could not be read, opens again with `e`.

A task:

```text
Title: Send the invoices
Due: 2026-10-30 12:00
Priority: high
Reminder: 1 hour before
Repeat: monthly
Privacy: public
List: Tasks

The numbers are in Projects.
```

`Due` is a day (`2026-10-30`) or a time, or empty; what repeats, or reminds, needs it. `Privacy` says what those you
share the list with see: `public` everything, `private` only when it is, `secret` nothing; it is there in your own lists
only. Another `List` moves the task, and those below it along; into and out of an encrypted list nothing moves. A series
moved to another date or time takes along what single tasks of it have of their own – changed, ticked off, removed –, [as
far as it can]({{ '/calendars/#changing-a-whole-series' | relative_url }}); before any of it is lost, the app asks. With one task of a series (`E`), repetition,
privacy and list are left out: they belong to all of it.

A reminder shows in the status line while the app is open. From a shared list reminders come only to those subscribed
to it: saving one there subscribes you.

The tasks of an [encrypted list]({{ '/calendars/' | relative_url }}) are read and written here once your key is unlocked
(`K`), stored as the web app stores them. kernoid cannot read them, so it reminds of nothing in them; the name of the
list is not encrypted.

**Encrypted calendars and address books** ([what they are]({{
'/calendars/#encrypted-calendars-task-lists-and-address-books' | relative_url }})) work the same: `K` unlocks them, `N`
makes one, `🔒` marks what is in them, and `Calendar:` or `Address book:` in the editor chooses one for a new event or
contact. Nobody can be invited from an encrypted calendar; an event or contact does not move into an encrypted
collection or out of one; files are imported into the first one that is not encrypted, and what is saved to a file is
not encrypted there. One event of a series can be changed or deleted here and shows so in the web app and the app for
phones and computers. As in every calendar, a series moved to another time takes its single changes along [as far as it
can]({{ '/calendars/#changing-a-whole-series' | relative_url }}); before any is lost, the app asks.

`OPEN`: tasks written to a file or read from one,
sharing a list from here.

## Protocols

| What | Protocol |
|---|---|
| Session, requests, uploads, downloads | JMAP Core (RFC 8620), HTTP Basic |
| Mail | JMAP Mail (RFC 8621): `Mailbox`, `Email`, `Identity`, `EmailSubmission` |
| End-to-end encryption | kernoid's `https://kernoid.dev/jmap/openpgp`: `OpenPgpKey/get`, `OpenPgpKey/lookup`, `kernoid:encrypted` and `kernoid:encryptedSummary`, `Email/import`; OpenPGP (RFC 9580, 9980) and PGP/MIME (RFC 3156) with header protection (RFC 9788) through `kit/crypt`'s `openpgp` (rpgp) |
| Threads | `Email/query` with `collapseThreads`, `Thread/get` (RFC 8621, 3) |
| Files | JMAP for files ([draft-ietf-jmap-filenode-19](https://datatracker.ietf.org/doc/draft-ietf-jmap-filenode/)): `FileNode` with `shareWith`; kernoid's `FileVersion/get` (`https://kernoid.dev/jmap/file-versions`); principals (RFC 9670) to find people and groups |
| Calendars | JMAP for Calendars (draft-ietf-jmap-calendars): `Calendar`, `CalendarEvent/query` with `expandRecurrences`, `CalendarEvent/set` with `sendSchedulingMessages` (invitations, answers, cancellations through iTIP) |
| Contacts | JMAP for Contacts (RFC 9610): `AddressBook`, `ContactCard` (`/set` too) |
| Tasks | JMAP for Tasks (draft-ietf-jmap-tasks; [KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md)): `TaskList`, `Task`; for encrypted lists kernoid's `CollectionKey/get`, `SealedItem/get` and `/set` |
| Notices | kernoid's `Notification/query`, `/get` and `/set` (KPR 0019) |
| Files of events and contacts | iCalendar and vCard read and written by kernoid-pim, the library kernoid stores them with; imported into the first calendar or address book you may write, without invitations; a file that is there already is not written over |
| Finding the server | SRV records `_jmap._tcp` (RFC 8620, 2.2; confirmed where they lead outside the domain), DNS messages through hickory-proto |
| Push | the event source of RFC 8620, 7.3 – the app opens it again after a break (the dot next to the address shows whether it is open); reminders of tasks as its event `taskAlert` |
