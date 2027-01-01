<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0005 – Files

- **Type:** Standards
- **Status:** Implemented

## Abstract

This document defines kernoid's file stores: how files and directories are stored, versioned, counted and shared,
how stores owned by the tenant (drives) work, and how programs reach them – JMAP for files
(draft-ietf-jmap-filenode-19) as the sync protocol, and WebDAV. kernoid follows the named draft revision and records
deviations here.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Store:** the file store of one account or drive.
- **Node:** a directory or a file.
- **Drive:** a store that belongs to the tenant, not to a person (section 12).

## 1. Data, not events

Files are data, like mail (KPR 0002) and calendars (KPR 0004): tables in PostgreSQL changed in ordinary transactions,
content in object storage. What an administrator or owner decides – quotas, sharing, drives, links – is events.

## 2. The file store of an account

- Every account with the service `files` (KPR 0003) and every drive has one store. Shared mailboxes and groups have
  none.
- The store is separate from the mail store: `file_accounts` holds its tenant, its modification sequence (`modseq`),
  the oldest state its journal can bring up to date (`changes_floor`) and the bytes used. Every change takes this row
  first (`FOR UPDATE`), so changes to one store are serialised. The first use creates the row and the default
  directories (section 4).
- JMAP states of `FileNode` are the file store's `modseq`; those of mail, calendars and contacts are the mail
  store's.
- Every change notifies the PostgreSQL channel `kernoid_feed` with the account's id, so that JMAP push (KPR 0002,
  11.1) tells clients.

## 3. Nodes

One table, `file_nodes`:

| Field | Notes |
|---|---|
| `id` | UUIDv7, the JMAP id |
| `parent_id` | a directory of the same store, or none (top level) |
| `node_type` | `directory` or `file`; never changes |
| `name` | see below; unique among siblings |
| `role` | directories only: `trash`, or none |
| `content_id`, `size`, `media_type`, `executable` | files only: the current content (section 5), its size in bytes, its media type (`application/octet-stream` if not given), the executable flag |
| `created`, `modified`, `accessed` | set by the client, defaulting to now; kernoid changes `modified` itself only on a direct write |
| `changed` | set by kernoid on every change of the node |
| `is_subscribed` | the owner's display setting |
| `trashed_from` | the directory a node in the trash came from (section 4) |

- **Names:** 1–255 bytes of UTF-8, without `/ < > : " \ | ? *` and control characters, not `.` or `..` (the draft's
  advice, its section 9.3). Names are compared exactly; JMAP clients may ask for a case-insensitive check
  (`compareCaseInsensitively`).
- **Depth:** at most 64 levels (`maxFileNodeDepth`). Moving a directory below itself is refused.
- Symbolic links (`SymLink`) and extended attributes (`xattr`) are not supported.

## 4. The trash

The first use of a store creates one top-level directory **Trash** with the role `trash` (named `Trash (2)` where a
directory of that name exists). A directory with a role cannot be renamed, moved or destroyed. Clients choose what
goes into the trash – what WebDAV deletes always does, and directories it replaces (section 9), and so does what a file
held that another replaced (section 8) –; destroying a node is final.

- Moving a node into its store's trash needs only `mayDelete` on the node – no right on the trash.
- The node records where it lay (`trashed_from`, none for the top). While it lies in the trash its rights come from
  there: whoever could reach it before can look at it, take it back (a move: `mayRename` and `mayAddChildren` where it
  goes) or destroy it (`mayDelete`), and nobody else. The trash shows to whoever sees something in it and gives no
  rights of its own unless granted on the whole store.
- **Into the trash without seeing it:** `FileNode/set` updates a node with `"kernoid:trash": true`, and nothing else in the
  patch. The server finds the trash of the node's store. It needs `mayDelete` on the node, and nothing that is hidden is
  told: neither that the trash is there nor its id, nor whether it holds something of the same name.
  - Clients find the property `"kernoid:trash": true` in the account's capability `urn:ietf:params:jmap:filenode`. A
    server that does not know it lacks that property and refuses the update as `invalidProperties`.
  - The answer is in `updated`. Whoever still sees the node – who could read it where it lay – gets its new `parentId`,
    `name` and `changed`. For anybody else it is gone: `null` in `updated`, its id in `destroyed` too, and `destroyed` in
    `FileNode/changes`.
  - What lies in the trash already stays as it is, and the update succeeds: repeating it is harmless. Whoever no longer sees
    the node gets `notFound`, as for any id they do not see.
- **Names in the trash:** the owner, and who may read the whole store, get a number on a name that is taken
  (`plan (2).txt`). For anybody else every node that goes into the trash – this way or by `parentId` – gets the time in UTC
  in its name, `plan (2026-12-23 14.30.05.123).txt`, whether or not the name was taken; `onExists` does not count there.
- Whoever deleted a node has no more rights to it than others: they may still see it and take it back exactly as the rights
  of where it lay say.
- Taken out, a node forgets `trashed_from`. A node whose former place was destroyed takes the rights of the store's
  top.
- A tenant may keep the trash for a number of days (`tenant.files_retention_set`, 1 to 3650,
  `tenants.files_trash_retention_days`). The worker destroys what has been at the top of a trash longer – counted from
  its last change, which moving it there is – with all it holds.

## 5. Content and garbage

- A file's content is stored **in parts** of 8 MiB in object storage. A stream is cut into parts as it arrives; each
  part is sealed with the tenant's key on its own (KPR 0001, 6), bound to its own path `<prefix>/<n>`, so that no part
  can stand in for another. Only one part is in memory at a time.
- `file_contents` keeps each content: prefix, number of parts, size, SHA-256 of the whole, media type. A missing or
  truncated part fails to open.
- **Uploads** (JMAP, WebDAV, direct writes) are stored the same way, below `upload/<account>/<id>`. A file that takes
  an upload takes its parts without copying; a file that takes another file's content shares its parts (`FileNode/set`
  with its `blobId`, WebDAV `COPY`). Several contents may name one prefix; the parts go with the last of them. Content
  that is an email or part of one is copied in.
- **An upload is its uploader's** until something uses it (RFC 8620, 6.1): whoever else reaches the account neither reads
  nor uses it, and is answered as if it were not there.
- **Room for uploads:** what one person uploads to an account takes together at most four times the largest upload, or 1 GiB
  if that is more. A new one makes their oldest there go until there is room; nobody makes another's go, and what a file
  took of them stays. Those that fail are garbage at once, those cut off within an hour.
- **Garbage** follows mail (KPR 0002): each part is named in `blob_garbage` before it is written – an upload's part due
  when the upload expires, a file's within an hour; the transaction that gives the content to a file removes the
  names; a content that goes hands parts no other content names to the garbage at once.
- **Size:** at most `files.max_file_size` bytes (default 10 GiB). Reads take ranges (`Range`), part by part.
- **Uploads in pieces:** JMAP Blob Management (RFC 9404, `urn:ietf:params:jmap:blob`). `Blob/upload` makes a blob of
  up to 1024 sources: blobs the caller may read, ranges of them, and inline data. The joined content is streamed into a
  new upload (pieces are read, not referenced, and expire as uploads do). `Blob/get` (size, `digest:sha-256`, data up
  to the request limit) and `Blob/lookup` (`Email`, `Mailbox`, `Thread`, `FileNode`) complete the capability.
- **Upload sessions** (5.1) are the way for one large file: its parts become the file as they are.
- **Copies between accounts:** `Blob/copy` (RFC 8620, 6.3) makes uploads of an account of blobs the caller may read in
  another. The caller must be able to read the blob where it is and to upload where it goes; a blob that is there but not
  theirs to read is `notFound` like one that is not. The content is read, scanned and stored anew, a part at a time:
  parts are sealed for the place they are at. The copy takes nothing from the quota until it is used, as any upload; one that
  no quota of the account has room for is `overQuota` and not made. At most 500 in one call.
- **Time:** a JMAP request with `Blob/copy`, `Blob/upload` or `UploadSession/finish` may take as long as a transfer, not 30 seconds.
- **Malware:** where the tenant switched on a scanning module (`clamav`), content is handed to the scanner while it is
  stored – uploads, joined pieces, copies, direct writes, WebDAV – up to the scanner's size limit. Refused content fails the
  request (HTTP 422 with the malware's name, WebDAV 403) and its parts are garbage at once. If the scanner cannot be
  reached, the request fails with 503: nothing is stored unscanned. A file made from an upload is not scanned again.
  The worker scans stored contents (`file_contents.scanned_at`, `malware`): never scanned ones first, then each again
  after the scanner's `rescan_days`. A content with malware stays but is not read or copied until a later scan finds it
  clean.

### 5.1 Upload sessions

The extension `https://kernoid.dev/jmap/upload-sessions`: one large upload in parts that belong together. `Blob/upload`
reads pieces that are uploads of their own – each may make room for the next, and joining stores all of it a second time.
A session has its room from the start, and its parts are stored where and as the finished upload has them. The plain
upload and `Blob/upload` stay as they are for clients that do not know sessions.

**Capability:** the session object's `capabilities` have `uploadUrl`, a template with `{accountId}`, `{sessionId}` and
`{part}`, `partSize` (8 MiB, the parts of section 5) and `maxSessions` (32); `accountCapabilities` have an empty object in
every account with `urn:ietf:params:jmap:blob`.

**`UploadSession`** has

- `id`, given by the server;
- `size`, the bytes of the whole, and `type`, its media type (`application/octet-stream` if none is given) – both given
  when it is created and fixed from then on;
- `partSize`: every part has exactly so many bytes, except the last, which has the rest. Clients take it from here, not
  from this text;
- `received`: the numbers of the parts that are stored, from 0, ascending;
- `expires`: when it goes if nothing happens.

**Methods.** `UploadSession/set` creates and destroys; there are no updates and no states, `UploadSession/changes` does
not exist. `UploadSession/get` answers for the caller's own sessions in the account, all of them with `ids` null.
`UploadSession/finish` (`accountId`, `ids`) makes uploads of sessions that have all their parts: `finished` maps each id
to `blobId`, `type` and `size`, `notFinished` to a SetError.

**A part** is sent with `PUT` to `uploadUrl`; 204 says that it is stored. The number of its bytes must be right (400). A
part that is stored may be sent again: the same content is answered with 204, other content with 409, also from the moment
another request with this part has begun to store it. So whatever a part's object is written with is the same, whenever a
late request arrives, and what was checked at the end is what is there. Parts may come in any order and at the same time.

**Rules:**

- **Whose:** a session belongs to the person who made it, like an upload; for everybody else it is not there. Making one,
  sending a part and finishing need the right to upload to the account, each time.
- **Room first:** before anything is sent, `size` is held against the largest upload (`tooLarge`), what the quotas of the
  account leave (`overQuota`; as for any upload the quota is charged when something uses it) and the room for uploads:
  open sessions count in it with their whole `size`, and may take up to three quarters of it together, so that the largest
  upload always fits beside them. A session that does not fit is `noUploadRoom`, one beyond `maxSessions`
  `tooManyUploadSessions`.
- **Nothing goes singly:** uploads make room for a session, oldest first, never the parts of another session. Only whole
  sessions without a sign of life for an hour go for a new one, the longest idle first; those of closed pages do not block
  the room for a day.
- **Deadline:** 24 hours from the last activity – creating it, a part, finishing.
- **Finishing** reads the content once, in order: for its size, its SHA-256 and the malware scanner (as section 5 says).
  Nothing is copied: the parts lie below `upload/<account>/<session id>`, and the upload has the session's id. An upload
  lives a day from there, as any. Missing parts are `incomplete`. With malware the session is gone (`forbidden`); if the
  scanner cannot be reached it stays, and finishing can be tried again (`serverFail`).
- **Asking twice:** finishing a session that is finished answers the same upload as long as that is there, for a client
  whose connection broke while it waited.
- **Encryption** as for all parts: each is sealed for its path with the tenant's key. The SHA-256 of each part is kept in
  `upload_session_parts` until the session ends.
- **Garbage:** each part is named in `blob_garbage` before it is written. The names are due after the session's deadline
  and are put off with it; those of a session that is destroyed, expired, displaced or refused are due within an hour,
  when no request can be writing one of its parts any more: storing a part takes ten minutes at most.
- **Time:** a request with `UploadSession/finish` may take as long as a transfer.

A client that finds the capability uses sessions for what it would send in pieces, and `Blob/upload` or the plain upload
where it does not, or where a session is refused for lack of room.

## 6. Versions

A file that gets new content keeps the old content as a **version**: its row in `file_contents` stays, with the file's
modification time of then. The newest `files.versions_kept` (default 10) are kept, and all while a hold covers the file (KPR 0020, 5.3). Versions count towards the quota.
Restoring a version makes it the file's content and the content it had a version. A file that another replaces over WebDAV
gets that one's content in the same way (section 9).

## 7. Changes and states

Every change takes the store's next `modseq` and writes one row per changed node to `file_changes`:
`(account, modseq, node, created/updated/destroyed)`. `FileNode/changes` reads it like mail's journal, whose
retention holds for it too (KPR 0002, 6).

Destroying a directory with all it holds (`onDestroyRemoveChildren`) destroys at most 10 000 nodes at once; a larger
subtree is refused and the client destroys it in parts (the draft, section 10.3).

### 7.1 Copying and moving

`FileNode/copy`, WebDAV `COPY` and `MOVE` are one operation in one transaction. It takes the stores involved in the order
of their ids, checks rights, locks, conditions and quota under them, puts away what is replaced and makes the copy: it
happens as a whole or not at all, and what was to be replaced stays where it fails.

- A copy shares the contents' parts and keeps `created`, `modified` and `executable`; it has no versions. It counts against
  the target's quota.
- A move to another store needs `mayDelete` where it comes from and removes exactly what it copied. A node made or
  changed there meanwhile cannot get lost: changes to that store wait for the move.
- A node is not copied onto itself, onto one of its ancestors or below itself.

## 8. JMAP

The capability `urn:ietf:params:jmap:filenode` is in the session for every store the caller reaches – its own, those
shared with it (`isPersonal` false), and the tenant's drives it has rights on (`kernoid:drive` true) – with
`maxFileNodeDepth` 64, `maxSizeFileNodeName` 255, `forbiddenNameChars` as in section 3, `supportedNodeTypes`
`Directory` and `File`, `caseInsensitiveNames` false, `mayCreateTopLevelFileNode` as the rights say, and no web URLs.

- An account with `files` and without `mail` logs in to JMAP and sees only files; mail, calendar and contact methods
  answer `accountNotSupportedByMethod`, and no mail store is made for it.
- **Login** as KPR 0002, 11 says for programs over HTTP; accounts without a native address log in too.
- **Uploads** (RFC 8620, 6.1), upload sessions (5.1) too, go to an account whose files the caller may add to or write,
  up to the larger of `mail.max_message_size` and `files.max_file_size`.
- **Methods:** `FileNode/get` (with `fetchParents`), `/changes`, `/set` (with `onDestroyRemoveChildren`, `onExists`
  `replace` and `rename`, `compareCaseInsensitively`, `shareWith`), `/query` (with `depth`), `/queryChanges` (answers
  `cannotCalculateChanges`), `/copy`. Principals are those of KPR 0002, 12.
- **Rights and visibility** follow the draft's section 5: `myRights` on directories; nodes the user can discover but
  not read have their other properties null – `role` too says what it is, so that the trash is known as such where only
  something in it shows; `FileNode/changes` reports as destroyed what the user no longer sees; a
  change of sharing is a change of everything it covers.
- **Queries:** filters `isTopLevel`, `parentId`, `ancestorId`, `descendantId`, `nodeType`, `role`, `hasAnyRole`,
  `blobId`, `isExecutable`, `created…`, `modified…`, `accessed…`, `minSize`, `maxSize`, `name`, `nameMatch`,
  `mediaType`, `mediaTypeMatch`, `text` and `body`; sorting by `name`, `size`, `mediaType`, `created`, `modified`,
  `nodeType` and `tree`. `body` searches the current content of files, `text` their name, media type and content. The
  worker indexes the text of textual contents (`text/*`, JSON, XML and similar, up to 1 MiB) in
  `file_contents.body_search` with PostgreSQL's `simple` configuration; queries use `websearch_to_tsquery`. Other
  contents get an empty index.
- **Blobs:** a file's content – current or a version – has the blob id `f-<content id>`, downloaded like any blob
  (RFC 8620, 6.2), also in ranges (`Range`, 206). `FileNode/set` may name any blob the caller may read there – an
  upload, another file, an email or one of its parts.
- **Versions:** the extension `https://kernoid.dev/jmap/file-versions`. `FileVersion/get` with a `nodeId` lists a
  file's contents (`id`, `blobId`, `size`, `mediaType`, `modified`, `created`, `isCurrent`), newest first;
  `FileNode/set` giving a file the `blobId` of one of its versions restores it.
- **Direct writes** (the draft, section 4): `PUT /jmap/files/<account>/<node>` streams a file's new content with the
  media type from `Content-Type`, and answers `blobId`, `size`, `mediaType` and `digest:sha-256`.
- **Sets** run in the order destroy, create, update, each node in its own transaction, so that a client can destroy a
  node and create one of the same name in one call. Two nodes swapping names in one `FileNode/set` is refused
  (`alreadyExists`). `ifInState` is checked with the first change (KPR 0002, 11.1).
- **`onExists` `replace`** destroys the node that has the name, and `destroyed` names it, as the draft wants (its section on
  `FileNode/set`). What a **file** held is not lost: its content and its versions are a new file in the store's trash, of
  the same name, with `trashed_from` where it lay, and `FileNode/changes` has it as created. Its links and what it was shared
  with by itself are gone with its id. It counts against the quota until the trash is emptied. A directory
  is destroyed with what it holds (`onDestroyRemoveChildren`), and so is what lies in the trash already. It needs `mayDelete`, and what a hold covers is not replaced.
- **`FileNode/copy`** copies nodes – a directory with what it holds – from another store the caller reads; a file's
  copy shares its content. With `onSuccessDestroyOriginal` it moves them, which needs `mayDelete` there; the
  store it moves them from has to have the state `destroyFromIfInState`, if that is given.
- `isSubscribed` is kept only for the owner (accepted, not kept, for others); `accessed` is set only by clients; locks
  are WebDAV's only.

## 9. WebDAV

WebDAV (RFC 4918, classes 1 and 2) at `/webdav/` of every instance host. Login as for JMAP (section 8).

- `/webdav/` lists the stores the caller reaches as collections: its own by its login name, others by their names (an
  owner's address, a drive's name). Stores of the same name each carry the last eight digits of their id in parentheses,
  so that such a path never leads to another store. Below a store, paths are the nodes' names.
- **Methods:** `OPTIONS`, `PROPFIND` (depth 0 and 1; `infinity` answers like 1), `GET` and `HEAD` (with ranges), `PUT`
  (streaming; an existing file gets new content and the old becomes a version), `DELETE`, `MKCOL`, `COPY`, `MOVE`,
  `PROPPATCH`, `LOCK`, `UNLOCK`.
- **`PROPPATCH`** keeps nothing. It accepts the times and attributes Windows sets on each file it writes
  (`Win32CreationTime`, `Win32LastAccessTime`, `Win32LastModifiedTime`, `Win32FileAttributes`), without which Explorer
  takes the copy for failed. Any other property is refused with 403, and the rest of the request with 424 (RFC 4918, 9.2).
- `COPY` and `MOVE` work within a store and into any other store the caller reaches (section 7.1). `COPY` of a
  directory with `Depth: 0` makes the directory alone. A resource copied or moved onto itself, onto a directory it lies in
  or below itself is refused (403). A directory that holds a vault is not copied, moved to another store or deleted over
  WebDAV, which does not show the vault (403).
- **`DELETE`** moves into the store's trash (section 4), in the caller's own store as in a share or a drive; what lies in the
  trash is destroyed, and the trash itself stays (403). What lies in the trash counts against the quota until then. There are
  no exceptions by name: the hidden files and lock files of programs go there too.
- **A file that `COPY` or `MOVE` replaces with a file** (`Overwrite: T`, the default) is saved into, as with `PUT`: it keeps
  its id, and with it its links, what it is shared with, its locks and its versions; what it had becomes a version
  (section 6). Many programs save by writing a new file and moving it over the old one.
  - It needs `mayWrite` on the file replaced and nothing on the directory it lies in, whose members stay the same; `MOVE`
    needs `mayRename` on the file moved, as every move, and `mayDelete` where it leaves another store. Locks on both hold.
  - The file takes the content, its modification time and its media type – unless that is `application/octet-stream`, which
    says nothing. Only the content counts against the quota, and `MOVE` within a store adds nothing.
  - The file moved is destroyed. If it was more than its content – an earlier one that is neither empty nor the same, a
    link, shared by itself, or held –, it goes into the trash of its store with all of that instead (moved out of the
    trash, it stays there), and the content counts twice until it is gone.
  - `FileNode/changes` has the file replaced as updated, the file moved as destroyed – or as updated, in the trash.
  - A content with malware is refused.
- **Anything else they replace** – a directory, or a file by a directory – goes into the trash of the store it lies in, in the
  same transaction: a file with its versions, a directory with all it holds; the two are not merged. It needs `mayDelete` on
  it, as `DELETE` does, and counts against the quota until the trash is emptied, so it makes no room for what replaces it. A
  vault in it refuses it.
- **What `COPY` and `MOVE` replace in the trash itself** is destroyed, a file too.
- **Conditions:** `If-Match`, `If-None-Match` and the ETags of `If` hold for `PUT`, `DELETE`, `MOVE`, `COPY`, `MKCOL` and
  `LOCK`, for the resource and for what `If` names. They are checked in the transaction that changes it; one that does not
  hold answers 412.
- `PUT` and `LOCK` check the rights and the room before any content is stored.
- **Properties:** `displayname`, `resourcetype`, `getcontentlength`, `getcontenttype`, `getetag` (the content id; for
  a directory its last change), `getlastmodified`, `creationdate`, `supportedlock`, `lockdiscovery`, and for a store
  `quota-used-bytes` and `quota-available-bytes` (RFC 4331).
- **Locks** (`file_locks`): write locks, exclusive or shared, on a node or a directory with all below it, for at most
  an hour unless refreshed. A change to what a lock holds needs its token in the `If` header (423 otherwise); a
  lock on a directory also holds which members it has. This is checked in the transaction of the change. Refreshing a lock
  needs its token and the right to write there. `owner` is kept as sent, up to 4096 bytes. A lock on a free name makes
  an empty file there. A lock does not go along: what is moved or renamed – over JMAP, too –, and what lies below it,
  has none afterwards (RFC 4918, 7.6). Only WebDAV honours locks.
- Media types of files sent without one are guessed from the name.
- WebDAV does not show vaults (KPR 0006).

## 10. Clients

The web app and the terminal app speak only JMAP and show only what the rights allow. The web app shares directories
at three levels – view (`r`); edit; edit and share – and opens links on its page `/app/link.html`, where the token
stays in the URL's fragment, which browsers send neither to the server nor in `Referer`. It uploads files over 16 MiB
in pieces of 16 MiB (section 5).

## 11. Sharing

### 11.1 Rights

The draft's rights (section 5): `mayRead`, `mayAddChildren`, `mayRename`, `mayDelete`, `mayModifyContent`,
`mayShare`, stored as the letters `r`, `a`, `n`, `d`, `w`, `s`.

- A **grant** gives an account or a group of the tenant rights on one directory and all below it, or on a whole store.
- A user's rights on a node are the union of the grants to them and their groups on the store, the node and its
  ancestors; inherited rights are a floor. The owner has all rights; a drive has no owner. Files carry no grants of
  their own: they have their directory's rights.
- A node is **discoverable** if the user may read it, or if it or a node below it is granted to them; discoverable
  nodes above what is granted show their name only, and their role.
- Creating at the top of a store needs `mayAddChildren` on the whole store (`mayCreateTopLevelFileNode`). Moving needs
  `mayRename`, and `mayAddChildren` where it goes; destroying a directory with what it holds
  needs `mayDelete` and `mayRead` on it.

### 11.2 Who grants

Grants are events on the owning account (`account.file_access_set`, `account.file_access_removed`), projected into
`file_access`.

- **Owners and holders of `mayShare`** share directories through JMAP's `shareWith` (principal ids to rights;
  `shareWith/<id>` changes one) – never more rights than they hold.
- **Administrators** (`accounts.manage`) grant on any drive of the tenant, and on the stores of accounts that hold no
  permission they lack (KPR 0002, 12.3), on directories or whole stores; taking a grant away needs `accounts.manage`
  alone: REST
  `GET`/`PUT`/`DELETE /v1/accounts/{id}/files/access`, GraphQL `fileAccess`, `setFileAccess`, `removeFileAccess`, CLI
  `kernoid files access|grant|revoke`.

### 11.3 Links

A **link** opens one file, or one directory with all below it, to anyone who has it – without an account – for
reading, for adding files to a directory, or both.

- **Who:** whoever has `mayShare` on the node makes and removes links, through the JMAP extension
  `https://kernoid.dev/jmap/file-links`: `FileLink/get` (all, those of a `nodeId`, or `ids`) and `FileLink/set`
  (create with `nodeId`, `mayRead`, `mayDownload`, `mayAdd`, `expires` and `password`, all but `nodeId` optional; destroy). There is
  no update: a changed link is a new one. The capability names where links open (`urlTemplate`,
  `https://<instance>/app/link.html#{token}`).
- **Rules:** what the administration allows links – whether there are any, their end, their password, saving, adding –
  is KPR 0027, 5.1; it holds when a link is made and each time it is opened.
- **Rights:** `mayRead` (default true) – see and list; `mayDownload` (default: as far as the rules allow) – save what
  is seen; `mayAdd` (default false) – add files, to a directory
  only. At least one MUST be true. A link never allows more than its maker may: reading needs `mayRead` on
  the node, adding `mayAddChildren` on the directory. A link that adds without reading is a **drop box**: people add files without seeing what is there, not
  even what they added.
- **Events:** making and removing a link are `account.file_link_added` (link id, node, expiry, whether it has a
  password, `read`, `download`, `add`; an event without the last three reads and saves) and `account.file_link_removed` on the owning
  account. The **token** (256 random bits) is shown once, in the answer to `FileLink/set`; `file_links` keeps its
  SHA-256 and the password's Argon2id hash, written in the transaction of the event, never in it.
- **Opening:** `GET /v1/links/{token}` names what the link opens, `…/nodes` lists a directory within it,
  `…/download/{node}` sends a file (ranges, with the sandbox of every download). Everything outside the linked node is
  unknown. A link with a password answers 401 until `POST /v1/links/{token}/unlock` with the password, whose access
  token (12 hours, `file_link_access`) the other requests carry as `access`. Anonymous callers cause no events; wrong
  passwords are counted per link (`file_link_failures`; ten in 15 minutes close the link for the rest of that period).
- **Adding:** `POST /v1/links/{token}/files?name=…` with the content as the body (streamed, with the limits of every
  upload) adds a file to the linked directory, or – for a link that also reads – to a directory below it (`parent`). A
  name already taken gets a number (`report (2).pdf`); nothing is replaced, renamed or removed through a link. The file
  belongs to the store's owner and counts against its quota; the malware scan applies. Adding causes no events.
- **Notice:** arrivals are recorded (`file_link_arrivals`). Once nothing more has come in through a link for two
  minutes, the worker sends one email to the link's maker – or, if an operator made it, to the store's owner – naming
  the files (up to 50, the rest counted), and removes the records. An account without a mailbox gets none. The email
  has an empty envelope sender and `Auto-Submitted: auto-generated`, in the recipient's language (KPR 0003).
- A link ends when it expires, is removed, or its node is destroyed; it does not work while the owner or the tenant is
  deactivated.

## 12. Drives

A **drive** is a store that belongs to the tenant, not to a person.

- A drive is an account of the kind `drive` (`account.drive_added`): a name, always the service `files`, no address,
  no login of any kind, no mailbox. It has a trash and a quota of its own.
- People reach it only through grants (section 11), usually on the whole store.
- Administrators create drives (`accounts.manage`): REST `GET`/`POST /v1/drives`, GraphQL `drives` and `addDrive`, CLI
  `kernoid files drives|add-drive`; they rename, deactivate and set quotas as for any account.
- **Directories to share.** So that an administrator can grant a part of a drive without holding rights on it, the
  administration API lists a drive's directories and makes new ones (`accounts.manage`, the permission that also grants;
  REST `/v1/drives/{id}/directories`, GraphQL `driveDirectories`, `driveDirectory`, `addDriveDirectory`, CLI `kernoid
  files directories|add-directory`). It tells their id, name and parent and nothing else: no files, no vaults (KPR 0006) nor what is in them, nothing of the trash, and never of a person's own store. A name
  that is taken is refused, whatever has it. It does not rename, move or remove. Making one is the event `account.directory_added` on the drive, with the
  directory's id and not its name, written in the same transaction; the name follows the rules for nodes (section 3).
- **Removing** a drive (`account.removed`) is refused while it holds files, trash included, unless the request
  says that they go too. Nobody writes to it while it is removed. Its contents become garbage (section 5) and are
  erased from the object store with it; grants and links end. It cannot be undone.

## 13. Quotas

- An account's file quota is `account.files_quota_set` (bytes, or none for the tenant's default), kept in
  `accounts.files_quota`; the tenant's default is `tenant.default_files_quota_set` (`tenants.default_files_quota`).
  Without either there is no limit.
- The file quota is separate from the mail quota (KPR 0002), as the services are granted separately (KPR 0003).
- What counts is the size of the contents, versions included. A change that would exceed the quota is refused (JMAP
  `overQuota`, WebDAV 507). Content added to a shared store or a drive counts against that store's quota.
- Administration API and CLI: an account's use and quota (`accounts.manage`) and the tenant's default
  (`tenant.manage`); `kernoid account files-quota` and `kernoid tenant files-quota` for operators.

## 14. Decisions

- Symbolic links are not kept: a path would lead out of what was shared.
- Who may read or write is decided by the grants of this document, not by KPR 0016: they map onto JMAP's `shareWith` and
  WebDAV one to one.

## Security considerations

- Downloads – direct, through JMAP and through links – are served with a sandboxing Content-Security-Policy and
  `nosniff`, so that uploaded HTML or SVG cannot run in the instance's origin.
- Content is sealed per part and bound to its path; parts cannot be swapped or truncated unnoticed.
- Link tokens and passwords are stored only as hashes; link tokens stay in the URL fragment. Wrong link passwords are
  throttled per link.
- A link cannot grant more than its maker holds; a drop box reveals nothing of the directory.
- Nothing is stored unscanned where a scanning module is on; content found to be malware is not handed out.

## Open questions

- Two nodes swapping names in one `FileNode/set`.
- A change of a group's members changes what its members see without a journal entry; clients see it at their next
  full sync.

## References

- draft-ietf-jmap-filenode-19 – JMAP File Storage extension
- RFC 4331 – Quota and Size Properties for DAV Collections
- RFC 4918 – HTTP Extensions for WebDAV
- RFC 8620 – JMAP
- RFC 9404 – JMAP Blob Management Extension
- RFC 9670 – JMAP Sharing
- KPR 0001, KPR 0002, KPR 0003, KPR 0004, KPR 0006, KPR 0020
