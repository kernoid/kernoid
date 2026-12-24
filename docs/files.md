---
title: Files
nav_order: 5.85
permalink: /files/
---

# Files

Every account with the service `files` has a file store of its own: directories and files, with a **Trash** from the
first use. An account does not need a mailbox for it. Folders are shared with people and groups of the tenant, and
**drives** hold files that belong to the tenant rather than to a person. Programs reach files over JMAP and WebDAV;
the [web app]({{ '/app/' | relative_url }}) has them too. The design is
[KPR 0005](https://github.com/kernoid/kernoid/blob/main/kpr/0005-files.md).

## Turning files on

The service `files` is off unless an administrator grants it (`kernoid account grant-service <ACCOUNT> files`, or
`PUT /v1/accounts/{id}/services/files`), or the tenant's rules give it to new accounts (`kernoid tenant
service-policy`). See [Accounts and logins]({{ '/login/#accounts-and-logins' | relative_url }}). Someone without the
service still reaches what is shared with them and the drives they have rights on.

## Drives

A drive is a file store of the tenant – for what a team or an organisation keeps together, as SharePoint's document
libraries: nobody owns it, members have rights on it. A drive has a name, no address and no login; its files count
against its own quota. It has a Trash as an account's store has: whoever may delete a file or folder moves it there,
and in the trash it keeps the rights of the folder it came from – those who could reach it there may look at it, take
it back or delete it for good; others do not see it. The tenant's retention empties it as any trash.

```sh
kernoid files add-drive <TENANT> --name "Partners"         # prints the drive's id
kernoid files grant <DRIVE> partner1@example.org randws    # every right on the whole drive
kernoid files grant <DRIVE> partner2@example.org randws
kernoid files add-directory <DRIVE> "Minutes"              # makes a folder to share, prints its id
kernoid files grant <DRIVE> '$Staff' r --node <DIRECTORY>  # a group may read one folder
kernoid files access <DRIVE>
kernoid files remove-drive <DRIVE>                          # only an empty one, unless --with-content
```

The same through the administration API: `POST /v1/drives`, `GET /v1/drives`, and
`PUT /v1/accounts/{drive}/files/access` with `grantee_kind`, `grantee_id`, `rights` and, for one folder, `node`
(`accounts.manage`). `GET` and `POST /v1/drives/{drive}/directories` list and make folders for that – their names, not
what is in them; vaults and the trash are left out. Sharing a person's own files this way needs every permission that
person holds as well.

## Sharing

Rights are letters: `r` read, `a` add, `n` rename and move, `d` delete, `w` change content, `s` share on. A grant is on
a folder and all below it, or – leaving out the folder – on a whole store; it goes to an account or a group of the
tenant. Rights add up down the tree: what is granted on a folder holds for everything in it.

- **Owners share their own folders** in the web app (Share: view; edit; edit and share) or with JMAP's `shareWith`.
  Whoever has the right to share may share on, never more than they have.
- **Administrators** grant on any account's files and on drives: `kernoid files grant|revoke|access`,
  `GET`/`PUT`/`DELETE /v1/accounts/{id}/files/access`, GraphQL `fileAccess`, `setFileAccess`, `removeFileAccess`.
- What is shared with someone appears in their session as another account (JMAP), in `/webdav/` as another folder,
  and in the web app on the side.

## Vaults

A **vault** is a directory whose content only its members can read – not the operator, not kernoid
([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md), 10). It needs the account's key (see
[Mail]({{ '/mail/' | relative_url }}), End-to-end encryption) unlocked in the web app, and the tenant must allow it
(Administration → Settings; `required` means nothing may be kept outside vaults).

Every new vault is a **space** of kernoid's relay: the vault's directory in the file store only names its space
(`kernoid:space`) and holds nothing; directories, files, names and versions live in the space, end to end encrypted
with post-quantum keys, and kernoid does not even see how many files there are or how they are named. Each member
account gets a recovery code of the space, encrypted to its key; every device of the account comes in with it. Ending
someone's membership keeps what is written afterwards out of their reach. In the browser, the vault is kept in the
browser's storage of the page; a new browser comes in with the account's code. The relay must be on (`services.relay`,
on wherever files are) – without it no vault can be made –, and making one needs a login by token or the web app, not
an app password.

Sharing such a vault follows the level of each share: reading, editing, or editing and sharing on – changing it,
the member comes in again at the new level by themselves. The terminal app and the folders the apps keep in step
(**Folders on this computer**) open these vaults too; there, deleting moves into the vault's own trash.

Sharing with a group makes each of its members a member; a share changed in the administration reaches the vault the
next time someone who may share opens it. Someone who may only read is offered nothing to change. What a device keeps
of its vaults is sealed with a key of the system's key store – in the browser, with a key the browser does not let out.
Finder, the Files app on Android and Explorer show what is in such vaults once the app has opened them.

{: .note }
OPEN: on Apple's systems, Finder shows vaults on spaces only once the app is signed with a team (its app group).

### OpenPGP vaults

Vaults made with kernoid 0.9 and earlier may still be **OpenPGP vaults**
([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md), 6): the vault has a key of
its own; kernoid keeps its public key, and its secret key encrypted to each member's key. They can no longer be made –
in no app, nor over JMAP –, but open, take files and are shared as before. **Move onto a space** in the web app and
kernoid's apps copies one into a new vault beside it and keeps the old one until it is removed.

- kernoid sees ids like `k-…` instead of names, sizes, and how the directories lie in each other.
- **Sharing** gives the people shared with – a group's members among them – the vault's key, wrapped for their keys.
  Someone without a key of their own waits: share again once they have one.
- What lies in the vault stays in it: nothing moves or is copied into, out of or between vaults, except into the Trash
  and back. WebDAV does not show vaults; the content search, links and versions in the app leave them out. Someone who
  leaves keeps what they had: there is no new vault key.
- **JMAP:** `kernoid:vault`, `kernoid:vaultKey`, `kernoid:encryptedName` on nodes; `VaultKey/get` (the caller's wrapped
  key and who has one) and `VaultKey/set` (`members/<account id>`), which carry the recovery codes of vaults on spaces
  too. `kernoid:newVault` takes `space` and `sealed` only.

## Search and the trash

- **Search:** the web app's search box finds files and folders of a store by name and – for text files up to 1 MiB
  (plain text, Markdown, CSV, JSON, XML, source code, …) – by their content; JMAP's `FileNode/query` takes `body`
  (content only) and `text` (name, media type and content). The worker indexes contents in PostgreSQL's full-text
  search (`simple`, as mail) within ten minutes of their upload.
- **The trash:** what is deleted in the web app, the apps, the terminal app, a folder kept in step or over WebDAV goes to
  the trash first – of the store it lies in, also where whoever deletes it cannot see that trash. Deleting it there, in the folder **Trash**, is for good.
  - **Room:** what lies in the trash still counts against the quota. Deleting files to make room helps only once the
    trash is emptied.
  - What a file manager's hidden files (`.DS_Store`, `._…`), lock files (`~$…`) and the old copies of programs that save by
    deleting and renaming leave behind lands there too.
  - A **file replaced** by another that is moved or copied onto it over WebDAV does not go to the trash: it gets the new
    content and keeps the old as a version, with its links and whom it is shared with – as when it is saved directly. So
    programs that save by writing a new file and moving it over the old one leave nothing in the trash. If the file moved
    had earlier versions or links of its own, it goes to the trash with them.
  - A **folder replaced** over WebDAV, or a file replaced by a folder, goes to the trash. What is replaced in the trash is gone.
  - A **file replaced over JMAP** (`onExists` `replace`) goes to the trash with its versions, as a new file: its links and whom
    it was shared with by itself are gone. A folder replaced over JMAP is gone for good.

  A tenant may have it emptied after a number of days – the administration's settings,
  `kernoid tenant files-retention`, `PUT /v1/tenant/files-retention`, GraphQL `setFilesRetention`; the days count from
  when something went into the trash.

## Links

A **link** opens a file, or a folder with all below it, to anyone who has it – to view and download, without an
account. A link to a folder may also let people **add files** to it, or only that: a **drop box**, where they put
files in without seeing what is there. Whoever may share something may make links to it: in the web app (Link, "People
can"), or with kernoid's JMAP extension `https://kernoid.dev/jmap/file-links` (`FileLink/get`, `FileLink/set` with
`nodeId`, `mayRead`, `mayAdd`, `expires` and `password`); a link that adds needs the right to add to the folder.

- A link may expire and may have a **password**. The address is shown once, when the link is made – kernoid keeps
  only a hash of it –, and goes to `https://<instance domain>/app/link.html#<token>` (the session's
  `urlTemplate`); the token is in the part of the address browsers do not send.
- The page asks `GET /v1/links/<token>`, `…/nodes` and `…/download/<node>`; a password is given at
  `POST /v1/links/<token>/unlock`, whose access token opens the link for twelve hours. Ten wrong passwords in a quarter
  of an hour close the link for the rest of it.
- Files are added with `POST /v1/links/<token>/files?name=<name>` (the content as the body; `parent` for a folder
  below, where the link reads too). A name already taken gets a number – nothing is ever replaced through a link. What
  comes in belongs to the owner and counts against the owner's quota; set an expiry or a password on a link that adds.
  Whoever made the link gets an email naming what came in, once nothing more has come for two minutes.
- Removing the link, or the file or folder, ends it at once; so does deactivating the owner or the tenant.
- Every link is in the audit log of its owner (`account.file_link_added`, `account.file_link_removed`).

## Versions

A file that gets new content – also from another file moved or copied onto it over WebDAV – keeps what it had as a
version – the newest `files.versions_kept` (10 unless
configured). The web app lists them (Versions) for downloading and restoring; JMAP programs use kernoid's extension
`https://kernoid.dev/jmap/file-versions` (`FileVersion/get`) and restore by giving the file a version's `blobId`.
Versions count towards the quota.

## JMAP

Programs reach files through JMAP with the IETF draft
[JMAP File Storage](https://datatracker.ietf.org/doc/draft-ietf-jmap-filenode/) (`urn:ietf:params:jmap:filenode`),
revision 19 – a draft, which may still change – and JMAP Sharing's principals
([RFC 9670](https://www.rfc-editor.org/rfc/rfc9670)) to find people and groups.

- `FileNode/get` (with `fetchParents`), `FileNode/changes`, `FileNode/set` (with `onExists` `replace` or `rename`,
  `onDestroyRemoveChildren`, `compareCaseInsensitively`, `shareWith`), `FileNode/query` and `FileNode/copy` – from
  another store the caller reads, a directory with what it holds; with `onSuccessDestroyOriginal` a move, which needs
  `mayDelete` there; `Principal/get` and `Principal/query`.
- Content is uploaded as a blob (`/jmap/upload/<account>/`, streamed) and given to a file with its `blobId`; any blob
  the account may read will do – an attachment of an email, too. Downloads take ranges.
- **Large files in an upload session** (`https://kernoid.dev/jmap/upload-sessions`, KPR 0005, 5.1):
  1. `UploadSession/set` with `create` and the `size` and `type` of the whole. If there is no room for it, that is said
     here, before anything is sent.
  2. each part of `partSize` bytes – the last has the rest – with `PUT` to the capability's `uploadUrl`, numbered from 0, in
     any order. A part whose connection broke is sent again; `UploadSession/get` says which are `received`, also to
     go on after a restart.
  3. `UploadSession/finish` with the session's id: it answers the `blobId`. This takes as long as reading the file.

  A session is open for a day after the last part. A person has up to 32 of them in an account. The web app, the sync and
  the Rust SDK send files over 16 MiB (the sync over 8) this way.
- **Joining blobs:** JMAP Blob Management ([RFC 9404](https://www.rfc-editor.org/rfc/rfc9404),
  `urn:ietf:params:jmap:blob`) joins uploaded blobs – or ranges of them, and inline data – into one with
  `Blob/upload`, which stores all of it once more. `Blob/get` gives a blob's size, SHA-256 and (small) data,
  `Blob/lookup` the emails, mailboxes, threads and files that use it.
- **Into another account:** `Blob/copy` (RFC 8620, 6.3) copies blobs one may read into an account one may write in, without
  downloading them; they are uploads there, kept a day until something names them.
- `PUT /jmap/files/<account>/<node>` replaces a file's content directly; the `Content-Type` becomes its type.
- Names: up to 255 bytes, none of `/ < > : " \ | ? *` or control characters, not `.` or `..`; unique in their folder.
  At most 64 levels.

Logging in: the web app's login (a session), or HTTP Basic with the account's address and an app password – or its
password if it needs no second factor.

## WebDAV

File managers connect to `https://<instance host>/webdav/` with the account's login name – its address, or its
username or contact address where the tenant allows them – and an app password (or its password without a second
factor):

| Program | What to do |
|---|---|
| macOS Finder | Go → Connect to Server, `https://login.example.org/webdav/` |
| Windows Explorer | Map network drive, `https://login.example.org/webdav/` |
| GNOME Files, Dolphin | `davs://login.example.org/webdav/` |

The web app shows these settings, per system, under "Connect a file manager" in Files and on the account page.

`/webdav/` holds one folder per store: the account's own (by its address), each drive (by its name) and what others
share. Downloads – over JMAP and WebDAV, mail attachments too – carry `X-Content-Type-Options: nosniff` and a
sandboxing Content-Security-Policy, so an HTML or SVG file opened in the browser cannot run scripts on the instance's
origin (PDFs only may be framed by the web app, for its viewer). Uploads and downloads stream, locks keep two programs
from writing the same file, and a file written again keeps its earlier content as a version. Files and folders can be
copied and moved between stores – from one's own files into a drive, say – where the rights allow: reading there,
adding here, and for moving deleting there.

**Programs that save by renaming** – they write a new file beside the old one and move it over it – change the file as if they
had written into it: it keeps its links, whom it is shared with and its versions, and what it had becomes a version. This
needs the right to write the old file, and to add files to the folder and rename the new one. Programs that move the old file
away first, or delete it, make a new file each time: the old one keeps its links under its other name or in the trash, and the
new one begins without any.

## Limits and quota

- **Size:** a file takes at most `files.max_file_size` bytes (10 GiB unless configured); content is stored in parts
  of 8 MiB and never held in memory as a whole.
- **Uploads** nothing has taken yet belong to whoever made them. One person's in an account take together at most four times
  the largest upload, or 1 GiB if that is more; beyond it the oldest go first.
- **Quota:** files have a quota of their own, apart from mail: `kernoid account files-quota <ACCOUNT> <BYTES>`
  (`none` for the tenant's default) and `kernoid tenant files-quota <TENANT> <BYTES>` (`none` for no limit), or
  `PUT /v1/accounts/{id}/files/quota` and `PUT /v1/tenant/files-quota`. `GET /v1/accounts/{id}/files` shows what an
  account or a drive uses. Versions count; what someone adds to a shared folder counts against the folder's owner.
- **Content** is encrypted with the tenant's key before it goes to object storage.

{: .note }
OPEN: uploads that resume after the page is closed, searching inside PDFs and office documents, symbolic links; a
limit on what a link may add beyond the quota – except for the number of files, 500 an hour (`limits.link_uploads`).
