---
title: Web app
nav_order: 5.9
permalink: /app/
---

# Web app

kernoid brings its own web app for mail, calendar, tasks, contacts and files, served at `https://<instance domain>/app/` – the
instance's address itself (`/`) leads there. It uses the instance's login: whoever is logged in at `/login` is logged
in here, and someone who is not is sent to the login and back (`/login/account?next=/app/`).

| Part | What it does |
|---|---|
| Mail | mailboxes and folders of one's own – nested, renamed, moved, deleted (their emails go to the Trash; in a shared mailbox whose Trash one does not see, deleting is for good and asks first) –, the emails of each with search, reading – HTML emails as cleaned rich text, or in their original layout in a sandbox; either way without scripts, forms or remote images (no tracking) –, writing with formatting (bold, italic, lists, quotes, links; sent as HTML with the plain text alongside) and attachments, from the address chosen as default – each sending confirmed, and, if the account chose it, held 5 or 10 seconds
to be taken back; closing or leaving an email being written asks first, as nothing of it is kept –, replying with the email quoted, forwarding, flagging, deleting; several emails chosen with Ctrl/⌘ or Shift and moved by dragging them onto a folder; the Trash says how long it keeps emails and is emptied with one button (as Junk is); attachments shown in place like files, or downloaded; new mail appears without reloading – and, if switched on in the account, as a notification of the browser, also while the app is closed (Web Push, as long as the browser runs and one is logged in) |
| Calendar | the account's calendars and those shared with it, a month, a week or a day at a time; events with time or all day, repeating, a place, a video meeting, a description, attachments and participants – who are invited by email, and whose answers show; what others keep private in a calendar they share appears as busy, without more; one event of a series changed or deleted on its own, or the whole series, whose own values show then; an event moved to another calendar, also of another account, with what is attached to it; calendars shared with people and groups; invitations are answered here |
| Tasks | one's own task lists and those others share, as far as one may use them; made, renamed, shared, chosen as default and – after asking, with the number of tasks in them – deleted; "Today" gathers what is due or overdue in all of them. Tasks are typed in and kept with Enter, and have notes, a due date with or without a time, a priority, a reminder (on the page, as a notification of the browser, and by email if asked), subtasks, attachments and a repetition – of a task that repeats the next instance shows, and is ticked off alone; completing a task completes what is below it, moving it takes that along; what is completed is folded away and can be reopened; changes of others appear without reloading. A list can be made end-to-end encrypted, where the tenant allows it: its tasks show once the key is unlocked on the page, a task cannot be moved out of it or into it, and nothing in it reminds |
| Contacts | the address books' contacts with search; name, email, phone, organization, a note and a picture; sharing address books |
| Files | the account's own files, the tenant's drives and what others share, on the side; uploading with progress (also by dragging files onto the page – a file of the same name gets new content, the old one stays as a version), downloading, new folders, renaming, copying and moving to another store (own files, team folders, what others share), the trash – what is deleted in a store of others goes into theirs –, sharing folders with people and groups, links for people without an account (with expiry and password; the page they open shows, plays and downloads – and, for a folder, may take files: alongside the contents, or as a drop box), a file's versions with restoring; images, audio, video, PDFs and text shown in place (other files are downloaded); how to connect a file manager over WebDAV; an account with files and no mail sees only this |
| Administration | for administrators only, as their permissions allow (kernoid checks them on every request): the tenant's settings (name, second factor, logins, registration, services, quotas, retention), security (what could be stronger, [rules]({{ '/administration/' | relative_url }}#rules), every public link), domains with the DNS records mail needs, accounts (people, external accounts, shared mailboxes – with addresses, logins, password, second factors, services, quotas, access to mail and files, Sieve filters, mailboxes saved as and filled from mbox files (up to 128 MiB; larger ones with the CLI), sessions, logins of apps, app passwords, applications, linked providers), groups, team folders and who may use them, roles, projects and applications, identity providers, SCIM tokens; for instance administrators also the instance, its tenants (and working on any of them), instance roles, signing keys and the mail queue. Creating instances, the main key and ACME stay with the operator's [CLI]({{ '/cli/' | relative_url }}) |
| Account | a picture (PNG, JPEG or WebP, cut to a square in the browser; others in the tenant see it, everyone else initials), name, appearance (light, dark or as the system – also for the login – and comfortable or compact), the address emails come from, how long sent emails wait to be taken back, how long the Trash keeps them, the language of emails from kernoid, the vacation response, notifications on this device (new mail, reminders, notices) and, by kind of notice, whether it is pushed or emailed, password, second factors, services to log in with (providers linked and to link), recovery codes, app passwords and the settings for mail programs, calendars and file managers, applications, logins of apps, sessions (see [Login]({{ '/login/' | relative_url }})) |

Files are attached to events and tasks by choosing or dropping them, up to 20 for each, and kept when it is saved. Pictures,
PDFs, sound, film and text are shown in place; anything else – web pages and SVG drawings too – is only downloaded. Where the
browser has no viewer for PDFs, as on many phones, the app draws the pages itself, without search and selection. What is attached to
one event of a series belongs to that one alone. Whoever may only read sees and downloads the files. Encrypted calendars, task
lists and address books take neither attachments nor pictures: kernoid keeps files with what it can read.

The bell in the bar holds the [notifications]({{ '/notifications/' | relative_url }}): how many are unread, and the
inbox – opening what a notice points to, marking read, deleting. Notices sealed for a program are left to that program.

The app talks to kernoid through JMAP ([Mail]({{ '/mail/' | relative_url }}),
[Calendars, tasks and contacts]({{ '/calendars/' | relative_url }}), [Files]({{ '/files/' | relative_url }})) – the account
and the administration through the [REST API]({{ '/api/' | relative_url }}) –, in German or English as the browser
prefers. It is free software under the AGPL like the server (`web/app`), built with [Svelte](https://svelte.dev) and
TypeScript, built into kernoid, and can be installed as an app from the browser. Its icons are
copied from [Lucide](https://lucide.dev) (ISC), its typeface IBM Plex Sans (OFL, served by kernoid itself), its editor
[TipTap](https://tiptap.dev) (MIT).

## End-to-end encryption

On the account page (End-to-end encryption) the app makes the account's OpenPGP key – post-quantum, or compatible
with older mail programs – in the browser and shows a recovery code once; kernoid keeps only copies of the secret key
the browser protected ([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md),
see [Mail]({{ '/mail/' | relative_url }})). The key is unlocked per page – with a passkey that can (its PRF extension;
"Unlock with a passkey from now on" adds one) or with the recovery code – and is gone when the page closes. *Replace my key* makes
a new one after a recent login. The new recovery code is shown first, and nothing changes before it is kept. It then opens the earlier key, too, if
that was unlocked; an earlier key that was not unlocked keeps its old code and its passkeys. Keep old codes, too: they may open earlier keys. A passkey
taken away here, or removed from the account, unlocks none of the keys, earlier ones included; the app says before which keys only the recovery
code opens then. Mail can be encrypted as it arrives only once the key is unlocked,
so that it is one the person can open. Unlocked:

- Encrypted emails show their subject and preview in the list and read as usual; their text and attachments are
  decrypted and read in the browser, never sent back. Attachments are saved, not opened in the app.
  The sender shown is the one the email was delivered from; if it names another one inside the encryption, the app
  warns, and a reply does not go there.
- An email to recipients who all have keys (other accounts with one, or addresses whose domain publishes them in a Web
  Key Directory) goes out end-to-end encrypted and signed – the writing window says whether it will – and its copy in
  Sent is encrypted to the sender. If it said so and a recipient turns out to have no key, nothing goes out until you
  agree to send it without. Files attached stay in the browser until then.

The encryption itself is kernoid's library `kit/crypt` with its feature `openpgp` (rpgp) as WebAssembly, loaded only when it is needed; the app's
policy allows WebAssembly (`'wasm-unsafe-eval'`) and decrypted images and media (`blob:`), never decrypted pages.

{: .note }
OPEN: previews of office documents (an
office suite is planned as a module).
