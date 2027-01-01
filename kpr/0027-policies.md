<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0027 – Policies: what an administration allows, level by level

- **Type:** Standards
- **Status:** Implemented

## Abstract

This document defines the rules by which an administration bounds what people may do: whether links to files may be
made and how long they last, which files a browser shows, what may be uploaded, how long a login lasts, which ways of
logging in are allowed. A rule is declared once – its name, its kind, its default. It is set at levels: for the
installation, for a tenant, for one file store or space. A lower level can only make it stricter. One function computes
what is in force and which level made it so. Programs built on kernoid declare rules of their own, which appear in the
same administration and the same audit log.

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "MAY" and "OPTIONAL" are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

- **Policy:** one rule an administration can set, by its name: `links.max_days`. Its **declaration** says what it is;
  its **setting** is the value a level gives it.
- **Level:** who sets it, from the top: the **operator** (the instance), the **tenant**, a **place** of the tenant.
- **Place:** one file store – an account's or a drive's (KPR 0005, 2 and 12) – or one space (KPR 0012).
- **Effective:** what holds after all levels are applied. Its **origin** is the level that made it as strict as it is, or
  the default.

What a tenant chooses without somebody above having a say – its name, languages, registration (KPR 0003, 5) –, limits
that count (KPR 0021) and how long data is kept (KPR 0020, 6) are not policies. They keep the documents that own them.

## 1. Declarations

A declaration has a `name`, a `kind`, a `default`, the `levels` at which it can be set, and by language a `title` and
`about`, one sentence on what it does and what it does not. English is REQUIRED.

A name is `<area>.<rule>`: lower-case letters, digits and `_`, each part beginning with a letter. The areas of kernoid
are those of section 5. A policy of a program is `<program>.<rule>` or `<program>.<area>.<rule>` (section 7).

| Kind | Value | Stricter is |
|---|---|---|
| `allowed` | `true` or `false` | `false` |
| `required` | `true` or `false` | `true` |
| `at_most` | a whole number, or `null` for no bound | the smaller number |
| `at_least` | a whole number | the larger number |
| `one_of` | one of `words`, which are listed from the loosest to the strictest | the later word |
| `blocked` | a set of words | the union |
| `only` | a set of some of `words` | the intersection |

`at_most` and `at_least` name a `unit` (`days`, `hours`, `minutes`, `bytes`, `characters`, `count`) and the `least` and
`most` that can be set. A set of `only` MUST NOT be set empty; where the sets of two levels have nothing in common, the
upper level's holds.

## 2. Evaluation

What is in force is computed from the top:

1. The value begins as the default. Where the operator set the policy, its value takes the default's place – it alone
   may be looser than the default.
2. Each further level that set the policy gives the stricter of its value and the value so far.
3. The origin is the last level that changed the value; with none, the default.

A level MUST NOT be given a value that is looser than what holds above it: it is refused, and the answer names the
level above. When an upper level becomes stricter later, settings below it stay as they are and are bounded by step 2; when
it becomes looser again, they hold again. So a setting below never widens anything, whatever order changes come in.

There is one implementation: `kernoid_core::policy` in the kit, a pure function. The server, programs and apps use it.

## 3. Who sets

| Level | Setting | Reading |
|---|---|---|
| operator | `instance.manage` | `instance.read` |
| tenant, place | `policies.manage` | `directory.read` |

- A setting is the event `instance.policy_set` or `tenant.policy_set` with `policy` and `value`, taking it back
  `instance.policy_removed` or `tenant.policy_removed` with `policy`; a tenant's name the `place`, null for all of the
  tenant. So every change is in the audit log of its level.
- `policies` is the read model of both; a runtime reads rules from it alone. A setting its declaration can no longer
  read – another version declared it otherwise – is passed over, with a warning in the log.
- The others who may change a policy get a notice when somebody did (`policy.changed`, KPR 0019), where the
  installation runs notifications.
- The place of a store is an account or drive of the tenant, that of a space one the tenant's relay keeps. Its settings
  go with it.
- A change that would leave a tenant without an administrator who can log in MUST be refused (section 5.3).
- Every change is published on the feed of its tenant or instance, so that processes and programs hear of it.

## 4. Asking and showing

- `GET /v1/tenant/policies` and `GET /v1/instance/policies` answer each policy with its declaration, the value set at this
  level, what holds above it, what is in force, and the origin. `place=store:<id>` or `place=space:<id>` asks for a place.
- `PUT` and `DELETE …/policies/{name}` set and take back; `POST …/policies/{name}/preview` says what a value would mean
  without setting it: what would hold, and how many links it would close, shorten or narrow.
- GraphQL has the same, and so has the command line.

Whoever is bound by a rule is told which rule and whose: the problem `policy` (KPR 0024, 10.5) carries `policy` and
`origin`. An app SHOULD not offer what a rule refuses.

## 5. The policies of kernoid

### 5.1 Links

Of links to files (KPR 0005, 11.3), at every level including a place:

| Policy | Kind | Default | Does |
|---|---|---|---|
| `links.allowed` | `allowed` | `true` | Links can be made, and those there are open. |
| `links.expiry_required` | `required` | `false` | A link needs an end. |
| `links.max_days` | `at_most`, days, 1 to 3650 | `null` | A link ends at the latest so many days after it was made. |
| `links.password_required` | `required` | `false` | A link needs a password. |
| `links.download` | `allowed` | `true` | Links may let people save files. |
| `links.drop_box` | `allowed` | `true` | Links may let people add files. |

- **Making:** a link the rules do not allow is refused. One without an end, where `links.max_days` holds and an end is not
  required, gets the latest end allowed.
- **Opening:** the rules in force when a link is opened decide, not those of when it was made. A link without the password it
  needs is closed; one without an end ends `links.max_days` after it was made, and is closed if an end is required and
  none follows; what a link may no longer do – add, save – it does no longer. A link that may do nothing is closed.
- **Who makes one** through JMAP learns the rules in force from `FileLink/get` (`rules`), and of each link whether it is
  `open`, when it `ends` and which policy it is `closedBy`.
- A closed link is not removed. When the rule is taken back, it opens again.
- Whoever opens a closed link learns that there is no such link, as with one that expired.
- **Viewing without saving** (`mayDownload` false): files that a browser shows in place are shown, others are not sent. This
  keeps honest people from keeping copies; it is no protection against others, for what a browser shows it has.

### 5.2 Files

At every level including a place:

| Policy | Kind | Default | Does |
|---|---|---|---|
| `files.active_content` | `one_of` `show`, `download`, `hide` | `download` | What becomes of files that can carry programs: HTML, SVG and other XML. |
| `uploads.max_bytes` | `at_most`, bytes | `null` | The largest file taken; the configuration's bound holds besides. |
| `uploads.blocked_types` | `blocked` | none | Files of these endings (`.exe`) and media types (`application/x-msdownload`, `video/*`) are not taken. |

- `download`: the browser saves such a file and never shows it. `show`: HTML is written anew by kernoid-markup, without
  scripts, forms or anything from elsewhere, and shown as a page in a sandbox; other types are shown as plain text. HTML larger than 4 MiB is only saved. The file is
  never sent as it is to be shown. `hide`: people with a link do not get such files; people who log in save them.
- Which types are shown at all is one list, `kernoid_core::media`: the usual types of images, sound and video, PDF and plain
  text – no playlists, which name other files to load. Programs take it from there. The type is read strictly and written anew
  (`MediaType`): what decides and what is sent are the same. What is not exactly one type is sent as `application/octet-stream` and
  only saved; against `uploads.blocked_types` it counts as every type it names.
- A file is checked by its name and its media type when it is written, renamed, given another type, copied or
  moved into a store – over JMAP, WebDAV and links alike. Files already there stay. What is refused answers the problem `policy` or
  JMAP's `forbidden` with `policy` and `origin`; a file that is too large answers 413 over HTTP.
- The name and type are what the sender says. This keeps mistakes out, not somebody who means to get a file in; for that there is the malware scan
  (KPR 0005, 5).
- kernoid does not see the content of spaces. Of a space's rules the programs on its devices keep to what is stored, and the server
  that opens a link to what is shown (section 7).

### 5.3 Logging in

For the operator and the tenant:

| Policy | Kind | Default | Does |
|---|---|---|---|
| `sessions.max_hours` | `at_most`, hours, 1 to 720 | 720 | A session ends at the latest so long after the login. |
| `sessions.idle_minutes` | `at_most`, minutes, 5 to 43200 | `null` | A session ends when nothing was done with it for so long. |
| `passwords.min_length` | `at_least`, characters, 12 to 128 | 12 | The shortest new password. |
| `passwords.refuse_guessable` | `required` | `true` | New passwords must not be easy to guess (below). |
| `login.methods` | `only` `password`, `passkey`, `provider`, `credential` | all | The ways to log in. |
| `login.second_factor` | `required` | `false` | Everybody needs a second factor. |
| `app_passwords.allowed` | `allowed` | `true` | Programs may log in with passwords of their own. |

- Session rules hold for sessions there are, from the moment they are set. Use is noted at most once a minute: any request
  with the session, an app's token renewed within it. An open window that asks by itself counts as use.
- Password rules are looked at when a password is set; passwords of links keep their own minimum (KPR 0005, 11.3). Easy to guess
  is the person's name or address, also with digits or signs around it; a piece of up to four characters repeated; and a
  sequence of the alphabet, the digits or a row of the keyboard. Where the configuration names a list of leaked passwords
  (`login.leaked_passwords`), a new password in it is refused. The list is a file of the installation; nothing about a password leaves it.
- `login.methods` is about the first step of a login; a way that is not allowed is refused at the login; sessions there are go on. A change is refused when no
  active administrator of the tenant would have an allowed way left, or none of the instance, who may live in the tenant. While a way is
  left out, the last administrator with an allowed one cannot lose it either: removing the passkey or the link to a provider, the role
  or the account is refused. Switching a provider off is not, as that may have to happen at once; the command line sets the rule back.
- `login.second_factor` works as the tenant's own switch with its period of grace (KPR 0003, 12); whichever asks for it holds.
- App passwords that exist do not work while they are not allowed; they are not removed. Programs that take a person's own
  password take it still, unless `login.methods` is without `password`.

### 5.4 Mail

| Policy | Kind | Default | Does |
|---|---|---|---|
| `mail.forwarding` | `allowed` | `true` | Mail scripts may pass mail on to addresses outside the tenant. |

Where it is not allowed, a mail a script would pass on outside stays in the mailbox. What people send themselves is not
bounded by it.

## 6. Looking over

- `GET /v1/tenant/links` lists every link of the tenant – whose, by whom, until when, and whether the rules let it
  open –; the name of what it opens is told for drives only, not how people call their own files. `DELETE /v1/tenant/links/{id}` removes one (`policies.manage`).
- `GET /v1/tenant/security` names what is weaker than it could be, each with the policy that changes it: administrators
  without a second factor, a single administrator, no second factor required, links without an end or a password, app
  passwords, mail scripts that pass mail on, active accounts nobody used for 180 days. It names who has a role in the
  tenant – also through a group –, which, and whether with a second factor. It is computed when asked for; nothing is
  sent anywhere.

## 7. Programs

A program built on kernoid uses the same rules instead of its own:

- **Declaring.** A program declares its policies with their whole list: in kernoid's process with
  `embedded::Program::policies`, elsewhere with `PUT /v1/policies/declarations` as a service account with the project
  role `policies`. The first part of every name is the program's; a program MUST NOT declare under another's name or kernoid's
  areas. A project has one program's name, and a name one project; the program that builds kernoid in takes its name from
  a project that has it. A policy no longer declared is no longer shown; its settings stay and hold again when it is declared again. What a
  program that builds kernoid in declares holds for every instance of the process, else for the instance of the project.
- **Asking.** `GET /v1/policies/effective?tenant=…&place=…` – in the process `Embedded::policies` – answers
  kernoid's and the program's own policies as they are in force, each with its origin. Programs ask about the tenants
  that may use their project.
- **Hearing of changes.** The answer has an `ETag`. With `If-None-Match` and `wait` (seconds, at most 25) it is given as soon as
  something changed, or 304. In the process `Policies::changes` tells.
- **Without kernoid's accounts.** A program that logs people in elsewhere has no tenant here. It takes `kernoid_core::policy` with layers
  of its own – its configuration for the operator, its space's settings for the place –, and `policy::links` for what a link may do.
- **Devices that were offline.** A link made on a device that did not know the newest rule is bounded where it is opened:
  the server that serves it MUST apply the rules in force then. A device SHOULD apply the rules it last knew, and
  say so when it could not ask.

## Security considerations

- Rules are kept by the server on every way in. What an interface hides is only for clarity.
- Settings bound from above hold even if a lower level's event was written first or by an older version.
- A process that cannot read the rules does not act as if there were none: the request fails.
- Who may set a tenant's rules cannot widen what the operator allows, and learns from a refusal only the operator's value, which it
  may read anyway.
- A link's answers do not tell strangers about rules.
- Declarations come from programs: their texts are shown as plain text, their number and length are bounded (100 policies a program,
  1000 characters a text).

## Open questions

- Whether the owners of a space or store may set rules of their place themselves, below the tenant's.
- Ending accounts nobody uses by itself: section 6 shows them only.

## References

- KPR 0001, KPR 0003, KPR 0005, KPR 0012, KPR 0020, KPR 0021, KPR 0024
