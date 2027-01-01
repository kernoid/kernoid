---
title: CLI reference
nav_order: 7
permalink: /cli/
---

# CLI reference

`kernoid` is the server and the operator's tool at once – one binary, the same in the container image. Every command
reads the [configuration]({{ '/configuration/' | relative_url }}) (`--config <file>` or `KERNOID_CONFIG`, overridden by
`KERNOID__…` environment variables), except `openapi`, `graphql-schema`, `licenses` and `relay-alone`. `kernoid <command> --help` describes
each one.

Operators work below the API: the CLI checks no roles. Changes it makes are events like any other, with the operator
as their creator. Secrets – passwords, keys – are read from standard input, never from arguments.

## Running

| Command | Effect |
|---|---|
| `kernoid serve` | runs the roles of this process (`api`, `worker`, `smtp`, `imap`, `ldap`) until SIGINT or SIGTERM |
| `kernoid migrate` | brings the database schema up to date with the owner role, grants the runtime role what it needs, then exits |
| `kernoid check-config` | reads the configuration and prints it, secrets hidden |
| `kernoid openapi` | prints the OpenAPI description of the REST API |
| `kernoid graphql-schema` | prints the GraphQL schema |
| `kernoid licenses` | prints the licences of what others made and is in the program, the web app and the login pages |
| `kernoid relay-alone …` | a relay by itself, in a file of SQLite: the commands of `kernoid-relay`, with a configuration of its own ([A relay by itself]({{ '/relay/' | relative_url }})); must be the first argument |

## Jobs

The background work of the role `worker` as jobs of kernoid's queue (KPR 0018).

| Command | Effect |
|---|---|
| `kernoid jobs list [--state <STATE>] [--kind <KIND>] [--limit <N>]` | the newest jobs; states `ready`, `running`, `done`, `failed`, `cancelled` |
| `kernoid jobs show <JOB>` | a job with its attempts and last error |
| `kernoid jobs retry <JOB>` | a failed or cancelled job runs again, its attempts counted anew |
| `kernoid jobs cancel <JOB>` | a waiting job ends; a running one is told and ends when its handler stops |
| `kernoid jobs schedules` | the schedules with their last and next run |
| `kernoid jobs pause <NAME>` / `kernoid jobs resume <NAME>` | a schedule makes no runs while paused |

## Webhooks

[Webhooks]({{ '/administration/' | relative_url }}#webhooks) of a tenant or an instance (KPR 0024, 3).

| Command | Effect |
|---|---|
| `kernoid webhooks types` | the types of events there are |
| `kernoid webhooks list <TENANT\|INSTANCE>` | the webhooks with state, address and types |
| `kernoid webhooks add <TENANT\|INSTANCE> <NAME> <URL> --event <TYPE>… [--off] [--stdin]` | makes one (`--event '*'` for all types); prints its id and its secret, once – or, with `--stdin`, takes the secret from standard input and prints the id alone |
| `kernoid webhooks set <WEBHOOK> [--name <NAME>] [--url <URL>] [--event <TYPE>]…` | changes it |
| `kernoid webhooks on <WEBHOOK>` / `off <WEBHOOK>` | sends again, also after it was failing / sends nothing |
| `kernoid webhooks new-secret <WEBHOOK> [--overlap <HOURS>] [--stdin]` | a new secret, printed once or taken from standard input; the former one signs beside it for 24 hours or as many as given |
| `kernoid webhooks test <WEBHOOK>` | sends a `webhook.test` |
| `kernoid webhooks deliveries <WEBHOOK> [--state <STATE>] [--limit <N>]` | what was sent in the last 30 days and what came of it |
| `kernoid webhooks redeliver <WEBHOOK> <DELIVERY>` | sends one that ended again |
| `kernoid webhooks remove <WEBHOOK>` | removes it with its log |

## `kernoid scim-target`

[Connected services]({{ '/federation/' | relative_url }}#connected-services) of a tenant: where kernoid keeps its people
and groups over SCIM 2.0 (KPR 0023, 9). The worker does what is asked for here.

| Command | What it does |
|---|---|
| `kernoid scim-target list <TENANT>` | the services with state and address |
| `kernoid scim-target show <SERVICE>` | the settings of one, and how it fares |
| `kernoid scim-target add <TENANT> <NAME> <URL> [--user <NAME> \| --client-id <ID> --token-url <URL> [--scope <SCOPES>]] [--everyone] [--delete] [--adopt] [--removal-limit <N>] [--map <ATTRIBUTE=SOURCE>]…` | connects one as a draft; the token, password or client secret comes from standard input |
| `kernoid scim-target set <SERVICE> [--name <NAME>] [--url <URL>] [--secret] [--everyone <BOOL>] [--delete <BOOL>] [--adopt <BOOL>] [--removal-limit <N>] [--map …]…` | changes it; `--secret` reads a new one from standard input, which another address needs |
| `kernoid scim-target assignments <SERVICE>` | the accounts and groups named for it |
| `kernoid scim-target assign <SERVICE> --account <ID>\|--group <ID> [--as-group]` / `unassign …` | names one, or takes it away |
| `kernoid scim-target preview <SERVICE> [--start]` | has the worker look at the service / prints what it found |
| `kernoid scim-target activate <SERVICE>` / `deactivate <SERVICE>` | switches it on – after a preview – or off |
| `kernoid scim-target objects <SERVICE> [--state <STATE>] [--limit <N>]` | the accounts and groups there, and how each fares |
| `kernoid scim-target reconcile <SERVICE>` | compares it with what should be there, now |
| `kernoid scim-target confirm-removals <SERVICE> <ACCOUNTS>` | lets a service that is held remove up to so many accounts |
| `kernoid scim-target remove <SERVICE>` | forgets it; the accounts there stay |

## Set-up

`kernoid bootstrap --host <DOMAIN> --domain <DOMAIN> --administrator <ADDRESS>` sets up an empty installation in one
step and one transaction: an instance reached under the host, a tenant with the mail domain – proven by the operator's
word –, and an administrator with `tenant_admin` and `instance_admin`, for whom it prints a link to set the password,
once, within 24 hours. If host and domain are there already it changes nothing, says what is there and succeeds; if only
one of them is, it refuses.

| Option | Meaning |
|---|---|
| `--instance-name`, `--tenant-name`, `--administrator-name <NAME>` | names; without, the host, the domain and the part of the address before the @ |
| `--service-account <NAME>` | also makes a service account with `instance_admin` and one secret, printed once |
| `--service-secret-expires <TIME>` | when that secret ends (RFC 3339), within a year; without, in 365 days |
| `--output <FILE>` | writes the link and the secret to this file, readable by its owner only; standard output then has the ids alone |
| `--json` | JSON: `created`, `instance`, `tenant`, `administrator`, `service_account`, and once `password_link` (`url`, `expires_at`) and `service_secret` (`id`, `secret`, `expires_at`) |
| `--link-token-file`, `--service-secret-file <FILE>`, `--service-account-id <ID>` | for deployments that store secrets before kernoid knows them: a token `kpl1.` or `kss1.` and 32 random bytes in base64url (43 characters). They are not printed. Run again, a secret or an id that is not the service account's is refused |

In the container `--output` needs a folder that is mounted and writable for kernoid's user
([Operations]({{ '/operations/' | relative_url }}#files-and-the-containers-user)); with Compose:

```sh
sudo install -d -o 65532 -g 65532 -m 700 setup
docker compose run --rm -v "$PWD/setup:/setup" kernoid bootstrap --host login.example.org --domain example.org \
  --administrator alice@example.org --output /setup/alice.txt
```

## Keys

| Command | Effect |
|---|---|
| `kernoid keys status` | counts everything sealed with the main key, kind by kind: with the current one, a previous one, or one that is not configured |
| `kernoid keys rotate <TENANT>` | adds a tenant's next key; new content is encrypted with it, older content stays readable |
| `kernoid keys rewrap` | seals all of it again with the current main key, after changing it; runs as the owner ([Operations]({{ '/operations/' | relative_url }})) |

## Instances

| Command | Effect |
|---|---|
| `kernoid instance add --name <NAME> --domain <DOMAIN>` | creates an instance reached under DOMAIN |
| `kernoid instance list` | |
| `kernoid instance rename <INSTANCE> <NAME>` | |
| `kernoid instance registration-tenant <INSTANCE> [<TENANT>]` | where people without an address of a tenant register (`none`: nowhere); without TENANT, shows it |
| `kernoid instance add-domain <INSTANCE> <DOMAIN>` | reaches the instance under another domain as well |
| `kernoid instance remove-domain <INSTANCE> <DOMAIN>` | not the primary domain |
| `kernoid instance set-primary <INSTANCE> <DOMAIN>` | the domain the issuer and links use |
| `kernoid acme status` | every instance domain with its certificate's end, or why ordering one failed; and whether a next key waits |
| `kernoid acme next-key <DOMAIN>` | makes the key that is to follow the certificate's – a renewal keeps it – and shows the TLSA records of both |
| `kernoid acme use-next-key <DOMAIN> [--force]` | has a certificate with the next key ordered, within the hour; refused while TLSA records are published without it, unless `--force` ([Operations]({{ '/operations/' | relative_url }}#certificates-from-an-acme-ca)) |
| `kernoid instance set-login-ui <INSTANCE> [URL]` | sends logins to a login UI of the instance's own; without URL, back to kernoid's |
| `kernoid instance set-passkey-rp-id <INSTANCE> <DOMAIN>` | binds passkeys to another RP ID; earlier passkeys stop working |
| `kernoid instance define-role <INSTANCE> <ROLE> --permission <P>…` / `delete-role <INSTANCE> <ROLE>` | instance roles of the instance's own |
| `kernoid instance grant <INSTANCE> --account <ID> \| --group <ID> --role <ROLE>` | assigns `instance_admin` or `instance_auditor` |
| `kernoid instance revoke <INSTANCE> --account <ID> \| --group <ID> --role <ROLE>` | the last `instance_admin` stays |
| `kernoid instance roles <INSTANCE>` | who holds which instance role |

## Tenants

| Command | Effect |
|---|---|
| `kernoid tenant add <INSTANCE> --name <NAME>` | creates a tenant; prints its id |
| `kernoid tenant list <INSTANCE>` | |
| `kernoid tenant rename <TENANT> <NAME>` | |
| `kernoid tenant deactivate <TENANT>` / `reactivate` | nobody of a deactivated tenant can log in |
| `kernoid tenant remove <TENANT> [--with-content]` | deletes a deactivated tenant for good, with everything it owns; **cannot be undone**. `--with-content` also one with active accounts, drives or projects |
| `kernoid tenant domains <TENANT>` | the tenant's mail domains, whether they are verified, and the TXT record of each |
| `kernoid tenant add-domain <TENANT> <DOMAIN>` | claims a mail domain; prints the TXT record that proves it |
| `kernoid tenant verify-domain <TENANT> <DOMAIN> [--trust]` | looks the record up; `--trust` marks the domain verified without DNS |
| `kernoid tenant remove-domain <TENANT> <DOMAIN>` | unless addresses use it |
| `kernoid tenant module <TENANT> <MODULE> --enabled <true\|false>` | switches a compiled-in module on or off for the tenant |
| `kernoid tenant service <TENANT> [<SERVICE> --enabled <true\|false>]` | the installation's services the tenant gets (`mail`, `calendars`, `files`, `relay`); switches one on or off for it – its accounts keep what they have |
| `kernoid tenant require-mfa <TENANT> --required <true\|false>` | requires a second factor for logins to applications |
| `kernoid tenant recovery-key <TENANT> < key.asc` | the tenant's recovery key for end-to-end encryption: an OpenPGP public key on standard input; its secret key stays with the administrators |
| `kernoid tenant e2e-policy <TENANT> [--mail <RULE>] [--vaults <RULE>] [--collections <RULE>] [--recovery <true\|false>]` | what the accounts may encrypt end to end, each `allowed` (unless given), `required` or `forbidden`; `--recovery`: secret keys can be recovered with the tenant's recovery key, which is set first |
| `kernoid tenant mfa-grace <TENANT> <DAYS>` | accounts without a second factor may log in without one for DAYS |
| `kernoid tenant login-policy <TENANT> --usernames <true\|false> --email-login <true\|false> [--password-reset <true\|false>]` | how the tenant's accounts log in; whether they may set a new password through their verified contact address (off if not given) |
| `kernoid tenant registration <TENANT> --allowed <true\|false> [--domain <DOMAIN>]…` | opens registration; the domains new accounts may take an address on |
| `kernoid tenant service-policy <TENANT> <mail\|calendars\|files> --assign <none\|native\|all\|with_mail> [--approval]` | who gets a service when an account is created; `with_mail`, only for `calendars`: whoever gets mail |
| `kernoid tenant mail-quota <TENANT> <BYTES>` | the mail quota of every account without its own; `none` for no limit |
| `kernoid tenant files-quota <TENANT> <BYTES>` | the files quota of every account without its own; `none` for no limit |
| `kernoid tenant mail-retention <TENANT> --trash-days <DAYS> --junk-days <DAYS>` | empties Trash and Junk after so many days; `none` keeps them |
| `kernoid tenant files-retention <TENANT> --trash-days <DAYS>` | empties the accounts' file trash after so many days; `none` keeps what is there |
| `kernoid tenant language <TENANT> de\|en\|none` | the language of the emails kernoid writes to accounts that chose none; `none` for English |
| `kernoid tenant mail-dns <TENANT>` | the DNS records the tenant's mail domains need (MX, SPF, DKIM, DMARC, TLSA) and whether they are published |
| `kernoid tenant dkim-rotate <TENANT> --domain <DOMAIN> [--algorithm rsa\|ed25519]` | a new DKIM key for the domain; it signs once DNS shows its record |
| `kernoid tenant grant <TENANT> --account <ID> \| --group <ID> --role <ROLE>` | assigns a tenant role, e.g. the first `tenant_admin` |
| `kernoid tenant revoke <TENANT> --account <ID> \| --group <ID> --role <ROLE>` | the last `tenant_admin` stays |
| `kernoid tenant roles <TENANT>` | who holds which role |

## Accounts

| Command | Effect |
|---|---|
| `kernoid account add <TENANT> <ADDRESS> --name <NAME>` | creates an account; ADDRESS is its login name, on a verified domain |
| `kernoid account add-shared <TENANT> <ADDRESS> --name <NAME>` | creates a shared mailbox: an account nobody logs in as |
| `kernoid account add-external <TENANT> --name <NAME> [--email <ADDRESS> [--verified]] [--username <NAME>]` | creates an account without an address of the tenant: for logins only – and files, if granted |
| `kernoid account username <ACCOUNT> <USERNAME>` | a username to log in with (`none` removes it); the tenant must use usernames |
| `kernoid account contact <ACCOUNT> <ADDRESS> [--verified]` | the contact address, any domain (`none` removes it); a verified one logs in |
| `kernoid account services <ACCOUNT>` | the account's services and their states |
| `kernoid account grant-service <ACCOUNT> <mail\|calendars\|files>` / `revoke-service` | grants a service – also a requested one – or takes it away |
| `kernoid account list <TENANT>` | with `person` or `shared` |
| `kernoid account rename <ACCOUNT> <NAME>` | |
| `kernoid account language <ACCOUNT> de\|en\|none` | the language of the emails kernoid writes for the account; `none` for the tenant's |
| `kernoid account password <ACCOUNT>` | sets the password, asked for on the terminal without echo, or read from standard input if that is a pipe or a file |
| `kernoid account password-link <ACCOUNT>` | prints a link with which the person sets the password, once, within 24 hours; an earlier link stops working |
| `kernoid account add-alias <ACCOUNT> <ADDRESS>` / `remove-alias` | |
| `kernoid account set-primary <ACCOUNT> <ADDRESS>` | makes an alias the login name |
| `kernoid account deactivate <ACCOUNT>` / `reactivate` | |
| `kernoid account remove <ACCOUNT>` | deletes a deactivated account for good – a person's, a shared mailbox, a service account; **cannot be undone** |
| `kernoid account check-login <INSTANCE> <ADDRESS>` | checks a password read from standard input |
| `kernoid account reset-second-factors <ACCOUNT>` | removes all TOTP, passkeys, recovery codes and app passwords; ends its sessions and logins of apps |
| `kernoid account app-logins <ACCOUNT>` | the account's [logins of apps]({{ '/login/' | relative_url }}#logins-of-apps) that are still good |
| `kernoid account end-app-login <ACCOUNT> <LOGIN\|all>` | ends one of them, or all |
| `kernoid account mail-quota <ACCOUNT> <BYTES>` | how many bytes the account's emails may take; `none` for the tenant's default |
| `kernoid account files-quota <ACCOUNT> <BYTES>` | how many bytes the account's files may take; `none` for the tenant's default |
| `kernoid account app-password add <ACCOUNT> <NAME>` | makes an app password for a mail program and prints it, once |
| `kernoid account app-password list <ACCOUNT>` / `remove <ACCOUNT> <ID>` | |
| `kernoid account add-service <TENANT> --name <NAME>` | creates a [service account]({{ '/login/' | relative_url }}#service-accounts): software acting on its own, with project roles or roles to administer; prints its id |
| `kernoid account service-accounts <TENANT>` | the tenant's service accounts |
| `kernoid account service-secret add <ACCOUNT> [--expires <TIME>]` | adds a secret for the client credentials grant (at most five; `--expires` in RFC 3339, needed – within a year – while the account holds an instance role) and prints it, once |
| `kernoid account service-secret add <ACCOUNT> --stdin` | takes the secret from standard input instead – `kss1.` and 32 random bytes in base64url – and prints its id |
| `kernoid account service-secret list <ACCOUNT>` / `remove <ACCOUNT> <ID>` | |
| `kernoid account show <ACCOUNT>` | name, address, username and contact address, and whether that is confirmed |

## Calendars and contacts

| Command | Effect |
|---|---|
| `kernoid collections list <ACCOUNT>` | the account's calendars, task lists and address books with their ids |
| `kernoid collections access <ACCOUNT>` | who may use them, at which level |
| `kernoid collections share <ACCOUNT> <COLLECTION> <GRANTEE> <LEVEL>` | grants an address or `$group` of the tenant a level: `freebusy`, `read`, `rsvp`, `write`, `admin` (address books: `read`, `write`, `admin`) |
| `kernoid collections unshare <ACCOUNT> <COLLECTION> <GRANTEE>` | removes the grant |
| `kernoid collections export <ACCOUNT> <COLLECTION>` | writes a calendar or task list as iCalendar or an address book as vCard to standard output, with attachments and pictures in it |
| `kernoid collections import <ACCOUNT> <COLLECTION> <FILE>` | stores the events or contacts of a file (`-` for standard input); one with a UID that is there already is replaced |

## Files and drives

| Command | Effect |
|---|---|
| `kernoid files drives <TENANT>` | the tenant's drives: file stores that belong to the tenant |
| `kernoid files add-drive <TENANT> --name <NAME>` | creates a drive; prints its id |
| `kernoid files directories <DRIVE>` | the drive's directories – id, parent, name –, without vaults and the trash |
| `kernoid files add-directory <DRIVE> <NAME> [--parent <DIRECTORY>]` | makes one, to share it; prints its id |
| `kernoid files drive <DRIVE>` | one drive: its name, whether it is active, its quota |
| `kernoid files update-drive <DRIVE> [--name <NAME>] [--active <true\|false>]` | changes a drive; what is not given stays |
| `kernoid files remove-drive <DRIVE> [--with-content]` | removes an empty drive with the grants on it; `--with-content` also destroys what it holds |
| `kernoid files access <ACCOUNT>` | who may use an account's files or a drive, and where |
| `kernoid files grant <ACCOUNT> <GRANTEE> <RIGHTS> [--node <DIRECTORY>]` | grants an address or `$group` of the tenant rights – letters of `randws` – on a folder, or on the whole store |
| `kernoid files revoke <ACCOUNT> <GRANTEE> [--node <DIRECTORY>]` | removes the grant |

## Relay

| Command | Does |
|---|---|
| `kernoid relay spaces <TENANT>` | the tenant's end-to-end encrypted spaces on this relay, newest first: id, program, founder, bytes, last written |
| `kernoid relay remove <TENANT> <SPACE>` | removes a space with everything it holds |
| `kernoid relay quota <TENANT> [--bytes <BYTES> \| --unlimited]` | what the tenant's spaces may take together: shown, or set |

## Privacy

Requests about what is kept of people, holds, retention and consents ([Privacy]({{ '/privacy/' | relative_url }})).

| Command | Does |
|---|---|
| `kernoid privacy kinds` | the kinds of data kernoid keeps about people |
| `kernoid privacy requests <TENANT> [--open]` | the tenant's requests |
| `kernoid privacy request <ACCOUNT> <KIND>` | asks to `export`, `erase`, `restrict` or `release`; **an erasure cannot be undone after its grace period** |
| `kernoid privacy withdraw <REQUEST>` | withdraws one that has done nothing final yet |
| `kernoid privacy export <REQUEST> <FILE>` | writes the archive of a finished export into a new file |
| `kernoid privacy erasures <TENANT>` | the records of finished erasures |
| `kernoid privacy holds <TENANT>`, `hold <TENANT> --account <ID>\|--kind <KIND>\|--object <ID> --reason <TEXT> [--end <TIME>]`, `lift <TENANT> <HOLD>` | holds: listed, set, lifted |
| `kernoid privacy erased-list`, `put-back-erased-list` | the lists of who was erased, printed to be kept before an older copy of the object storage is restored, and put back from standard input before `kernoid migrate` ([Operations]({{ '/operations/' | relative_url }}#restoring-with-compose)) |
| `kernoid privacy bring-back <ACCOUNT or TENANT>` | after restoring a backup, before `kernoid migrate`: takes an erased person or a deleted tenant off the list, so that they stay ([Operations]({{ '/operations/' | relative_url }})) |
| `kernoid privacy retention <TENANT> [<KIND> --minimum <DAYS> --maximum <DAYS>]` | how long kinds of data are kept; `none` for no such rule |
| `kernoid privacy periods <TENANT> [--grace <DAYS> --link <DAYS> --warn <DAYS> --export-due <DAYS> --erase-due <DAYS>]` | the periods of requests |
| `kernoid privacy own-requests <TENANT> [--erasure true\|false]` | whether people may ask for their own erasure |
| `kernoid privacy texts <TENANT>`, `publish <TENANT> <TEXT> --file <LANGUAGE>=<FILE> [--covers <WORD>]` | consent texts and their versions |
| `kernoid privacy consents <ACCOUNT>`, `consent <ACCOUNT> <TEXT> <VERSION> [--withdrawn] [--by <NAME>]` | what an account agreed to; records a decision |

## Limits

How much tenants and accounts may send ([Limits]({{ '/administration/' | relative_url }}#limits)).

| Command | Does |
|---|---|
| `kernoid limits list <TENANT>` | the tenant's limits: meter, scope, bound, count so far, who set it |
| `kernoid limits set <TENANT> <METER> <SCOPE> <MOST>` | sets `mail.sent` or `mail.recipients_refused` for `tenant`, `accounts` or an account's id; `none` for no limit. The tenant's administrators cannot change it |
| `kernoid limits remove <TENANT> <METER> <SCOPE>` | the next wider limit holds again |
| `kernoid limits blocks <TENANT>` | the accounts that may not send for now, and why |
| `kernoid limits block <ACCOUNT> [--until <TIME>]`, `unblock <ACCOUNT>` | stops an account's sending; lifts a block, whatever set it |

## Rules

What people may do, level by level ([Rules]({{ '/administration/' | relative_url }}#rules)). `<OF>` is the id of an instance or a tenant;
`--place store:<ID>` or `space:<ID>` names one file store or space of the tenant.

| Command | Does |
|---|---|
| `kernoid policies list <OF> [--place <PLACE>]` | each rule: its name, what is set here, what holds, the level it comes from |
| `kernoid policies set <OF> [--place <PLACE>] <NAME> <VALUE>` | sets a rule: `true`, `false`, a number, `none` for no bound, a word, or words separated by commas |
| `kernoid policies remove <OF> [--place <PLACE>] <NAME>` | takes a setting back: what holds above holds |
| `kernoid policies preview <OF> [--place <PLACE>] <NAME> <VALUE>` | what it would mean, and for how many links |
| `kernoid policies links <TENANT>` | every public link of the tenant, and whether it opens |
| `kernoid policies security <TENANT>` | what could be stronger, and who has a role |

## Mail

| Command | Effect |
|---|---|
| `kernoid mail mailboxes <ACCOUNT>` | the account's mailboxes with their counts; creates the default ones on first use |
| `kernoid mail import <ACCOUNT> <FILE> [--mailbox <ID or ROLE>]` | stores a message (an `.eml` file, or `-` for standard input) in the inbox or the given mailbox |
| `kernoid mail export <ACCOUNT> <DIRECTORY>` | writes every mailbox as an mbox file, with the keywords |
| `kernoid mail import-mbox <ACCOUNT> <FILE> [--mailbox <ID or ROLE>]` | stores the messages of an mbox file (or `-`) in the inbox or the given mailbox, with their keywords |
| `kernoid mail sieve list <ACCOUNT>` | the account's Sieve scripts; `*` marks the active one |
| `kernoid mail sieve put <ACCOUNT> <NAME> <FILE> [--activate]` | saves a script (`-` for standard input) after checking it |
| `kernoid mail sieve activate <ACCOUNT> <NAME>` / `deactivate <ACCOUNT>` | which script runs, or none |
| `kernoid mail sieve remove <ACCOUNT> <NAME>` | |
| `kernoid mail access <ACCOUNT>` | who may use the account's mail, with which rights |
| `kernoid mail grant <ACCOUNT> <GRANTEE> --rights <RIGHTS> [--mailbox <ID or ROLE>] [--send-as]` | grants access; GRANTEE is an address of an account or `$` and a group's name, RIGHTS letters of `lrswipkxtea` |
| `kernoid mail revoke <ACCOUNT> <GRANTEE> [--mailbox <ID or ROLE>]` | removes a grant |
| `kernoid mail queue [--limit N]` | the recipients of outgoing mail: state, tries, next try, last error |

## Projects and applications

| Command | Effect |
|---|---|
| `kernoid project add <TENANT> --name <NAME>` | creates a project; prints its id |
| `kernoid project list <TENANT>` | projects with their roles |
| `kernoid project set-role <PROJECT> <KEY> --name <NAME>` | adds a role to a project, or changes its name |
| `kernoid project authorizations <PROJECT>` | who holds which role, as it was given: accounts and groups |
| `kernoid project authorize <PROJECT> --account <ID> \| --group <ID> --role <ROLE>` | gives an account – a person or a service account – or a group a role of the project. `kernoid.access.read` lets a service account [read who has access]({{ '/administration/' | relative_url }}#programs-that-show-who-has-access) |
| `kernoid project unauthorize <PROJECT> --account <ID> \| --group <ID> --role <ROLE>` | takes it back |
| `kernoid app add <PROJECT> --name <NAME> [--redirect-uri <URI>…] [--public] [--post-logout-redirect-uri <URI>…] [--secret-stdin]` | registers an application; prints its client id and, for a confidential one, its secret – once; `--secret-stdin` takes one of your own (32 to 256 random characters). A public one needs a redirect URI; a confidential one without is an API that only checks tokens |
| `kernoid app add-saml <PROJECT> --name <NAME> --metadata <FILE>` | registers a service that speaks SAML 2.0 from its metadata (`-` reads standard input); prints its id and what the service needs to know of kernoid ([Logging in and directories]({{ '/federation/' | relative_url }}#services-that-speak-saml)) |
| `kernoid app show-saml <APPLICATION>` / `set-saml <APPLICATION> --settings <FILE>` | the SAML settings as JSON, and replacing them by such JSON (`-` reads standard input) |
| `kernoid app list <TENANT>` | |
| `kernoid app set-redirect-uris <APPLICATION> --redirect-uri <URI>…` | |
| `kernoid app set-post-logout-redirect-uris <APPLICATION> [--post-logout-redirect-uri <URI>…]` | |
| `kernoid app new-secret <APPLICATION> [--secret-stdin]` | replaces the secret of a confidential application; prints it once |
| `kernoid app remove <APPLICATION>` | removes an application with its secret, its tokens and the consents to it |
| `kernoid app end-logins <INSTANCE> [--tenant <TENANT>] [--application <APPLICATION> \| --on-device] [--dry-run] [--yes]` | ends every login of kernoid's own apps, or of the application named, in the instance or one tenant; with `--on-device` of all applications whose logins are answered to a program on the device (a private scheme, `localhost`, a loopback address), kernoid's own included: their tokens are gone at once, people log in again. App passwords are not affected (`kernoid account app-password`). Shows how many and asks first; `--dry-run` only counts, `--yes` does not ask (needed without a terminal) |
| `kernoid app deactivate <APPLICATION>` / `reactivate` | |
| `kernoid app require-mfa <APPLICATION> --required <true\|false>` | |
| `kernoid app set-options <APPLICATION> [--jwt] [--offline-access] [--consent-required] [--backchannel-logout-uri URI] [--frontchannel-logout-uri URI]` | what is not given is off |

Project roles, authorizations and everything else a tenant does for itself go through the
[API]({{ '/api/' | relative_url }}).

## Signing keys

| Command | Effect |
|---|---|
| `kernoid signing-key list <INSTANCE>` | |
| `kernoid signing-key add <INSTANCE>` | creates a key: published at once, signing only once activated |
| `kernoid signing-key activate <INSTANCE> <KID>` | signs with this key from now on; the one before stays published, inactive |
| `kernoid signing-key remove <INSTANCE> <KID>` | removes an inactive key whose tokens have expired |
| `kernoid saml-key list <INSTANCE> [--tenant <TENANT>]` | kernoid's SAML keys, or with `--tenant` those a tenant signs with as the identity provider of its services: id, state, SHA-256 fingerprint of the certificate |
| `kernoid saml-key add <INSTANCE> [--tenant <TENANT>]` | a new SAML key: in the metadata at once, signing only once activated |
| `kernoid saml-key activate <INSTANCE> <ID> [--tenant <TENANT>]` | signs with the waiting key from now on; the one before leaves the metadata |

## Digital credentials

What the [digital credentials]({{ '/credentials/' | relative_url }}) page describes, on the command line (KPR 0022,
12). Objects are read from JSON files in the shape of the REST API's.

| Command | Effect |
|---|---|
| `kernoid credentials keys <INSTANCE>` | the access and issuing keys with their state |
| `kernoid credentials add-key <INSTANCE> <access\|issuing>` / `key-request` / `import-chain` / `activate-key` / `remove-key` | a key's life: added waiting, its certificate request, the chain, activated, removed |
| `kernoid credentials trust <INSTANCE>` | the trust configurations |
| `kernoid credentials add-trust <INSTANCE> <FILE>` / `change-trust <INSTANCE> <ID> <FILE>` / `remove-trust <INSTANCE> <ID>` | |
| `kernoid credentials refresh-trust <INSTANCE> <ID>` | reads the trust configuration's trusted list now |
| `kernoid credentials issuer <TENANT>` / `set-issuer <TENANT> <FILE>` | the tenant's wallet attestation setting |
| `kernoid credentials purposes <TENANT>` / `add-purpose <TENANT> <FILE>` / `change-purpose <TENANT> <ID> <FILE>` / `remove-purpose` | purposes, with an optional registration certificate and registrar's dataset |
| `kernoid credentials types <INSTANCE> <TENANT>` / `add-type` / `change-type` / `remove-type` | credential types, `approval` for those that need it |
| `kernoid credentials offer <INSTANCE> <TENANT> <ACCOUNT> <TYPE> [--tx-code]` | an offer: prints the wallet's link and, with `--tx-code`, the transaction code the wallet has to ask for |
| `kernoid credentials offers <TENANT> [--account <ACCOUNT>]` / `withdraw-offer <TENANT> <ID>` | |
| `kernoid credentials deferred <TENANT>` / `approve <TENANT> <ID>` / `decline <TENANT> <ID>` | requests waiting for approval |
| `kernoid credentials issued <TENANT>` / `set-status <TENANT> <ID> <0\|1\|2>` | issued credentials; reinstate, revoke (for good) or suspend |
| `kernoid credentials status-lists <INSTANCE>` | the instance's status lists |
| `kernoid credentials links <ACCOUNT>` / `unlink <ACCOUNT> <LINK>` | credentials linked to an account for logging in |
