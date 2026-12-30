---
title: Roadmap
nav_order: 9.7
permalink: /roadmap/
---

# Roadmap

What kernoid does not do yet and is meant to do later – after 0.10.0, without dates or order. What a release brings is
in the [changelog](https://github.com/kernoid/kernoid/blob/main/CHANGELOG.md); what a
[KPR](https://github.com/kernoid/kernoid/tree/main/kpr) specifies and the code does not do yet is marked **OPEN**
there. What is not on this page and not in a KPR is not planned; a change begins with a proposal ([Contributing]({{
'/contributing/' | relative_url }})).

## The first stable release

1.0 is meant for production. Before it come:

- an external security audit, its results published
- stable data formats and a documented way from version to version
- the app for desktop and mobile, signed and in the app stores – which needs falkOSS incorporated, with developer accounts
  of its own
- documentation for operators, also on moving over from other systems

## Connections to other software

- Editing office documents in the browser, with an editor that speaks WOPI (a module).
- Help with moving in: mail, calendars, contacts, files and accounts from other services – Microsoft 365, Google
  Workspace and Active Directory, and any other over IMAP, CalDAV and CardDAV.
- Keys kept by an external key management service (a module).
- DNS records set automatically; with them wildcard certificates (DNS-01), and ACME Renewal Information.
- Hooks: an outside service that decides – before a login completes, before a message is accepted. Webhooks (KPR 0024,
  3) only tell. kernoid waits for the answer no longer than configured, then follows the policy set for that hook: allow
  or deny.
- A manifest for integrations: the events it receives, the hooks it answers, the rights it needs – so that a tenant's
  administrator sees what an integration may do before installing it.
- SCIM in the other direction: kernoid creates and removes accounts in connected services. SAML 2.0 for services that
  log in with kernoid and speak no OpenID Connect.
- An HTTP interface to access by relationships for programs in other languages.

## Accounts and federation

- A session lifetime set by the tenant's policy, within the instance's limits.
- An allow-list of authenticator models; custom profile data per tenant.
- Single logout for sessions an administrator ends (SOAP); kernoid's own SAML messages in the HTTP-POST binding.
- LDAP: `posixAccount` attributes, a cache of the tree for large tenants, a choice of who may read the directory.
- Service accounts that log in with a key instead of a secret (RFC 7523).

## Mail

- A learning spam filter and DNS block lists; DKIM2; DMARC aggregate reports.
- Warnings for mail still waiting after hours; who may write to a group; a catch-all address; slowing down address
  harvesting.
- Sieve: `regex`, `editheader`, `include`, `environment`, `ihave`, `mime`, `foreverypart`, `extracttext`, `spamtest`,
  `virustest`, `notify`, a `duplicate` that remembers; managing scripts over ManageSieve and JMAP.
- DKIM keys rotated on a schedule, retired ones removed; kernoid's own MTA-STS policy served.
- IMAP `COMPRESS`, `OBJECTID` and `PREVIEW`; renaming `INBOX`; finding parts of words; subscriptions of one's own to
  shared mailboxes.
- `ShareNotification`; changeable identities; search with word stems per language.
- Retention for other mailboxes than Trash and Junk.

## Calendars, contacts and tasks

- Alarms of events set off by the server, also by email, as those of tasks are (KPR 0004, 15).
- Rooms and devices that can be booked and answer invitations on their own.
- Answering an invitation through a link in the email; received messages in the scheduling inbox.
- The tenant's directory as a read-only address book; free/busy visible to the whole tenant.
- Assigning tasks between accounts of a tenant, once the IETF defines it.
- Default names in the tenant's language; attaching by `POST` over CalDAV (RFC 8607); JMAP `timeZones`.

## Devices without a server

- Finding devices in the local network, and adding one with a code shown on a screen.
- The folder without a server in the desktop and mobile apps.
- Calendars, contacts and tasks of a space (KPR 0004, 23) in kernoid's apps; today only programs built on the SDK have them.
- Taking such a space to a relay; a limit for what a member stores on the other devices.

## Files

- Search in PDF and office documents.
- Resuming an upload after the client restarted; `PATCH` for direct writes; `Repr-Digest` checked.
- Versions kept by time; versions of destroyed files; import and export of a whole store.
- Scanning content larger than the scanner takes; telling the owner of content found to be malware.
- Links that can show their address again; limits on downloads through a link.
- Quotas over mail and files together (RFC 9425); drives made by a tenant's members.
- Refusing names Windows reserves; extended attributes; default names in the tenant's language; further roles.
- Access for other programs over OAuth, narrower than all of an account's data.

## End-to-end encryption and spaces

- Links to files in a vault.
- A new key for encrypted calendars, task lists and address books when someone is taken out (KPR 0006, 7.1).
- Mail to people without a key, encrypted with a password, through a link.
- An encrypted search index kept by the apps; decrypting again when mail encryption is switched off.
- Post-quantum signatures in TLS, JOSE, X.509 and DKIM, once the standards and clients are there.
- Copies of a key kept in the device's key store; hashes of each release's web app published.
- Encrypted calendars: every recurrence rule in the web app; invitations encrypted to the participants.
- A new device that starts at a checkpoint instead of reading a space from its beginning.

## Notifications and push

- Push to iOS and Android through APNs and FCM with the operator's keys, or through a relay (KPR 0019, 11 and 12).
- Sealed notices opened by the web app and the apps; the inbox and its preferences in every client.
- The service `notifications` switched per tenant.

## Building blocks for programs

- Search in kernoid's own clients, on `kernoid-search`.
- Running untrusted jobs in a sandbox of the operating system; Kubernetes Jobs as an execution kind; results recorded
  as evidence.
- Evidence renewed before algorithms weaken (RFC 4998); qualified time stamps; stamps made by streams themselves;
  export manifests as evidence packages.
- Access: a cache of tuples; conditions beyond time; a check of all tuples after a new assertion.
- Jobs: the operator's functions in REST and GraphQL; the rest of kernoid's background work on the queue; background
  work on phones.
- Privacy: export and retention on devices.
- Limits: the meters KPR 0021 leaves open, an account's view of its own, a notice to administrators when one blocks an
  account.
- Moving the pictures of a taken-over identity into object storage.

## Digital credentials

- Presenting to a reader nearby (ISO/IEC 18013-5 over Bluetooth and NFC); requests from a QR code with the camera.
- kernoid's apps as a provider of the operating systems' Digital Credentials API; the authorization code flow, deferred
  issuance and registration certificates in the apps.
- Holder keys in a secure element of the device.
- Registration certificates as CWT; trusted lists checked by the apps.
- Logging in with a state's identity wallet, tested with real wallets.
