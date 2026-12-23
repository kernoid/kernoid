<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0026 – Invitations: who may bring in whom

- **Type:** Standards
- **Status:** Proposed

## Abstract

This document defines who may invite others to something that has a host: an event or a series, a call, a calendar, a
task list or an address book. The host sets a policy – nobody, only with approval, or freely – with rules for persons,
groups and mail domains. Whoever may not invite can ask. Every official invitation is made and sent by the host's
server, so that nobody has to believe an invitation because of who passed it on. The document defines the policy, its
evaluation, the life of an invitation, and how it travels over JMAP, iTIP and to video meetings. Nothing of it is built
yet.

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "MAY" and "OPTIONAL" are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

- **Subject:** what somebody is invited to (section 1).
- **Host:** who decides about a subject: the organizer of an event, the owner of a collection, and whoever they made a
  co-host (section 2.4).
- **Inviter:** a participant who brings somebody in without being a host. **Invitee:** who is brought in.
- **Policy:** the rules of a subject about who may invite whom.
- **Proposal:** an inviter's request that the host bring somebody in.
- **Official invitation:** one by which the invitee becomes a participant, with an answer the host sees. Anything else
  that reaches somebody is a **copy**.

## 1. Subjects

| Subject | Host | Being invited means |
|---|---|---|
| event, or a series | its organizer | an attendee, with an answer (KPR 0004, 7) |
| one instance of a series | the organizer of the series | an attendee of that instance alone |
| call: the video meeting of an event, or one without an event | the event's organizer; without an event, who started it | may enter (section 6) |
| calendar, task list, address book | its owner | a grant at a level (KPR 0004, 9) |

A call that belongs to an event has no policy of its own: it follows the event's. Other things that are shared – files,
mailboxes, spaces – keep the rules of KPR 0005, KPR 0002 and KPR 0012.

## 2. Policy

### 2.1 Decisions

A policy answers one question: *may this inviter bring in this invitee?* There are three answers:

| Decision | Effect |
|---|---|
| `deny` | no official invitation, and no proposal either |
| `ask` | a proposal, which a host approves or declines |
| `allow` | an official invitation at once |

A host may always invite, whatever the policy says, within section 2.3.

### 2.2 Rules

A policy is a **default** decision and any number of **rules**. The default holds for every participant, however they
came in. A rule has

- **`by`** – whom it is about as inviters, and **`whom`** – as invitees. Each is one of:
  - `anyone`;
  - a **person**: an account, or an address;
  - a **group** of the host's tenant (KPR 0001, 7.4);
  - the host's **tenant**;
  - a **mail domain**, such as `example.org`; subdomains only where the rule says so;
- a **decision**;
- **`onward`**, false by default: whether it also holds for inviters who were themselves brought in by an inviter;
- **`limit`**, optional: how many persons one inviter may bring in under this rule.

**Evaluation** does not depend on the order of the rules. Of all rules that match both inviter and invitee:

1. if one says `deny`, the answer is `deny`;
2. else, if one says `allow` and its limit is not used up, `allow`;
3. else, if one says `ask`, or says `allow` with its limit used up, `ask`;
4. else, the default.

An inviter MUST be a participant of the subject at that moment, and MUST NOT have declined. The same function decides on
the server and shows people in advance what will happen (section 8).

**Who somebody is** has to be proven before a rule for a person, a group, the tenant or a domain matches:

- an **inviter** is an account of the installation, or the sender of an email that passed DMARC for the address (KPR
  0004, 7);
- a **domain** matches an account only through an address in a mail domain its tenant has proven (KPR 0001);
- an **invitee** is named by an address and nothing about it is proven. A rule about invitees therefore decides who may
  be *written to*; the answer, and entering a call, need the proof.

### 2.3 Defaults and bounds

- **The default is `ask`** for events and calls and `deny` for collections.
- A **collection** and a **tenant** MAY have a policy of their own. A new event takes a copy of its calendar's; without
  one, of the tenant's.
- A tenant MAY set **bounds**: a decision no policy may go beyond (`deny` before `ask` before `allow`), for invitees
  outside the tenant or for all. Bounds hold for hosts too, where they concern invitees outside the tenant.
- A changed policy holds for what comes after it. Persons already brought in stay.

### 2.4 Co-hosts

A host MAY make participants co-hosts. A co-host invites as the host does, approves and declines proposals, and removes
those who are not hosts; only the host changes the policy and names co-hosts. For an event a co-host is a participant
with the role `chair` (JSCalendar) whom the host marked so in the policy – the role alone, which others can write, gives
no right.

## 3. The life of an invitation

```text
proposed ──approve──▶ invited ──▶ accepted | tentative | declined
   ├─decline──▶ refused              └─host removes──▶ removed
   ├─withdraw─▶ withdrawn
   └─time─────▶ expired
```

An invitation record holds the subject, the invitee's address, the inviter, the state, when each step happened, who
decided, and – for a proposal – a message of up to 500 characters from the inviter to the host.

- **`allow` starts at `invited`;** `ask` at `proposed`. The policy is evaluated again when a proposal is approved only
  for the tenant's bounds: the approval itself is the host's decision.
- **A proposal** ends when the event does, and after 30 days at the latest.
- **Twice the same:** an invitee has at most one open invitation per subject. A second proposal for the same person adds
  the second inviter to it.
- **Refused and removed persons** are not brought in again by inviters: a proposal for them is answered as `ask`,
  whatever the rules say; if the host blocks the address for this subject, as `deny`.
- **Inviting oneself** is a proposal in which inviter and invitee are the same. It is possible only where the policy
  allows it (`self`: `deny`, `ask` or `allow`; the default is `ask` for events and calls and `deny` for collections).
- **Removing an inviter** does not remove those they brought in. The host is shown them and may remove them with it.

## 4. The host's server decides and sends

1. The inviter's program or server hands a proposal to the host's server.
2. That server evaluates the policy, in the transaction in which it writes the invitation.
3. If the answer is `allow`, or once a host approves, it adds the invitee to the subject and sends the official
   invitation **from the host's address**, as for anybody the host invited (KPR 0004, 7). The text names the inviter:
   "Bo invited you to an event of Ada".

An invitation passed on by anybody else is a copy, whatever it claims about permission. A copy changes no calendar by
itself; the person who gets it may add the event to their own calendar, which neither answers the host nor makes them a
participant. Consequently the rule that only the organizer changes an event (KPR 0004, 7) has no exception for inviters.

## 5. Protocols

### 5.1 JMAP

**`https://kernoid.dev/jmap/invitations`** is the capability; its name goes into the registry (KPR 0024, 10) when it is
built.

- **`Invitation/get`, `/changes`, `/query`, `/set`.** Hosts see all invitations of a subject, inviters their own,
  invitees those to themselves once they are `invited`. `create` proposes or invites; `update` of `state` approves,
  declines or withdraws. The result says which state the invitation is in, so that a program knows whether it invited or
  asked.
- **`InvitationPolicy/get`, `/set`** – for hosts. Everybody else reads only `myDecision`, the answer for themselves and
  an invitee they name (`InvitationPolicy/check`), never the rules.

JMAP for Calendars has two properties of an event for the same matter, and they stay true:

| Property | Is `true` if |
|---|---|
| `mayInviteOthers` | the default is `allow` and no rule and no bound says otherwise |
| `mayInviteSelf` | `self` is `allow` |

Setting one of them to `true` sets that; to `false`, the default or `self` becomes `ask` if it was `allow`. A program
that knows only these properties adds a participant to the event directly. The server takes that as an invitation: it is
kept if the answer is `allow`, and refused with `forbidden` otherwise. `hideAttendees` applies to inviters as to every
other participant.

The policy is stored beside the event, not in it: a CalDAV client that writes the event back without it changes nothing.

### 5.2 Between servers: iTIP

Nothing here needs kernoid on the other side.

- **A proposal** is a `COUNTER` (RFC 5546, 3.2.7) from the inviter to the organizer that differs from the event only in
  `ATTENDEE`s it adds. The host's server answers a refused one with `DECLINECOUNTER`, an accepted one with the `REQUEST`
  that all get whose copy changes. A `COUNTER` that changes anything else is not a proposal in the sense of this
  document.
- **A forwarded invitation.** An invitee who got a copy and answers it sends a `REPLY` as somebody the event does not
  name (RFC 5546, 3.2.2.6). The host's server takes it as inviting oneself: with `allow` they become an attendee with
  that answer and get a `REQUEST`; with `ask` it becomes a proposal; with `deny` a `CANCEL` says that they are not part
  of it.
- Who sent the message MUST be proven as section 2.2 says. Otherwise it is not applied.

## 6. Calls

- **An official invitation is the right to enter.** The server that gives out a call's access (module `jitsi`, KPR 0024,
  2) gives it to hosts and to participants who have not declined and were not removed.
- **Anybody else with the link** has invited themselves: `allow` lets them in, `ask` lets them wait until a host present
  lets them in, `deny` turns them away. Letting somebody in is for this call alone unless the host makes it an
  invitation.
- **During a call** the same policy says who may bring others in.
- A video service that cannot keep people waiting treats `ask` as `deny` for whoever has no account of the installation.
  **OPEN:** which of the waiting rooms of a self-hosted Jitsi can be used for it, and with which settings.

## 7. Calendars, task lists and address books

- An invitation to a collection is an offer of a grant at a **level** (KPR 0004, 9). The grant exists only once the
  invitee accepts; until then nothing is shown to them but the collection's name, its owner and the level.
- **An inviter offers at most their own level,** and never `admin`. Grantees with `admin` are co-hosts of the
  collection.
- Grants go to accounts and groups of the host's tenant (KPR 0004, 9). An invitee outside it is refused, whatever the
  policy.
- End-to-end encrypted collections (KPR 0006) need the key to be sealed to the invitee by a device that has it. `allow`
  therefore waits for such a device of the inviter, and an approval for one of the host's.

## 8. What people see

- **Before sending,** a program MUST say what will happen, in these terms: "invites Cleo", "asks Ada to invite Cleo", or
  "sends a copy; Cleo is not on the list". Forwarding the mail of an invitation offers the same choice.
- **The host** gets a notice for a proposal (KPR 0019; kind `invitation.asked`, collected per subject) and can approve
  or decline it from the notice, one by one or all. The kind `invitation.added` tells of those brought in without
  asking.
- **The inviter** is told how a proposal ended, not why, unless the host writes something.
- **Participants** see who brought somebody in wherever they see the participants.
- **Policies are chosen by name,** with rules as the second step: "Only I invite", "Others ask me", "Everybody in my
  organization invites", "Everybody invites".

## 9. Examples

| Wish | Policy |
|---|---|
| everybody of `example.org` may invite, others ask | default `ask`; `by` domain `example.org`, `whom` anyone, `allow` |
| the group "C-level" may invite anyone; the rest of the tenant only colleagues | default `ask`; `by` group C-level, `whom` anyone, `allow`; `by` tenant, `whom` tenant, `allow` |
| each may bring one guest | default `deny`; `by` anyone, `whom` anyone, `allow`, `limit` 1 (the second guest asks) |
| nobody from a competitor, whoever invites | add `by` anyone, `whom` domain `rival.example`, `deny` |

## Security considerations

- **No claim of permission is believed.** The only proof of an official invitation is that the host's server sent it. A
  permission that travelled with a forwarded message could be copied, or outlive the policy.
- **Invitations are mail to strangers.** Proposals and invitations by inviters count against meters of their own (KPR
  0021) per inviter, per subject and per host, besides those of mail. Proposed: 20 invitees per inviter and subject and
  100 a day per inviter; 500 open proposals per subject. An inviter's message is text, shown to the host alone, and
  never sent to the invitee.
- **An unproven address matches no rule** for a person, group, tenant or domain. A server without DMARC results decides
  `ask` at most for messages from outside.
- **Answers tell little.** A proposal's result does not say whether an address has an account, is blocked or was removed
  before.
- **Groups and domains** are evaluated when somebody invites, with the membership of that moment; leaving a group ends
  the right.
- **`onward` lets a circle grow** without the host. Programs SHOULD show it as what it is, and with it the `limit`
  applies along the whole chain, counted for the first inviter.
- **Erasure and export** (KPR 0020) cover invitation records: those a person made, and those about their address.

## Open questions

- Whether `ask` is the right default for events, or `deny` for tenants that wish so out of the box.
- How calendar programs in use answer a `COUNTER` that only adds attendees, and how they show a `CANCEL` to somebody who
  was never invited.
- Whether a series needs a policy per instance; the draft of JMAP for Calendars forbids it for its two properties.
- Whether the rules can be expressed with KPR 0016 instead of an evaluation of their own.
- Whether files, mailboxes and spaces should follow the same policy later.
- Rooms and devices as invitees that answer by themselves.

## References

- RFC 5545 – iCalendar; RFC 5546 – iTIP; RFC 6047 – iMIP
- RFC 7489 – DMARC
- RFC 8620 – JMAP; RFC 8984 – JSCalendar
- draft-ietf-jmap-calendars-26 – JMAP for Calendars
- KPR 0001, KPR 0002, KPR 0004, KPR 0005, KPR 0006, KPR 0012, KPR 0016, KPR 0019, KPR 0020, KPR 0021, KPR 0024
