---
title: Folders without a server
nav_order: 5.96
permalink: /peer-sync/
---

# Folders without a server

`kernoid-tui sync` keeps a folder in step among two or more of your machines, directly from one to the other: no kernoid
installation, no account, no third machine. The machines need one thing, an address at which at least one of them is
reached – in your local network, or in a VPN such as WireGuard or one built on it (Tailscale, Headscale, NetBird …). Contents and
names travel encrypted, also inside the VPN, and only devices you let in can read them.

{: .warning }
> New in 0.10. The protocol ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md), 16 to 22) has not
> been reviewed independently. Do not open its port to the internet, and keep a backup: a folder in step is not one – what
> is deleted on one machine is deleted on all.

## Two machines

Say `desk` has the address `100.64.0.1` in your VPN and `laptop` has `100.64.0.2`. Both have `kernoid-tui`
([Terminal app]({{ '/tui/' | relative_url }})).

**1. On `desk`,** begin with the folder, which may have something in it already. `--listen` is the machine's own address in the
VPN with a port of your choice – not `0.0.0.0`, which would be every network the machine is in:

```sh
kernoid-tui sync found ~/Shared --name Shared --device desk --listen 100.64.0.1:7420
kernoid-tui sync run ~/Shared
```

`run` stays in the foreground and says what it does. Leave it running.

**2. On `desk`, in another terminal,** make an invitation. It is for one device, works once and for a day; whoever has it can come in, so
send it over a channel you trust:

```sh
kernoid-tui sync invite ~/Shared --access full
```

`--access full` lets the laptop remove devices, and invite new ones once `desk` is gone – sensible for a machine of your
own: with only one such device, losing it means nobody can manage the space any more. The default is `write`; there is also `read`.

**3. On `laptop`,** take the invitation (paste it when asked) and run:

```sh
kernoid-tui sync join ~/Shared --device laptop
kernoid-tui sync run ~/Shared
```

That is all. The laptop reaches the desk at the address in the invitation, and one direction is enough: changes travel both ways at once.
What is in the laptop's folder already is merged; files with the same name and content are recognised, different ones are both kept.

If the other machine is reached by a name, say so when inviting: `--at desk.example.internal:7420`.

**Check it** with `kernoid-tui sync status ~/Shared` on either machine: the devices, and who is connected.

## As a service

With systemd, as `~/.config/systemd/user/shared-folder.service`:

```ini
[Unit]
Description=The folder Shared, kept in step
After=network-online.target

[Service]
ExecStart=%h/.local/bin/kernoid-tui sync run %h/Shared --quiet
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
```

```sh
systemctl --user enable --now shared-folder
loginctl enable-linger    # also while you are not logged in
```

`Restart=always` matters: if the VPN is not up yet, its address cannot be listened at, and `run` ends with an error. On macOS a launch agent
with `KeepAlive` does the same.

The program can be stopped at any moment, also with `kill -9` or by a power cut. What had arrived stays, and a large file goes on where it stopped.

## More devices

Invite each one from the device that lets others in – `status` marks it. Every device passes on what it has, so a phone and a laptop
that are never awake together meet through the desk. To have two devices reach each other without the desk, let one of them listen
(`join … --listen <its address>:7420`) and tell the other one:

```sh
kernoid-tui sync peer ~/Shared add 100.64.0.3:7420
```

An invitation for someone else's device is made with `--other-person`; they join with `--person <name>`.

## Removing a device

```sh
kernoid-tui sync remove ~/Shared laptop
```

on any device with full access. From the moment another device learns of it, it no longer talks to the removed one, and everything new is
encrypted with keys that one does not get. What it has, it keeps. A lost machine is removed like this from any other; if two devices
are cut off from each other meanwhile, the removal still holds once they meet.

A device cannot be moved to another machine by copying its files, nor restored from a backup while the original goes on: invite it anew.

## What happens when

| | |
|---|---|
| Both change a file while apart | The later change is the file. The other one is kept beside it as `name (conflict <date>)`, on all devices |
| Both make a file of one name | Both stay: the older one under the name, the other as `name (conflict <8 characters>)` |
| One deletes what the other changes | The changed file stays |
| Both make a directory of one name | It is one directory, with what is in both |
| The folder is gone, or empty and not the one it was (a disk that is not mounted) | Nothing is deleted elsewhere; `run` says so and waits. If you did empty it: `run --emptied` |
| Something was deleted by mistake | `trash` lists it, `restore` brings it back on all devices |

Not carried over: permissions, owners, symbolic links and other special files; names the system of a device cannot hold
(`run` leaves them out there). A folder is looked at every 3 seconds (`--every`); nothing watches it in between.

## Room on the disk

Next to the folder each device keeps every file encrypted once more, to hand it on: count on twice the size of the folder. That second
copy stays, because you may change or delete the file in the folder at any moment, while other devices are still fetching it.

On top of that come older versions and what is in the trash. **They are cleared after 30 days** – days on which the device was
at work and reached another one, so that a machine that was off or alone for long does not clear what only it has. Each
device does that for itself; the current files are never touched.

```sh
kernoid-tui sync usage ~/Shared          # what takes how much room
kernoid-tui sync keep ~/Shared 7         # shorter, on this device; or: forever
kernoid-tui sync clean ~/Shared          # now, on this device; only while another device is connected
```

**What the others put in has a limit** on each device: 100 GiB of contents and 1 GiB of names and versions, so that
nobody can fill your disk through the folder. What is beyond it stays with them; `run` and `status` say so. Nothing is
lost or deleted: it comes as soon as there is room, because you raised the limit or old versions were cleared. Your
own files do not count, and always go out. Set it to what this machine can spare:

```sh
kernoid-tui sync limit ~/Shared 20G              # of contents; or: none
kernoid-tui sync limit ~/Shared 200M --records   # of names and versions, with who may what
```

`trash` says of which files the content was cleared from this device; `restore` brings those back only on a device that still has it.
There is no command yet to bring back an older version of a file that is there. The list of what was
written (names, versions, not contents) is never cleared.

## What a device knows

Its keys and the encrypted contents are in `$XDG_STATE_HOME/kernoid/sync` (or `~/.local/state/kernoid/sync`), one directory per
folder, readable only by you, or where `--state` says. The keys in it are encrypted with one more key, whose place `--key` names with `found`,
`join` or `run`; `status` shows it:

| `--key` | |
|---|---|
| `system` (default) | In the system's key store: the keychain on macOS, the Secret Service on Linux (GNOME Keyring, KWallet), the Credential Manager on Windows. The service must run in your session, where that is unlocked |
| `file` | In the file `key` beside it, which only you can read. For servers, and chosen by itself if there is no key store. It does not help against someone who can read all your files: encrypt the disk |
| `passphrase` | Encrypted with a passphrase, asked for by every command that is not answered by a running `run`. For a service, put it into a file and name that with `--passphrase-file` or in `KERNOID_SYNC_PASSPHRASE_FILE` – with systemd: `LoadCredentialEncrypted=sync:…` and `Environment=KERNOID_SYNC_PASSPHRASE_FILE=%d/sync` (a user's services need systemd 256 for that) |

`kernoid-tui sync run ~/Shared --key passphrase` moves the key there. Folders set up before are taken over the same way when they are next used.
If the key is lost, so are this device's keys, not the folder: remove the device on another one, move its state directory away and invite it anew.
The databases with names, sizes and addresses are not encrypted.

On the network, others see that two addresses exchange data, when and how much. Someone who finds the port learns nothing about the
folder or its devices, except a device that was once in and is told that it no longer is. Every device you let in with write
access can fill the disks of the others up to the limit they have set. The full list is in KPR 0012, 22.

On Windows, `status`, `invite` and the other commands work only while `run` is stopped – but an invited device can only join while it
runs: make the invitation first, then start `run`. `clean` does not work there; `keep ~/Shared 0` clears everything old while `run`
is at work, until you set another number.
