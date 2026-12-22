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

**Room on the disk.** Next to the folder each device keeps every file encrypted once more, to hand it on, and with it all
earlier versions and what was deleted. They are not cleared yet: a folder with large files that change often is not a good fit.

## What a device knows

Its keys and the encrypted contents are in `$XDG_STATE_HOME/kernoid/sync` (or `~/.local/state/kernoid/sync`), one directory per
folder, readable only by you, or where `--state` says. **The keys in it are not encrypted themselves**, so that a service can start by itself: encrypt the disk.

On the network, others see that two addresses exchange data, when and how much. Someone who finds the port learns nothing about the
folder or its devices, except a device that was once in and is told that it no longer is. Every device you let in with write
access can fill the disks of the others. The full list is in KPR 0012, 22.

On Windows, `status`, `invite` and the other commands work only while `run` is stopped – but an invited device can only join while it
runs: make the invitation first, then start `run`.
