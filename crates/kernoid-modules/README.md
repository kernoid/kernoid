<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# kernoid-modules

Modules of [kernoid](https://kernoid.dev): parts that connect it to one particular outside service. Each is compiled
in, off unless the configuration switches it on (`[modules.<name>] enabled = true`), and used per tenant once on.

The interface (`Module`, `Registry`, `Context`) is always here; each module is a feature:

| Feature | What it does |
|---|---|
| `clamav` | Scans stored content and mail through clamd (`INSTREAM`) |
| `jitsi` | Video conferences on a Jitsi server: rooms and the tokens kernoid issues for them |

Licence: AGPL-3.0-or-later.
