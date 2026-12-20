<!-- SPDX-License-Identifier: MIT -->
# kernoid-retention

kernoid's rules of privacy and retention as pure functions ([KPR 0020](https://github.com/kernoid/kernoid/blob/main/kpr/0020-privacy.md)):

- **erasable payloads** – personal data in a log entry sealed under a key of its subject and referenced by the hash of
  the sealed bytes, so that destroying the key erases it while the log, its hashes and its signatures stay valid;
- **retention** – minimum and maximum periods per kind of data, holds that turn erasure into restriction;
- **requests** – their due dates and the states of an erasure;
- **consents** – versioned texts, and who agreed or withdrew when;
- **holders** – the interface every service and program implements per kind of data it keeps
  (inventory, export, erase, restrict);
- **export archives** – ZIP with ZIP64 and kernoid's own deflate (RFC 1951, kernoid-base's), and the manifest of
  every entry.

No I/O but the archive writer's `std::io::Write`. Part of kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under
any licence may use it; the server side is the feature `privacy` of `kernoid-platform` (AGPL-3.0).
