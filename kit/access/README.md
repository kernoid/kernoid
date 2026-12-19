<!-- SPDX-License-Identifier: MIT -->
# kernoid-access

Who may do what to which object: subjects related to objects by tuples, and a program's schema that derives
permissions from them – unions, intersections, exclusions, relations followed from object to object, subject sets,
with times tuples count in, rules about who may give a right, assertions, verifiable proofs of a decision and
capabilities (links that carry a right, attenuable offline). The evaluation is pure and synchronous over a store the
caller answers, and runs sans-IO for async callers: the same on a server (`kernoid-grants`, PostgreSQL) and on a
device (tuples from a space's log).

The design is [kernoid's RFC 0016](https://github.com/kernoid/kernoid/blob/main/rfcs/0016-access.md). Its core follows
Pang et al., *Zanzibar: Google's Consistent, Global Authorization System* (USENIX ATC 2019); the code is kernoid's own.

In kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
