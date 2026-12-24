<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# kernoid-runner

Runs jobs of a program's queue on another machine: it asks the program for work, runs each job as a process or in a
container (podman or docker, without network unless the job asks), and sends back its output, its results and how it ended
([KPR 0018](https://github.com/kernoid/kernoid/blob/main/kpr/0018-jobs.md), 4). The program serves the other side with
[`kernoid-platform`](https://crates.io/crates/kernoid-platform) (`jobs::runner`). It needs no open port.

```sh
cargo install kernoid-runner
KERNOID_RUNNER_SECRET=… kernoid-runner --url https://ci.example.org/queue --issuer https://id.example.org \
  --client-id <service account> --project <project> --capability linux-arm64 --kind process,container --container-tool podman
```

It logs in as a service account of kernoid that holds the role `runner` of the program's project, or with a token the
operator hands out (`KERNOID_RUNNER_TOKEN`). A job's payload says what to run:

```json
{
  "image": "docker.io/library/alpine:3.22",
  "command": ["sh", "-c", "uname -a | tee system.txt"],
  "env": { "LANG": "C.UTF-8" },
  "timeout_seconds": 600,
  "results": ["system.txt"],
  "network": false,
  "memory": "512m",
  "cpus": "1.5"
}
```

A `process` has no `image`, and `network`, `memory` and `cpus` mean nothing to it. It runs as the runner's user and can read
what that user reads: for trusted work only. Every attempt has a directory of its own below `--work-dir`, removed with it; what
a runner that was killed left is removed by the next one that starts there.

The program's side, every option, a unit for systemd and what the fields mean: [Runners](https://kernoid.dev/runners/).

Licence: AGPL-3.0-or-later.
