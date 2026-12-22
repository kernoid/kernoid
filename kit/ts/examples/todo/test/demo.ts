// SPDX-License-Identifier: MIT
// The app with a kernoid in memory, to look at it without a server: `pnpm run demo` in the repository. `fake` in the
// browser's console is that kernoid – `fake.offline = true`, or `fake.put("Task", …)` as another device would.

import { bearer, JmapClient } from "@kernoid/sdk";

import { FakeKernoid } from "../../../test/fake";
import { TodoStore } from "../src/store";
import { mountApp } from "../src/view";

const fake = new FakeKernoid();
fake.put("Task", { id: "t1", title: "Read the KPRs", taskListIds: { l1: true }, progress: "completed" });
fake.put("Task", { id: "t2", title: "Write an app", taskListIds: { l1: true } });
Object.assign(globalThis, { fake });

const client = new JmapClient({ server: fake.origin, auth: bearer("good"), fetch: fake.fetch });
const store = new TodoStore(client, fake.account);
mountApp(document.querySelector<HTMLElement>("#app")!, store, async () => location.reload());
void store.open();
