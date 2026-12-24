// SPDX-License-Identifier: MIT
// The app with a kernoid in memory, to look at it without a server: `npm run demo`. `fake` in the
// browser's console is that kernoid – `fake.offline = true`, or `fake.put("Task", …)` as another device would.

import { FakeKernoid } from "@kernoid/sdk/testing";

import { TodoStore } from "../src/store";
import { mountApp } from "../src/view";

const fake = new FakeKernoid();
fake.put("Task", { id: "t1", title: "Read the KPRs", taskListIds: { l1: true }, progress: "completed" });
fake.put("Task", { id: "t2", title: "Write an app", taskListIds: { l1: true } });
Object.assign(globalThis, { fake });

const store = new TodoStore(fake.connect(), fake.account);
mountApp(document.querySelector<HTMLElement>("#app")!, store, async () => location.reload());
void store.open();
