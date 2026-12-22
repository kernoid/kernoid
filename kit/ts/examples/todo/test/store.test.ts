// SPDX-License-Identifier: MIT
// The to-do list against a kernoid in memory (the SDK's own, kit/ts/test/fake.ts).
import { bearer, JmapClient, type Task } from "@kernoid/sdk";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { FakeKernoid } from "../../../test/fake";
import { isDone, TodoStore } from "../src/store";

let fake: FakeKernoid;
let store: TodoStore;
const titles = (filter: "all" | "active" | "completed" = "all") => store.tasksOf("l1", filter).map((task) => task.title);
const task = (title: string) => store.tasksOf("l1", "all").find((one) => one.title === title) as Task;

beforeEach(async () => {
  fake = new FakeKernoid();
  const client = new JmapClient({ server: fake.origin, auth: bearer("good"), fetch: fake.fetch });
  store = new TodoStore(client, await client.account("urn:ietf:params:jmap:tasks"));
  await store.open();
});
afterEach(() => store.close());

it("adds, completes, renames, filters and removes", async () => {
  expect(await store.add("l1", "Milk")).toBe(true);
  expect(await store.add("l1", "Bread")).toBe(true);
  await store.complete(task("Milk"), true);
  expect(isDone(task("Milk"))).toBe(true);
  expect(titles("active")).toEqual(["Bread"]);
  expect(titles("completed")).toEqual(["Milk"]);
  await store.complete(task("Milk"), false);
  await store.rename(task("Bread"), "Rye bread");
  expect(titles("active").sort()).toEqual(["Milk", "Rye bread"]);
  await store.remove(task("Milk"), task("Rye bread"));
  expect(titles()).toEqual([]);
});

it("has lists, and removes one with what is in it", async () => {
  await store.addList("Garden");
  const garden = store.sortedLists()[1]!;
  expect(garden.name).toBe("Garden");
  await store.add(garden.id, "Water");
  await store.removeList(garden);
  expect(store.sortedLists().map((list) => list.name)).toEqual(["Tasks"]);
  expect(fake.all("Task")).toEqual([]);
});

it("shows what other devices do", async () => {
  await vi.waitFor(() => expect(fake.listening).toBe(1));
  fake.put("Task", { id: "x", title: "From the phone", taskListIds: { l1: true } });
  await vi.waitFor(() => expect(titles()).toEqual(["From the phone"]));
  fake.remove("Task", "x");
  await vi.waitFor(() => expect(titles()).toEqual([]));
});

it("keeps what it has without a connection, says so, and catches up", async () => {
  await store.add("l1", "Milk");
  const milk = task("Milk");
  fake.offline = true;
  expect(await store.add("l1", "Bread")).toBe(false);
  expect(store.message).toContain("Nothing was changed");
  await store.refresh();
  expect(store.offline).toBe(true);
  expect(titles()).toEqual(["Milk"]);
  fake.remove("Task", milk.id);
  fake.offline = false;
  // By itself: the listener connects again.
  await vi.waitFor(() => expect(store.offline).toBe(false), { timeout: 10_000 });
  expect(titles()).toEqual([]);
}, 15_000);

it("says why kernoid refused a change", async () => {
  await store.add("l1", "Milk");
  const milk = task("Milk");
  expect(await store.add("no such list", "Bread")).toBe(false);
  expect(store.message).toContain("taskListIds");
  fake.remove("Task", milk.id);
  expect(await store.rename(milk, "Oat milk")).toBe(false);
  expect(store.message).toContain("gone");
  // Removing what is gone already is no mistake.
  expect(await store.remove(milk)).toBe(true);
  expect(store.message).toBeUndefined();
});
