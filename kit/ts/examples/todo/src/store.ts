// SPDX-License-Identifier: MIT
// The lists and tasks, and what can be done to them. The page shows a copy of what is at kernoid: every change is sent
// there first, and comes back with the next pull – as do the changes made on other devices.

import {
  type Id,
  type JmapClient,
  KernoidError,
  type Listener,
  type Patch,
  progressOf,
  SetError,
  type Synced,
  type Task,
  type TaskList,
} from "@kernoid/sdk";

export type Filter = "all" | "active" | "completed";

/** Said to be done: also what was cancelled is no longer to do. */
export function isDone(task: Task): boolean {
  return ["completed", "cancelled"].includes(progressOf(task));
}

export class TodoStore {
  readonly lists: Synced<"TaskList">;
  readonly tasks: Synced<"Task">;
  /** Something went wrong; shown until the next thing that goes right. */
  message: string | undefined;
  /** No connection: what is shown may be old. */
  offline = false;
  loaded = false;
  /** Is told after every change of anything above. */
  onChange: () => void = () => undefined;

  private listener: Listener | undefined;

  constructor(
    private readonly client: JmapClient,
    private readonly account: Id,
  ) {
    this.lists = client.sync("TaskList", account);
    this.tasks = client.sync("Task", account, {
      // Only what this app shows.
      properties: ["title", "progress", "participants", "taskListIds", "sortOrder", "created", "recurrenceRule"],
    });
  }

  /** Fetches everything and listens for changes from then on. */
  async open(): Promise<void> {
    this.listener = this.client.listen({
      types: ["TaskList", "Task"],
      onChange: () => void this.refresh(),
      onStatus: (status) => {
        // Back: a pull that failed meanwhile is made up for.
        if (status === "open" && this.offline) void this.refresh();
      },
    });
    await this.refresh();
  }

  close(): void {
    this.listener?.close();
  }

  /** Brings the copy up to date. */
  async refresh(): Promise<void> {
    try {
      await Promise.all([this.lists.pull(), this.tasks.pull()]);
      this.offline = false;
      this.loaded = true;
    } catch (error) {
      if (isUnreachable(error)) this.offline = true;
      else this.message = say(error);
    }
    this.onChange();
  }

  sortedLists(): TaskList[] {
    return [...this.lists.objects.values()].sort(
      (a, b) => Number(b.isDefault) - Number(a.isDefault) || a.sortOrder - b.sortOrder || a.name.localeCompare(b.name),
    );
  }

  tasksOf(list: Id, filter: Filter): Task[] {
    return [...this.tasks.objects.values()]
      .filter((task) => list in task.taskListIds)
      .filter((task) => filter === "all" || isDone(task) === (filter === "completed"))
      .sort((a, b) => (a.sortOrder ?? 0) - (b.sortOrder ?? 0) || (a.created ?? "").localeCompare(b.created ?? ""));
  }

  add(list: Id, title: string): Promise<boolean> {
    return this.change(() => this.client.create("Task", this.account, { title, taskListIds: { [list]: true } }));
  }

  rename(task: Task, title: string): Promise<boolean> {
    return this.update(task.id, { title });
  }

  complete(task: Task, done: boolean): Promise<boolean> {
    return this.update(task.id, { progress: done ? "completed" : "needs-action" });
  }

  remove(...tasks: Task[]): Promise<boolean> {
    return this.change(async () => {
      const destroy = tasks.map((task) => task.id);
      const result = await this.client.call("Task/set", { accountId: this.account, destroy });
      for (const [id, why] of Object.entries(result.notDestroyed ?? {})) {
        // Gone already, on another device: as was wanted.
        if (why.type !== "notFound") throw new SetError("Task/set", id, why);
      }
    });
  }

  addList(name: string): Promise<boolean> {
    return this.change(() => this.client.create("TaskList", this.account, { name }));
  }

  /** Removes a list with everything in it. */
  removeList(list: TaskList): Promise<boolean> {
    return this.change(async () => {
      const args = { accountId: this.account, destroy: [list.id], onDestroyRemoveTasks: true };
      const why = (await this.client.call("TaskList/set", args)).notDestroyed?.[list.id];
      if (why) throw new SetError("TaskList/set", list.id, why);
    });
  }

  private update(id: Id, patch: Patch<Task>): Promise<boolean> {
    return this.change(() => this.client.update("Task", this.account, id, patch));
  }

  /** Sends a change and fetches what became of it. False if it did not go through – `message` says why. */
  private async change(send: () => Promise<unknown>): Promise<boolean> {
    try {
      await send();
      this.message = undefined;
    } catch (error) {
      this.message = isUnreachable(error) ? "kernoid cannot be reached. Nothing was changed – try again." : say(error);
      this.onChange();
      return false;
    }
    await this.refresh();
    return true;
  }
}

function isUnreachable(error: unknown): boolean {
  return error instanceof KernoidError && error.kind === "unavailable";
}

function say(error: unknown): string {
  if (error instanceof SetError) {
    if (error.type === "notFound") return "This task is gone – it was deleted elsewhere.";
    if (error.type === "forbidden") return "You may not change this list.";
    if (error.type === "overQuota") return "There is no more room for tasks.";
    if (error.type === "invalidProperties") return `kernoid does not accept this: ${error.properties.join(", ")}.`;
  }
  return error instanceof Error ? error.message : String(error);
}
