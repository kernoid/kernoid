// SPDX-License-Identifier: MIT
// What the page shows: plain elements, made by `h` and – the tasks – kept while they stay the same, so that a change
// from elsewhere does not take the text away from under someone who is typing.

import type { Id, Task } from "@kernoid/sdk";

import { type Filter, isDone, type TodoStore } from "./store";

type Child = Node | string | undefined | false;

/** An element with its properties and children. Text is text: nothing from a task is ever read as HTML. */
function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  properties: Partial<HTMLElementTagNameMap[K]> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const element = Object.assign(document.createElement(tag), properties);
  element.append(...children.filter((child): child is Node | string => child !== undefined && child !== false));
  return element;
}

export function mountMessage(root: HTMLElement, text: string, again?: () => void): void {
  const retry = again && h("button", { type: "button", onclick: again }, "Try again");
  root.replaceChildren(h("h1", {}, "To do"), h("p", { role: "alert" }, text), retry || "");
}

export function mountWelcome(root: HTMLElement, login: () => Promise<void>, text?: string): void {
  const message = h("p", { role: "status" }, text ?? "Your tasks are kept at kernoid.");
  const button = h("button", { type: "button", className: "primary" }, "Log in");
  button.onclick = async () => {
    button.disabled = true;
    try {
      await login();
    } catch (error) {
      message.textContent = `kernoid cannot be reached: ${String(error)}`;
      button.disabled = false;
    }
  };
  root.replaceChildren(h("h1", {}, "To do"), message, button);
}

export function mountApp(root: HTMLElement, store: TodoStore, logout: () => Promise<void>): void {
  let list: Id | undefined;
  let filter: Filter = "all";
  /** The list whose deletion waits for a second click. */
  let dropping: Id | undefined;

  const tabs = h("nav", { ariaLabel: "Lists" });
  const listName = h("input", { placeholder: "Name of the new list", ariaLabel: "Name of the new list", maxLength: 255 });
  const listForm = h("form", { hidden: true }, listName);
  const status = h("p", { role: "status" });
  const input = h("input", { placeholder: "What needs to be done?", ariaLabel: "New task", maxLength: 500 });
  const form = h("form", {}, input);
  const items = h("ul");
  const count = h("span");
  const filters = h("span", { className: "filters" });
  const clear = h("button", { type: "button" }, "Clear completed");
  const dropList = h("button", { type: "button" }, "Delete list");
  const shown = new Map<Id, { element: HTMLLIElement; as: string }>();

  form.onsubmit = async (event) => {
    event.preventDefault();
    const title = input.value.trim();
    if (!title || !list) return;
    // The text stays until it is saved.
    if ((await store.add(list, title)) && input.value.trim() === title) input.value = "";
  };
  listForm.onsubmit = async (event) => {
    event.preventDefault();
    const name = listName.value.trim();
    const before = new Set(store.lists.objects.keys());
    if (name && !(await store.addList(name))) return;
    list = [...store.lists.objects.keys()].find((id) => !before.has(id)) ?? list;
    listName.value = "";
    listForm.hidden = true;
    render();
  };
  listName.onkeydown = (event) => {
    if (event.key === "Escape") listForm.hidden = true;
  };
  clear.onclick = () => void (list && store.remove(...store.tasksOf(list, "completed")));
  dropList.onclick = () => {
    const current = list && store.lists.objects.get(list);
    if (current && dropping === current.id) void store.removeList(current);
    dropping = dropping === list ? undefined : list;
    render();
  };

  const newList = () => {
    listForm.hidden = false;
    listName.focus();
  };

  const render = () => {
    const lists = store.sortedLists();
    if (!list || !store.lists.objects.has(list)) list = lists[0]?.id;
    const current = list ? store.lists.objects.get(list) : undefined;
    const mayWrite = current?.myRights.mayWrite ?? false;

    tabs.replaceChildren(
      ...lists.map((one) => {
        const button = h("button", { type: "button", ariaPressed: String(one.id === list) }, one.name);
        button.onclick = () => {
          list = one.id;
          dropping = undefined;
          render();
        };
        return button;
      }),
      h("button", { type: "button", ariaLabel: "New list", onclick: newList }, "+"),
    );
    status.textContent = store.message ?? (store.offline ? "Offline – this may not be the latest." : "");
    status.hidden = !status.textContent;
    form.hidden = !mayWrite;

    const tasks = list ? store.tasksOf(list, filter) : [];
    const ids = new Set(tasks.map((task) => task.id));
    for (const [id, { element }] of shown) {
      if (ids.has(id)) continue;
      element.remove();
      shown.delete(id);
    }
    tasks.forEach((task, index) => {
      const as = JSON.stringify([task, mayWrite]);
      let item = shown.get(task.id);
      const editing = item?.element.classList.contains("editing");
      if (!item || (item.as !== as && !editing)) {
        const element = taskItem(store, task, mayWrite, render);
        item?.element.replaceWith(element);
        item = { element, as };
        shown.set(task.id, item);
      }
      if (items.children[index] !== item.element) items.insertBefore(item.element, items.children[index] ?? null);
    });

    const left = list ? store.tasksOf(list, "active").length : 0;
    count.textContent = store.loaded ? `${left} ${left === 1 ? "task" : "tasks"} left` : "Loading …";
    filters.replaceChildren(
      ...(["all", "active", "completed"] as const).map((name) => {
        const button = h("button", { type: "button", ariaPressed: String(name === filter) }, name);
        button.onclick = () => {
          filter = name;
          render();
        };
        return button;
      }),
    );
    clear.hidden = !mayWrite || !list || store.tasksOf(list, "completed").length === 0;
    dropList.textContent = dropping === list ? `Delete “${current?.name}” and its tasks` : "Delete list";
    dropList.hidden = !current?.myRights.mayDelete || current.isDefault;
  };

  store.onChange = render;
  const out = h("button", { type: "button", onclick: () => void logout() }, "Log out");
  root.replaceChildren(
    h("header", {}, h("h1", {}, "To do"), out),
    tabs,
    listForm,
    status,
    form,
    items,
    h("footer", {}, count, filters, clear, dropList),
  );
  render();
}

function taskItem(store: TodoStore, task: Task, mayWrite: boolean, render: () => void): HTMLLIElement {
  const title = task.title || "(no title)";
  const done = h("input", { type: "checkbox", checked: isDone(task), disabled: !mayWrite, ariaLabel: title });
  // Completing a task that repeats completes one day of it, which this example leaves to bigger ones.
  if (task.recurrenceRule) done.disabled = true;
  done.onchange = async () => {
    if (!(await store.complete(task, done.checked))) done.checked = !done.checked;
  };
  const label = h("span", { className: "title", title: mayWrite ? "Double-click to edit" : "" }, title);
  const edit = h("button", { type: "button", ariaLabel: `Edit ${title}` }, "✎");
  const remove = h("button", { type: "button", ariaLabel: `Delete ${title}` }, "×");
  remove.onclick = () => void store.remove(task);
  const element = h("li", { className: isDone(task) ? "done" : "" }, done, label, mayWrite && edit, mayWrite && remove);
  if (!mayWrite) return element;

  const begin = () => {
    if (element.classList.contains("editing")) return;
    const field = h("input", { value: task.title ?? "", ariaLabel: "Title", maxLength: 500 });
    let ended = false;
    const end = async (save: boolean) => {
      if (ended) return;
      ended = true;
      const text = field.value.trim();
      // Emptied means deleted, as in every such list.
      const saved = !save || text === task.title || (await (text ? store.rename(task, text) : store.remove(task)));
      if (!saved) {
        // Not saved: the text stays, to be tried again.
        ended = false;
        return;
      }
      element.classList.remove("editing");
      field.replaceWith(label);
      render();
    };
    field.onkeydown = (event) => {
      if (event.key === "Enter") void end(true);
      if (event.key === "Escape") void end(false);
    };
    field.onblur = () => void end(true);
    element.classList.add("editing");
    label.replaceWith(field);
    field.focus();
  };
  edit.onclick = begin;
  label.ondblclick = begin;
  return element;
}
