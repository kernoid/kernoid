<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Tasks: the lists of the account and those shared with it, and what is to do in them. What is done is folded away; a
     task that repeats shows the instance that is next. -->
<script lang="ts">
  import { CalendarDays, ListTodo, Lock, Paperclip, Pencil, Plus, Repeat, Share2, Trash2, UsersRound } from "../ui/icons.js";
  import Icon from "../ui/Icon.svelte";
  import { changed, message, resource, touch, useJmap } from "../app.svelte.js";
  import { current as keyInUse, e2e, refresh as refreshE2e } from "../e2e/e2e.svelte.js";
  import Unlock from "../e2e/Unlock.svelte";
  import Failure from "../Failure.svelte";
  import { counted, locale, t } from "../i18n.js";
  import { attached } from "../ui/attachments.js";
  import { sure } from "../ui/sure.svelte.js";
  import { toast } from "../ui/toasts.svelte.js";
  import ListDialog from "./ListDialog.svelte";
  import ShareCollection from "../e2e/ShareCollection.svelte";
  import { TASKS } from "../jmap.js";
  import TaskDialog from "./TaskDialog.svelte";
  import {
    LEVELS,
    EMPTY,
    type Entry,
    type List,
    complete,
    countTasks,
    createTask,
    daysUntil,
    doneTasks,
    dueAt,
    dueToday,
    encrypted,
    findTask,
    listKey,
    listOf,
    local,
    mayWrite,
    openTasks,
    overdue,
    parentOf,
    removeList,
    repeats,
    setProgress,
    taskLists,
    tree,
    withheld,
    level,
    updateList,
  } from "./model.js";
  import { isLocked } from "./sealed.js";

  const TODAY = "today";
  const PAGE = 50;

  const jmap = useJmap();
  let now = $state(new Date());
  $effect(() => {
    const timer = setInterval(() => (now = new Date()), 60_000);
    return () => clearInterval(timer);
  });
  const day = $derived(now.toDateString());

  // Encrypted lists need the account's key unlocked on this page.
  void refreshE2e(jmap).catch(() => undefined);
  const lists = resource(() => changed("TaskList") + 1, () => taskLists(jmap));
  // Another day has other instances of what repeats.
  const open = resource(
    () => (lists.value ? { all: lists.value, version: changed("Task"), day, key: e2e.unlocked } : undefined),
    ({ all }) => openTasks(jmap, all),
  );

  let chosen = $state(remembered());
  function remembered(): string {
    try {
      return localStorage.getItem("kernoid.tasks.list") ?? "";
    } catch {
      return "";
    }
  }
  function choose(key: string): void {
    chosen = key;
    doneShown = false;
    limit = PAGE;
    try {
      localStorage.setItem("kernoid.tasks.list", key);
    } catch {
      // Not kept: the default list next time.
    }
  }

  const all = $derived(lists.value ?? []);
  /** The list on show; none with "Today". */
  const current = $derived(chosen === TODAY ? undefined : (all.find((list) => listKey(list) === chosen) ?? all[0]));
  /** Where a new task goes: the list on show, or from "Today" the default one. */
  const target = $derived(
    current ?? all.find((list) => list.isDefault && !list.shared) ?? all.find((list) => list.myRights.mayWrite && !encrypted(list)),
  );
  /** Encrypted, and not to be read on this page – or not known yet. */
  const shut = (list: List): boolean => encrypted(list) && (!open.value || isLocked(list));
  const mayAdd = $derived(Boolean(target?.myRights.mayWrite) && target !== undefined && !shut(target));

  const entries = $derived(open.value ?? []);
  const today = $derived(
    entries.filter((entry) => dueToday(entry, now) && listOf(all, entry)?.isVisible !== false && !withheld(entry, listOf(all, entry))),
  );
  const shown = $derived(tree(current ? entries.filter((entry) => listOf(all, entry) === current) : today));
  const count = (list: List): number => entries.filter((entry) => listOf(all, entry) === list).length;
  const late = (some: Entry[]): number => some.filter((entry) => overdue(entry, now)).length;

  let doneShown = $state(false);
  let limit = $state(PAGE);
  const done = resource(
    () => (doneShown && current && !shut(current) ? { list: current, limit, version: encrypted(current) ? open.value : changed("Task") } : undefined),
    ({ list, limit: most }) => doneTasks(jmap, list, most),
  );

  let error = $state<unknown>();
  let title = $state("");
  let adding = $state(false);
  let editing = $state<{ list?: List }>();
  let sharing = $state<List>();
  let dialog = $state.raw<Entry>();
  let hash = $state(window.location.hash);

  function openTask(entry: Entry): void {
    dialog = entry;
  }
  function closeTask(): void {
    dialog = undefined;
    // So that the same reminder opens it again.
    if (window.location.hash.startsWith("#/tasks/")) window.history.replaceState(null, "", "#/tasks");
    hash = window.location.hash;
  }

  // `#/tasks/<id>` opens a task: what a notification or a reminder points to.
  $effect(() => {
    const onHash = () => (hash = window.location.hash);
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  });
  let asked = "";
  $effect(() => {
    const id = /^#\/tasks\/([\w-]+)$/.exec(hash)?.[1] ?? "";
    if (!lists.value || id === asked) return;
    asked = id;
    if (!id) return;
    findTask(jmap, lists.value, id)
      .then((entry) => {
        const list = entry && listOf(lists.value ?? [], entry);
        if (!entry || !list) {
          toast(t("This task is no longer there."), { kind: "error" });
          return;
        }
        choose(listKey(list));
        openTask(entry);
      })
      .catch((failure: unknown) => (error = failure));
  });

  async function run(action: () => Promise<void>): Promise<boolean> {
    error = undefined;
    try {
      await action();
      return true;
    } catch (failure) {
      error = failure;
      return false;
    } finally {
      touch("Task");
    }
  }

  async function add(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const text = title.trim();
    const list = target;
    if (!text || !list || adding) return;
    adding = true;
    const date = current ? "" : local(new Date()).slice(0, 10);
    if (await run(async () => void (await createTask(jmap, list, { ...EMPTY, title: text, date })))) title = "";
    adding = false;
  }

  /** Being ticked off: shown so until the list is loaded again. */
  let ticked = $state<string[]>([]);
  async function finish(entry: Entry): Promise<void> {
    ticked = [...ticked, entry.id];
    await run(async () => {
      const ids = await complete(jmap, entry);
      const name = entry.title || t("(no title)");
      toast(ids.length > 1 ? counted(ids.length - 1, "“{name}” and the one below it are done.", "“{name}” and {count} below it are done.", { name }) : t("“{name}” is done.", { name }), {
        seconds: 8,
        action: { label: t("Undo"), run: () => reopen(entry, ids) },
      });
    });
    await open.refetch();
    ticked = ticked.filter((id) => id !== entry.id);
  }
  async function reopen(entry: Entry, ids = [entry.id]): Promise<void> {
    if (!(await run(() => setProgress(jmap, entry.accountId, ids, "needs-action"))) && error) toast(message(error), { kind: "error" });
  }

  async function destroyList(list: List): Promise<void> {
    await run(async () => {
      const tasks = await countTasks(jmap, list);
      const name = list.name;
      const question =
        tasks === 0
          ? t("Delete the task list {name}?", { name })
          : tasks === 1
            ? t("Delete the task list {name} and the one task in it?", { name })
            : t("Delete the task list {name} and the {count} tasks in it?", { name, count: tasks });
      if (!(await sure(question, t("Delete")))) return;
      await removeList(jmap, list);
      choose("");
      touch("TaskList");
    });
  }

  /** When a task is due, as one says it. */
  function when(entry: Entry): string {
    const due = dueAt(entry);
    if (!due) return "";
    const days = daysUntil(due, now);
    const name = days === 0 ? t("Today") : days === 1 ? t("Tomorrow") : days === -1 ? t("Yesterday") : "";
    const year = due.getFullYear() === now.getFullYear() ? {} : { year: "numeric" as const };
    const date = name || due.toLocaleDateString(locale, { weekday: "short", day: "numeric", month: "short", ...year });
    return entry.showWithoutTime ? date : `${date}, ${due.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" })}`;
  }
  const priority = (entry: Entry): string => (!entry.priority ? "" : entry.priority < 5 ? t("High") : entry.priority === 5 ? "" : t("Low"));
  const parentTitle = (entry: Entry): string | undefined => {
    const parent = parentOf(entry);
    return parent ? entries.find((other) => other.uid === parent && other.accountId === entry.accountId)?.title : undefined;
  };
</script>

{#snippet row(entry: Entry, depth: number, isDone: boolean)}
  {@const list = listOf(all, entry)}
  {@const hidden = withheld(entry, list)}
  {@const name = hidden ? t("Private task") : entry.title || t("(no title)")}
  {@const isLate = !isDone && overdue(entry, now)}
  <li class="task" class:done={isDone} style:--depth={String(Math.min(depth, 6))}>
    <input
      type="checkbox"
      checked={isDone || ticked.includes(entry.id)}
      disabled={!mayWrite(entry, list) || ticked.includes(entry.id) || (repeats(entry) && !entry.baseTaskId)}
      aria-label={isDone ? t("Reopen {name}", { name }) : t("Complete {name}", { name })}
      onchange={(event) => {
        // What is shown follows what kernoid says, not the click.
        event.currentTarget.checked = !isDone;
        void (isDone ? reopen(entry) : finish(entry));
      }}
    />
    <button type="button" class="quiet what" onclick={() => openTask(entry)}>
      <span class="title">
        {#if hidden}<Icon icon={Lock} size={14} />{/if}
        {name}
      </span>
      <span class="facts muted small">
        {#if when(entry)}
          <span class:late={isLate}>
            {#if isLate}<b>{t("Overdue")}</b> ·{/if}
            {when(entry)}
          </span>
        {/if}
        {#if entry.series || entry.recurrenceRule}<span role="img" aria-label={t("Repeats")} data-tip={t("Repeats")}><Icon icon={Repeat} size={13} /></span>{/if}
        {#if attached(entry.links) > 0}<span role="img" aria-label={t("Attachments")} data-tip={t("Attachments")}><Icon icon={Paperclip} size={13} /></span>{/if}
        {#if priority(entry)}<span>{t("Priority")}: {priority(entry)}</span>{/if}
        {#if !current && list}<span>{list.name}</span>{/if}
        {#if isDone && parentTitle(entry)}<span>{t("in {name}", { name: parentTitle(entry) ?? "" })}</span>{/if}
      </span>
    </button>
  </li>
{/snippet}

<main class="two files-shell tasks-shell">
  <nav class="side" aria-label={t("Task lists")}>
    <ul class="boxes">
      <li>
        <button type="button" class:active={!current && chosen === TODAY} aria-current={chosen === TODAY ? "true" : undefined} onclick={() => choose(TODAY)}>
          <Icon icon={CalendarDays} size={18} />
          <span class="label">{t("Today")}</span>
          {#if today.length > 0}<span class="count" class:late={late(today) > 0}>{today.length}</span>{/if}
        </button>
      </li>
      {#each all as list (listKey(list))}
        {@const number = count(list)}
        <li>
          <button type="button" class:active={current === list} aria-current={current === list ? "true" : undefined} onclick={() => choose(listKey(list))}>
            <span class="glyph" style:color={list.color ?? "var(--mint)"}>
              <Icon icon={encrypted(list) ? Lock : list.shared ? UsersRound : ListTodo} size={18} />
            </span>
            <span class="label">
              {list.name}
              {#if list.shared}<small class="muted">{list.shared}</small>{/if}
            </span>
            {#if number > 0}<span class="count">{number}</span>{/if}
          </button>
        </li>
      {/each}
      <li>
        <button type="button" onclick={() => (editing = {})}><Icon icon={Plus} size={18} /><span class="label">{t("New task list")}</span></button>
      </li>
    </ul>
  </nav>
  <section class="tasks" aria-label={current?.name ?? t("Today")}>
    <div class="toolbar">
      <h2>{current?.name ?? (chosen === TODAY ? t("Today") : t("Tasks"))}</h2>
      <span class="grow"></span>
      {#if current}
        {@const list = current}
        {#if list.myRights.mayShare}
          <button type="button" class="icon quiet" aria-label={t("Share")} data-tip={t("Share")} onclick={() => (sharing = list)}><Icon icon={Share2} size={18} /></button>
        {/if}
        <button type="button" class="icon quiet" aria-label={t("Edit task list")} data-tip={t("Edit task list")} onclick={() => (editing = { list })}><Icon icon={Pencil} size={18} /></button>
        {#if list.myRights.mayDelete}
          <button type="button" class="icon quiet danger" aria-label={t("Delete task list")} data-tip={t("Delete task list")} onclick={() => void destroyList(list)}><Icon icon={Trash2} size={18} /></button>
        {/if}
      {/if}
    </div>
    <Failure error={error ?? lists.error ?? open.error} />
    {#if current && encrypted(current) && open.value && isLocked(current)}
      <div class="pad">
        {#if e2e.unlocked}
          <p class="muted">{t("This list is end-to-end encrypted, and you were not given its key yet.")}</p>
        {:else}
          <p class="muted">{t("This list is end-to-end encrypted. Its tasks show once your key is unlocked on this page.")}</p>
          {#if e2e.available && keyInUse()}<Unlock onunlock={() => touch("Task")} />{/if}
        {/if}
      </div>
    {:else}
      {#if mayAdd}
        <form class="add" onsubmit={(event) => void add(event)}>
          <Icon icon={Plus} size={18} />
          <input type="text" name="new" bind:value={title} placeholder={t("Add a task – Enter keeps it")} aria-label={t("Add a task")} autocomplete="off" />
        </form>
      {:else if current}
        <p class="muted small note">{t("You may read this list, not change it.")}</p>
      {/if}
      {#if open.value && shown.length === 0}
        <p class="muted pad">{current ? t("Nothing to do here.") : t("Nothing is due today.")}</p>
      {:else if !open.value && !open.error && !lists.error}
        <p class="muted pad">{t("Loading")}</p>
      {/if}
      <ul class="rows-of-tasks">
        {#each shown as { entry, depth } (`${entry.accountId}/${entry.id}`)}
          {@render row(entry, depth, false)}
        {/each}
      </ul>
      {#if current}
        <button type="button" class="quiet fold" aria-expanded={doneShown} onclick={() => (doneShown = !doneShown)}>
          <span aria-hidden="true">{doneShown ? "▾" : "▸"}</span>
          {t("Completed")}{done.value ? ` (${done.value.total})` : ""}
        </button>
        {#if doneShown}
          <Failure error={done.error} />
          {#if done.value?.entries.length === 0}<p class="muted pad">{t("Nothing done yet.")}</p>{/if}
          <ul class="rows-of-tasks">
            {#each done.value?.entries ?? [] as entry (`${entry.accountId}/${entry.id}`)}
              {@render row(entry, 0, true)}
            {/each}
          </ul>
          {#if done.value && done.value.total > limit}
            <button type="button" class="quiet fold" onclick={() => (limit += PAGE)}>{t("Load older")}</button>
          {/if}
        {/if}
      {/if}
    {/if}
  </section>
</main>
{#if dialog}
  {#key dialog}
    <TaskDialog entry={dialog} lists={all} onclose={closeTask} />
  {/key}
{/if}
{#if editing}
  <ListDialog
    list={editing.list}
    onclose={(saved) => {
      editing = undefined;
      if (!saved) return;
      choose(saved);
      touch("TaskList");
    }}
  />
{/if}
{#if sharing}
  {@const list = sharing}
  <ShareCollection
    using={TASKS}
    collection={list}
    sealed={encrypted(list)}
    levelOf={(id) => level(list.shareWith?.[id] ?? LEVELS.read)}
    grant={(people) => updateList(jmap, list, { shareWith: Object.fromEntries(people.map((one) => [one.principal.id, LEVELS[one.level]])) })}
    onclose={(saved) => {
      sharing = undefined;
      if (saved) touch("TaskList");
    }}
  />
{/if}

<style>
  .tasks {
    overflow: auto;
    min-height: 0;
    padding: calc(var(--space) + 4px);
    background: var(--surface);
  }
  .tasks > * {
    max-width: 820px;
  }
  .toolbar h2 {
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .glyph {
    display: inline-flex;
  }
  /* The list's own colour, also where the list is the one shown. */
  .boxes button .glyph :global(svg) {
    color: inherit;
  }
  .add {
    position: relative;
    margin: 12px 0;
  }
  .add :global(svg) {
    position: absolute;
    left: 10px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--faint);
    pointer-events: none;
  }
  .add input {
    width: 100%;
    padding-left: 36px;
    background: var(--raised);
  }
  .note {
    margin: 12px 8px;
  }
  .rows-of-tasks {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .task {
    display: flex;
    align-items: center;
    gap: 6px;
    padding-left: calc(8px + var(--depth) * 24px);
    border-bottom: 1px solid var(--line);
  }
  .task > input {
    flex: none;
    width: 18px;
    height: 18px;
  }
  .what {
    flex: 1;
    min-width: 0;
    display: block;
    text-align: left;
    padding: calc(var(--row-y) - 4px) 8px;
    font-weight: 480;
    white-space: normal;
  }
  .title {
    display: block;
    overflow-wrap: anywhere;
  }
  .facts {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 2px 12px;
    font-weight: 450;
  }
  .late {
    color: var(--error);
  }
  .done .title {
    color: var(--muted);
    text-decoration: line-through;
  }
  .fold {
    margin-top: 14px;
  }
</style>
