<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- One task: its title, notes, due date, priority, reminder, repetition, list and subtasks. Who may only read a list
     sets a reminder of their own and nothing else. -->
<script lang="ts">
  import Dialog from "../admin/ui/Dialog.svelte";
  import { changed, resource, touch, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { counted, t } from "../i18n.js";
  import SeenChoice from "../calendar/Seen.svelte";
  import Attachments from "../ui/Attachments.svelte";
  import { sure } from "../ui/sure.svelte.js";
  import { services } from "../services.svelte.js";
  import {
    type Entry,
    type List,
    REMINDERS,
    type TaskForm,
    allSubtasks,
    changes,
    createTask,
    encrypted,
    EMPTY,
    formOf,
    isDone,
    listKey,
    listOf,
    loses,
    mayWrite,
    moveTask,
    removeTasks,
    repeats,
    setProgress,
    subtasks,
    updateList,
    updateTask,
    withheld,
  } from "./model.js";

  let { entry, lists, onclose }: { entry: Entry; lists: List[]; onclose: (saved: boolean) => void } = $props();

  const jmap = useJmap();
  // svelte-ignore state_referenced_locally
  const list = listOf(lists, entry);
  // svelte-ignore state_referenced_locally
  const hidden = withheld(entry, list);
  // svelte-ignore state_referenced_locally
  const canEdit = mayWrite(entry, list);
  /** Of an encrypted list: nobody but its members reads it, and kernoid reminds of nothing in it. */
  const sealed = Boolean(list && encrypted(list));
  // svelte-ignore state_referenced_locally
  const canRemind = canEdit || (!hidden && !sealed && Boolean(list?.myRights.mayUpdatePrivate));
  // svelte-ignore state_referenced_locally
  const series = entry.series;

  // An instance of a series: this one alone, or all – with the dates the series begins at, as for events.
  let scope = $state<"one" | "all">("one");
  const single = $derived(Boolean(series) && scope === "one");
  const whole = (): Entry => (series ? { ...series, accountId: entry.accountId } : entry);
  // svelte-ignore state_referenced_locally
  let shown = $state.raw<Entry>(entry);
  // svelte-ignore state_referenced_locally
  let before = $state.raw<TaskForm>(formOf(entry));
  // svelte-ignore state_referenced_locally
  let form = $state<TaskForm>({ ...before });
  function choose(next: "one" | "all"): void {
    scope = next;
    shown = next === "all" ? whole() : entry;
    before = formOf(shown);
    form = { ...before };
  }

  const EVERY: Partial<Record<TaskForm["repeat"], string>> = {
    daily: "Every how many days",
    weekly: "Every how many weeks",
    monthly: "Every how many months",
    yearly: "Every how many years",
  };
  let where = $state(list ? listKey(list) : "");
  const places = $derived(lists.filter((one) => (one.myRights.mayWrite && !encrypted(one) && !sealed) || one === list));
  const offered = $derived(form.time ? REMINDERS.timed : REMINDERS.day);
  let error = $state<unknown>();
  let busy = $state(false);
  let uploading = $state(0);

  /** The reminders of a day are others than those of a time: the nearest one takes the place. */
  function redate(patch: Partial<TaskForm>): void {
    Object.assign(form, patch);
    if (!form.date) Object.assign(form, { time: "", reminder: "", repeat: "", until: "" });
    else if (form.reminder && form.reminder !== "other" && !offered.some(([offset]) => offset === form.reminder)) form.reminder = offered[0]![0];
  }

  // svelte-ignore state_referenced_locally
  const below = resource(
    () => (hidden ? undefined : changed("Task") + 1),
    () => subtasks(jmap, entry.accountId, entry.uid),
    [] as Entry[],
  );
  const sorted = $derived([...(below.value ?? [])].sort((a, b) => (a.created ?? "").localeCompare(b.created ?? "")));
  let step = $state("");

  async function run(action: () => Promise<void>, close: boolean): Promise<void> {
    busy = true;
    error = undefined;
    try {
      await action();
      if (close) onclose(true);
    } catch (failure) {
      error = failure;
    } finally {
      // Some of it may have been done although it failed.
      touch("Task");
      busy = false;
    }
  }

  const remindsUnsubscribed = $derived(Boolean(list?.shared) && !list?.isSubscribed && form.reminder !== "" && form.reminder !== before.reminder);

  /** Asks before what single tasks of the series have of their own is lost. */
  async function mayLose(patch: Record<string, unknown>): Promise<boolean> {
    const { changes: count, ticks } = single ? { changes: 0, ticks: 0 } : loses(shown, patch);
    if (count === 0) return true;
    const text =
      count === 1
        ? t("Save the series like this? One task of it was changed, ticked off, removed or added on its own, and that is lost.")
        : t("Save the series like this? {count} tasks of it were changed, ticked off, removed or added on their own, and that is lost.", { count });
    const again = ticks === 1 ? t("One task ticked off is to do again.") : t("{count} tasks ticked off are to do again.", { count: ticks });
    return sure(text, t("Save"), { details: ticks > 0 ? [again] : [] });
  }

  const save = async () => {
    const patch = changes(before, form, shown, single);
    if (!(await mayLose(patch))) return;
    await run(async () => {
      const id = single ? entry.id : (entry.baseTaskId ?? entry.id);
      await updateTask(jmap, entry.accountId, id, patch);
      if (remindsUnsubscribed && list) await updateList(jmap, list, { isSubscribed: true });
      const to = lists.find((one) => listKey(one) === where);
      if (to && to !== list) await moveTask(jmap, entry, to);
    }, true);
  };

  async function destroy(): Promise<void> {
    if (single) {
      if (await sure(t("Delete this task of the series?"), t("Delete"))) await run(() => removeTasks(jmap, entry.accountId, [entry.id]), true);
      return;
    }
    await run(async () => {
      const all = await allSubtasks(jmap, entry.accountId, entry.uid);
      const question = all.length > 0 ? counted(all.length, "Delete this task and the one below it?", "Delete this task and the {count} below it?") : series ? t("Delete all tasks of the series?") : t("Delete this task?");
      if (!(await sure(question, t("Delete")))) return;
      await removeTasks(jmap, entry.accountId, [entry.baseTaskId ?? entry.id, ...all.map((task) => task.id)]);
      onclose(true);
    }, false);
  }

  /** Into the first field that takes something, so that the keyboard is where the dialog is. */
  function focusFirst(element: HTMLFormElement): void {
    element.querySelector<HTMLElement>("input:not(:disabled):not([type=radio]), select:not(:disabled), .actions button")?.focus();
  }

  const addStep = () =>
    run(async () => {
      if (!list || !step.trim()) return;
      await createTask(jmap, list, { ...EMPTY, title: step }, entry.uid);
      step = "";
    }, false);
</script>

<Dialog title={hidden ? t("Private task") : t("Task")} onClose={() => onclose(false)}>
  <form
    {@attach focusFirst}
    onsubmit={(event) => {
      event.preventDefault();
      if (canRemind) void save();
    }}
  >
    {#if hidden}
      <p class="muted">{t("Whoever shares this list keeps this task private: you see when it is due, nothing else.")}</p>
    {:else if !canEdit}
      <p class="muted">{t("You may read this list, not change it. A reminder is your own.")}</p>
    {/if}
    {#if series && canRemind}
      <fieldset class="choice">
        <legend class="muted">{t("Part of a series")}</legend>
        <label class="inline">
          <input type="radio" name="scope" value="one" checked={scope === "one"} onchange={() => choose("one")} />
          <span>{t("This task")}</span>
        </label>
        <label class="inline">
          <input type="radio" name="scope" value="all" checked={scope === "all"} onchange={() => choose("all")} />
          <span>{t("All tasks of the series")}</span>
        </label>
      </fieldset>
    {/if}
    {#if !hidden}
      <label>
        <span>{t("Title")}</span>
        <input type="text" name="title" required bind:value={form.title} disabled={!canEdit} />
      </label>
    {/if}
    <div class="pair">
      <label>
        <span>{t("Due")}</span>
        <input
          type="date"
          name="date"
          value={form.date}
          required={Boolean(series)}
          disabled={!canEdit}
          onchange={(event) => redate({ date: event.currentTarget.value })}
        />
      </label>
      <label>
        <span>{t("Time (optional)")}</span>
        <input
          type="time"
          name="time"
          value={form.time}
          required={single && !entry.showWithoutTime}
          disabled={!canEdit || !form.date || (single && Boolean(entry.showWithoutTime))}
          onchange={(event) => redate({ time: event.currentTarget.value })}
        />
      </label>
    </div>
    {#if !hidden}
      <div class="pair">
        <label>
          <span>{t("Priority")}</span>
          <select
            name="priority"
            disabled={!canEdit}
            value={form.priority === 0 ? "0" : form.priority < 5 ? "1" : form.priority === 5 ? "5" : "9"}
            onchange={(event) => (form.priority = Number(event.currentTarget.value))}
          >
            <option value="0">{t("None")}</option>
            <option value="1">{t("High")}</option>
            <option value="5">{t("Medium")}</option>
            <option value="9">{t("Low")}</option>
          </select>
        </label>
        <label>
          <span>{t("Reminder")}</span>
          <select name="reminder" bind:value={form.reminder} disabled={!canRemind || !form.date || sealed}>
            <option value="">{t("None")}</option>
            {#each offered as [offset, label] (offset)}
              <option value={offset}>{t(label)}</option>
            {/each}
            {#if before.reminder === "other"}
              <option value="other">{t("As set in another program")}</option>
            {/if}
          </select>
        </label>
      </div>
      {#if form.reminder && form.reminder !== "other" && services().notifications}
        <label class="inline">
          <input type="checkbox" name="email" bind:checked={form.reminderEmail} disabled={!canRemind} />
          <span>{t("Remind me by email too")}</span>
        </label>
      {/if}
      {#if sealed && canEdit}
        <p class="muted small">{t("No reminders from an encrypted list: kernoid cannot read when something in it is due.")}</p>
      {/if}
      {#if remindsUnsubscribed}
        <p class="muted small">{t("Saving subscribes you to this list: only then its reminders come.")}</p>
      {/if}
      <div class="pair">
        <label>
          <span>{t("Repeat")}</span>
          <select name="repeat" bind:value={form.repeat} disabled={!canEdit || single || !form.date}>
            <option value="">{t("Never")}</option>
            <option value="daily">{t("Daily")}</option>
            <option value="weekly">{t("Weekly")}</option>
            <option value="monthly">{t("Monthly")}</option>
            <option value="yearly">{t("Yearly")}</option>
            {#if before.repeat === "other"}
              <option value="other">{t("As set in another program")}</option>
            {/if}
          </select>
        </label>
        <label>
          <span>{t("List")}</span>
          <select name="list" bind:value={where} disabled={!canEdit || single}>
            {#each places as one (listKey(one))}
              <option value={listKey(one)}>{one.shared ? `${one.name} (${one.shared})` : one.name}</option>
            {/each}
          </select>
        </label>
      </div>
      {#if form.repeat && form.repeat !== "other" && !single}
        <div class="pair">
          <label>
            <span>{t(EVERY[form.repeat] ?? "")}</span>
            <input type="number" name="interval" min="1" max="999" required bind:value={form.interval} disabled={!canEdit} />
          </label>
          <label>
            <span>{t("Until (optional)")}</span>
            <input type="date" name="until" min={form.date} bind:value={form.until} disabled={!canEdit} />
          </label>
        </div>
      {/if}
      {#if canEdit && !list?.shared && !sealed}
        <SeenChoice bind:value={form.seen} disabled={single} />
      {/if}
      {#if series && !single && canEdit}
        <p class="muted small">{t("What was changed, ticked off or removed one by one goes along to another date where it can. With another repetition it is lost.")}</p>
      {/if}
      <label>
        <span>{t("Notes")}</span>
        <textarea name="notes" rows={4} bind:value={form.description} disabled={!canEdit}></textarea>
      </label>
      <Attachments bind:links={form.links} bind:uploading accountId={entry.accountId} {canEdit} {sealed} />
      <div class="field">
        {#if canEdit || sorted.length > 0}<span>{t("Subtasks")}</span>{/if}
        <ul class="steps">
          {#each sorted as task (task.id)}
            <li>
              <label class="inline">
                <input
                  type="checkbox"
                  checked={isDone(task)}
                  disabled={!canEdit || busy || repeats(task)}
                  onchange={(event) => {
                    const progress = event.currentTarget.checked ? "completed" : "needs-action";
                    void run(() => setProgress(jmap, task.accountId, [task.id], progress), false);
                  }}
                />
                <span class:done={isDone(task)}>{task.title || t("(no title)")}</span>
              </label>
            </li>
          {/each}
        </ul>
        {#if canEdit}
          <div class="row">
            <input
              type="text"
              name="subtask"
              placeholder={t("Add a subtask")}
              aria-label={t("Add a subtask")}
              bind:value={step}
              onkeydown={(event) => {
                if (event.key !== "Enter" || event.isComposing) return;
                // Not the form: that would save and close.
                event.preventDefault();
                void addStep();
              }}
            />
            <button type="button" disabled={busy || !step.trim()} onclick={() => void addStep()}>{t("Add")}</button>
          </div>
        {/if}
      </div>
    {/if}
    <Failure error={error ?? below.error} />
    <div class="actions end">
      {#if canEdit}
        <button type="button" class="danger" disabled={busy} onclick={() => void destroy()}>{t("Delete")}</button>
      {/if}
      <span class="grow"></span>
      <button type="button" class="quiet" onclick={() => onclose(false)}>{canRemind ? t("Cancel") : t("Close")}</button>
      {#if canRemind}
        <button type="submit" class="primary" disabled={busy || uploading > 0}>{t("Save")}</button>
      {/if}
    </div>
  </form>
</Dialog>

<style>
  .steps {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .steps .done {
    color: var(--muted);
    text-decoration: line-through;
  }
</style>
