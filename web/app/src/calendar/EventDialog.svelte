<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- One event: made or changed by its organizer (or anyone, without participants), answered by those invited. -->
<script lang="ts" module>
  import type { CalendarEvent } from "./model.js";

  export interface EventStart {
    day: Date;
    /** `day` names a time, not only a day. */
    timed?: boolean;
    event?: CalendarEvent;
  }
</script>

<script lang="ts">
  import { loaded, resource, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { locale, t } from "../i18n.js";
  import { modal } from "../ui/modal.js";
  import Attachments from "../ui/Attachments.svelte";
  import type { Links } from "../ui/attachments.js";
  import { sure } from "../ui/sure.svelte.js";
  import {
    type Calendar,
    type EventForm,
    answer,
    canInvite,
    create,
    event as load,
    localInput,
    loses,
    me,
    meetingsOffered,
    newMeeting,
    remove,
    removeInstance,
    type Shown,
    backwards,
    shownOf,
    switched,
    update,
    updateInstance,
    elsewhere,
    encrypted,
    move,
    places,
  } from "./model.js";
  import { address } from "./participants.js";
  import { openAway, targetOf } from "../leave/leave.js";
  import Seen from "./Seen.svelte";
  import { repeats } from "./series.js";
  import { seenChange, seenOf } from "./seen.js";

  let {
    start: begin,
    calendars,
    addresses,
    onclose,
  }: { start: EventStart; calendars: Calendar[]; addresses: string[]; onclose: (saved: boolean) => void } = $props();

  const STATUS: Record<string, string> = {
    accepted: "Accepted",
    declined: "Declined",
    tentative: "Tentative",
    "needs-action": "No answer yet",
  };

  /** An all-day event is on its date, wherever one is. */
  const when = (event: CalendarEvent): string =>
    event.showWithoutTime ? new Date(event.start).toLocaleDateString(locale) : new Date(event.utcStart ?? "").toLocaleString(locale);

  const jmap = useJmap();
  // svelte-ignore state_referenced_locally
  const instance = begin.event;
  const calendarOf = (event: CalendarEvent) =>
    calendars.find((calendar) => calendar.accountId === event.accountId && event.calendarIds[calendar.id]);
  // An instance of a series is changed through its event.
  const base = resource(
    () => (instance ? { accountId: instance.accountId, id: instance.baseEventId ?? instance.id } : undefined),
    ({ accountId, id }) => load(jmap, accountId, id, instance && calendarOf(instance)),
  );
  // svelte-ignore state_referenced_locally
  const writable = calendars.filter((calendar) => calendar.myRights.mayWriteAll);
  const initialCalendar = instance ? calendarOf(instance) : (writable.find((calendar) => calendar.isDefault) ?? writable[0]);
  // svelte-ignore state_referenced_locally
  const defaultStart = new Date(begin.day);
  // A day: the next full hour; a time on a day (the week and day views): that time.
  // svelte-ignore state_referenced_locally
  if (!begin.timed) defaultStart.setHours(new Date().getHours() + 1, 0, 0, 0);
  const defaultEnd = new Date(defaultStart.getTime() + 3_600_000);
  // svelte-ignore state_referenced_locally
  const own = addresses[0] ?? jmap.session.username;
  const shownFirst: Shown = instance
    ? shownOf(instance, own)
    : { title: "", allDay: false, start: localInput(defaultStart), end: localInput(defaultEnd), location: "", meeting: "", description: "", participants: "", links: {} };

  let calendarId = $state(initialCalendar ? `${initialCalendar.accountId}/${initialCalendar.id}` : "");
  let { title, allDay, start, end, location, meeting, description, participants } = $state(shownFirst);
  let links = $state.raw<Links>(shownFirst.links);
  let repeat = $state<EventForm["repeat"]>((instance?.recurrenceRule?.frequency as EventForm["repeat"]) ?? "");
  const seenBefore = seenOf(instance);
  let seen = $state(seenBefore);
  let uploading = $state(0);
  let error = $state<unknown>();
  let busy = $state(false);
  // An instance of a series: this one alone, or the whole series – with the series' own start and end.
  let scope = $state<"one" | "all">("one");
  // An instance of a series only if its event repeats: the server names the base event of single events too.
  const series = $derived(Boolean(instance?.baseEventId) && base.value !== undefined && repeats(base.value));
  const single = $derived(series && scope === "one");
  const offered = loaded(meetingsOffered);

  /** How it repeats is said by the series alone. */
  const repeatOf = (event: CalendarEvent | undefined) => (event?.recurrenceRule?.frequency as EventForm["repeat"]) ?? "";
  $effect(() => {
    if (series) repeat = repeatOf(base.value);
  });

  /** From one event of the series to all of it, or back: the other's values, but for what was typed. */
  function choose(next: "one" | "all"): void {
    const event = base.value;
    if (!instance || !event || next === scope) return;
    const [one, all] = [shownOf(instance, own), shownOf(event, own)];
    const now = { title, allDay, start, end, location, meeting, description, participants, links };
    ({ title, allDay, start, end, location, meeting, description, participants, links } = next === "all" ? switched(now, one, all) : switched(now, all, one));
    scope = next;
    if (next === "all") return;
    // One event alone repeats and stays with its series.
    repeat = repeatOf(event);
    if (initialCalendar) calendarId = `${initialCalendar.accountId}/${initialCalendar.id}`;
  }
  /** What the form is about. */
  const about = $derived(series && scope === "all" ? base.value : instance);

  // The link goes into the description too: not every calendar program shows a conference (RFC 7986).
  const meetingLine = (url: string) => `${t("Video meeting")}: ${url}`;
  function addMeeting(url: string): void {
    meeting = url;
    description = description.trim() ? `${description.trimEnd()}\n\n${meetingLine(url)}` : meetingLine(url);
  }
  function removeMeeting(): void {
    description = description.replace(meetingLine(meeting), "").trim();
    meeting = "";
  }

  const mine = $derived(instance ? me(instance, addresses) : undefined);
  // The organizer edits; an invited person answers. Without participants anyone who may write edits.
  const organizer = $derived(
    !instance ||
      !instance.organizerCalendarAddress ||
      addresses.includes(address({ calendarAddress: instance.organizerCalendarAddress }).toLowerCase()),
  );
  const canEdit = $derived(organizer && (!instance || (calendarOf(instance)?.myRights.mayWriteAll ?? false)));
  // Somebody else's meeting one is not invited to – added from an email, say – cannot be answered, but taken out: nobody is told.
  const canRemove = $derived(Boolean(instance) && (canEdit || (!mine && ((instance && calendarOf(instance)?.myRights.mayWriteAll) ?? false))));

  async function run(action: () => Promise<void>): Promise<void> {
    busy = true;
    error = undefined;
    try {
      await action();
      onclose(true);
    } catch (failure) {
      error = failure;
    } finally {
      busy = false;
    }
  }

  const chosen = $derived(calendars.find((calendar) => `${calendar.accountId}/${calendar.id}` === calendarId));
  const offeredCalendars = $derived.by(() => {
    if (!instance || !initialCalendar) return writable;
    return single ? [initialCalendar] : places(base.value ?? instance, initialCalendar, writable);
  });
  // An encrypted calendar sends no invitations (KPR 0006, 7: the server cannot read what it would send).
  const sealedChoice = $derived(chosen ? encrypted(chosen) : false);
  // What others see is the owner's to say, and whoever has the key of an encrypted calendar reads all of it.
  const seenChoice = $derived(!sealedChoice && !chosen?.shared);

  function form(): EventForm {
    if (!chosen) throw new Error(t("Calendars"));
    return {
      calendar: chosen,
      title,
      allDay,
      start: allDay ? start.slice(0, 10) : start,
      end: allDay ? end.slice(0, 10) : end,
      location,
      meeting,
      description,
      ...(sealedChoice ? {} : { links }),
      participants: participants.split(/[,;\s]+/).filter(Boolean),
      repeat,
      seen: seenChoice ? seenChange(seenBefore, seen) : {},
      rule: (base.value ?? instance)?.recurrenceRule,
    };
  }

  /** Asks before what single events of the series have of their own is lost. */
  async function mayLose(): Promise<boolean> {
    const event = base.value;
    const count = instance && !single && event && chosen ? loses(event, form()) : 0;
    if (count === 0) return true;
    const text =
      count === 1
        ? t("Save the series like this? One event of it was changed, removed or added on its own, and that is lost.")
        : t("Save the series like this? {count} events of it were changed, removed or added on their own, and that is lost.", { count });
    return sure(text, t("Save"));
  }

  const save = async () => {
    if (backwards({ allDay, start, end })) {
      error = new Error(t("The end is before the start"));
      return;
    }
    if (!(await mayLose())) return;
    await run(async () => {
      const event = base.value;
      if (instance && single && event && instance.recurrenceId)
        await updateInstance(jmap, event, instance, form());
      else if (instance && initialCalendar && chosen && elsewhere(initialCalendar, chosen)) {
        // What is stored now, not what this page saw.
        if (!event) throw new Error(t("The event is not there any more."));
        await move(jmap, event, initialCalendar, form(), own);
      } else if (instance) {
        if (!event) throw new Error(t("The event is not there any more."));
        await update(jmap, event, form(), own);
      } else await create(jmap, form(), own);
    });
  };
  const destroy = () =>
    run(async () => {
      const event = base.value;
      if (!instance) return;
      // Not known yet whether it is one of a series: all of it would go.
      if (!event) throw new Error(t("The event is not there any more."));
      if (single && instance.recurrenceId) await removeInstance(jmap, event, instance.recurrenceId, calendarOf(instance));
      else await remove(jmap, instance.accountId, instance.baseEventId ?? instance.id, calendarOf(instance));
    });

  const answers = [
    ["accepted", "Accept"],
    ["tentative", "Maybe"],
    ["declined", "Decline"],
  ] as const;

  const keyboard = modal(() => onclose(false));
</script>

<div {@attach keyboard} class="overlay" role="dialog" aria-modal="true" aria-label={instance?.title ?? t("New event")}>
  <form
    class="dialog"
    onsubmit={(event) => {
      event.preventDefault();
      if (canEdit) void save();
    }}
  >
    {#if series}
      <fieldset class="choice">
        <legend class="muted">{t("Part of a series")}</legend>
        <label class="inline">
          <input type="radio" name="scope" value="one" checked={scope === "one"} onchange={() => choose("one")} />
          <span>{t("This event")}</span>
        </label>
        <label class="inline">
          <input type="radio" name="scope" value="all" checked={scope === "all"} onchange={() => choose("all")} />
          <span>{t("All events of the series")}</span>
        </label>
      </fieldset>
    {/if}
    <label>
      <span>{t("Title")}</span>
      <input type="text" required bind:value={title} disabled={!canEdit} />
    </label>
    <label class="inline">
      <input type="checkbox" bind:checked={allDay} disabled={!canEdit} />
      <span>{t("All day")}</span>
    </label>
    <div class="pair">
      <label>
        <span>{t("Start")}</span>
        <input
          type={allDay ? "date" : "datetime-local"}
          required
          value={allDay ? start.slice(0, 10) : start}
          disabled={!canEdit}
          oninput={(event) => (start = event.currentTarget.value)}
        />
      </label>
      <label>
        <span>{t("End")}</span>
        <input
          type={allDay ? "date" : "datetime-local"}
          required
          value={allDay ? end.slice(0, 10) : end}
          disabled={!canEdit}
          oninput={(event) => (end = event.currentTarget.value)}
        />
      </label>
    </div>
    <label>
      <span>{t("Calendar")}</span>
      <select bind:value={calendarId} disabled={!canEdit}>
        {#each offeredCalendars as calendar (`${calendar.accountId}/${calendar.id}`)}
          <option value={`${calendar.accountId}/${calendar.id}`}>
            {calendar.shared ? `${calendar.name} (${calendar.shared})` : calendar.name}
          </option>
        {/each}
      </select>
    </label>
    <label>
      <span>{t("Repeat")}</span>
      <select bind:value={repeat} disabled={!canEdit || single}>
        <option value="">{t("Never")}</option>
        <option value="daily">{t("Daily")}</option>
        <option value="weekly">{t("Weekly")}</option>
        <option value="monthly">{t("Monthly")}</option>
        <option value="yearly">{t("Yearly")}</option>
      </select>
    </label>
    {#if seenChoice}
      <Seen bind:value={seen} disabled={!canEdit || single} />
    {/if}
    <label>
      <span>{t("Location")}</span>
      <input type="text" bind:value={location} disabled={!canEdit} />
    </label>
    <div class="field">
      <span>{t("Video meeting")}</span>
      {#if meeting}
        <span class="row">
          <!-- A button, not a link: the address came with an invitation (leave.ts). -->
          <button type="button" class="primary" title={meeting} disabled={!targetOf(meeting)} onclick={() => openAway(meeting)}>{t("Join")}</button>
          {#if canEdit}
            <button type="button" onclick={removeMeeting}>{t("Remove")}</button>
          {/if}
        </span>
      {:else if canEdit && offered.value}
        <button
          type="button"
          disabled={busy}
          onclick={() => void newMeeting().then(addMeeting, (failure: unknown) => (error = failure))}
        >
          {t("Add video meeting")}
        </button>
      {/if}
    </div>
    {#if sealedChoice}
      <p class="muted small">{t("No invitations from an encrypted calendar yet")}</p>
    {:else if chosen && !canInvite(jmap, chosen.accountId)}
      <p class="muted small">{t("Nobody can be invited or told from this calendar: its account has no mail")}</p>
    {:else}
      <label>
        <span>{t("Participants")}</span>
        <input type="text" placeholder={t("Addresses, separated by commas")} bind:value={participants} disabled={!canEdit || single} />
      </label>
    {/if}
    {#if about?.participants}
      <ul class="participants">
        {#if about.organizerCalendarAddress}
          <li>{t("Organizer")}: {address({ calendarAddress: about.organizerCalendarAddress })}</li>
        {/if}
        {#each Object.values(about.participants).filter((entry) => !entry.roles?.owner) as entry, index (index)}
          <li>
            {entry.name ?? address(entry)} –
            <span class="muted">{t(STATUS[entry.participationStatus ?? "needs-action"] ?? "No answer yet")}</span>
          </li>
        {/each}
      </ul>
    {/if}
    <label>
      <span>{t("Description")}</span>
      <textarea rows={4} bind:value={description} disabled={!canEdit}></textarea>
    </label>
    {#if chosen}
      <Attachments
        bind:links
        bind:uploading
        accountId={chosen.accountId}
        from={instance?.accountId ?? chosen.accountId}
        {canEdit}
        sealed={sealedChoice}
        invites={participants.trim() !== ""}
      />
    {/if}
    {#if instance && !organizer && mine}
      <div class="answer">
        <span>
          {t("Your answer")}: <b>{t(STATUS[mine[1].participationStatus ?? "needs-action"] ?? "No answer yet")}</b>
        </span>
        {#each answers as [status, label] (status)}
          <button
            type="button"
            disabled={busy}
            onclick={() =>
              void run(() => answer(jmap, instance.accountId, instance.baseEventId ?? instance.id, mine[0], status))}
          >
            {t(label)}
          </button>
        {/each}
      </div>
    {/if}
    {#if instance && base.value}
      <p class="muted small">{when(instance)}</p>
    {/if}
    <Failure {error} />
    <div class="actions end">
      {#if canRemove}
        <button
          type="button"
          class="danger"
          disabled={busy}
          onclick={async () =>
            (await sure(single ? t("Delete this event of the series?") : t("Delete this?"), t("Delete"))) && void destroy()}
        >
          {t("Delete")}
        </button>
      {/if}
      <span class="grow"></span>
      <button type="button" class="quiet" onclick={() => onclose(false)}>{t("Cancel")}</button>
      {#if canEdit}
        <button type="submit" class="primary" disabled={busy || uploading > 0}>{t("Save")}</button>
      {/if}
    </div>
  </form>
</div>
