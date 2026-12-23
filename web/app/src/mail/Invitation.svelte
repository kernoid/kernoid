<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The events an email brings, each with whether it is in the calendar, and a button that adds it (`invitation.ts`). All of
     it is somebody else's text, and shown as text. -->
<script lang="ts">
  import { CalendarPlus, Check } from "../ui/icons.js";
  import Icon from "../ui/Icon.svelte";

  import { changed, resource, touch, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { counted, locale, t } from "../i18n.js";
  import { type Offer, add, calendarFiles, offers, organizerOf, place, saysOwn, short, whenOf } from "./invitation.js";
  import type { Email } from "./model.js";

  let { store, email }: { store: string; email: Email } = $props();

  const jmap = useJmap();
  const key = $derived(`${store}/${email.id}`);
  const sealed = $derived(Boolean(email.sealed));
  const found = resource(
    () => key,
    () => offers(jmap, store, email),
  );
  const there = resource(
    () => (found.value?.list.length ? { uids: found.value.list.map(({ uid }) => uid), version: changed("CalendarEvent"), lists: changed("Calendar") } : undefined),
    ({ uids }) => place(jmap, uids),
  );
  let chosen = $state("");
  let busy = $state(false);
  let error = $state<unknown>();

  const target = $derived(there.value?.calendars.find((calendar) => calendar.id === chosen) ?? there.value?.calendars[0]);

  async function take(offer: Offer): Promise<void> {
    const at = there.value;
    if (!at || !target) return;
    busy = true;
    error = undefined;
    try {
      await add(jmap, offer, target, at.own);
      touch("CalendarEvent");
      await there.refetch();
    } catch (failure) {
      error = failure;
    } finally {
      busy = false;
    }
  }
</script>

{#if sealed}
  {#if calendarFiles(email).length > 0}
    <p class="muted small">{t("This email brings an event. It is encrypted, and the server would have to read the event to add it: save the file to use it.")}</p>
  {/if}
{:else}
  {#each found.value?.list ?? [] as offer (`${offer.uid} ${offer.event.recurrenceId ?? ""}`)}
    {@const { event, uid } = offer}
    {@const organizer = organizerOf(event)}
    {@const location = short(Object.values(event.locations ?? {})[0]?.name)}
    <section class="invitation" aria-label={t("Event")}>
      <strong>{short(event.title) || t("(no title)")}</strong>
      <span>{whenOf(event, locale)}</span>
      {#if event.recurrenceRule}<span class="muted small">{t("Part of a series")}</span>{/if}
      {#if location}<span class="muted small">{t("Location")}: {location}</span>{/if}
      {#if organizer}<span class="muted small">{t("Organizer")}: {organizer}</span>{/if}
      {#if offer.cancelled}<span class="error">{t("Cancelled")}</span>{/if}
      {#if there.value?.known.has(uid)}
        <span class="there"><Icon icon={Check} size={16} />{t("In your calendar")}</span>
      {:else if there.value && offer.addable}
        {#if target}
          <div class="actions">
            <button type="button" disabled={busy} onclick={() => void take(offer)}><Icon icon={CalendarPlus} size={17} />{t("Add to my calendar")}</button>
            {#if there.value.calendars.length > 1}
              <select aria-label={t("Calendar")} value={target.id} onchange={(change) => (chosen = change.currentTarget.value)}>
                {#each there.value.calendars as calendar (calendar.id)}
                  <option value={calendar.id}>{calendar.name}</option>
                {/each}
              </select>
            {/if}
          </div>
          <span class="muted small">
            {saysOwn(event, there.value.own)
              ? t("It names you as its organizer, but is not in your calendar. It is added without its participants, and nobody is told.")
              : t("Nobody is told that you add it.")}
          </span>
        {:else}
          <span class="muted small">{t("You have no calendar that can take it. Encrypted calendars cannot: the server could not keep the event up to date.")}</span>
        {/if}
      {/if}
    </section>
  {/each}
  {#if found.value?.more}
    <p class="muted small">{counted(found.value.more, "One more event in this email is not shown.", "{count} more events in this email are not shown.")}</p>
  {/if}
  {#if found.value?.problem === "tooLarge"}
    <p class="muted small">{t("The calendar file in this email is too large to be shown here.")}</p>
  {:else if found.value?.problem === "unreadable"}
    <p class="muted small">{t("The calendar file in this email has no event that can be shown.")}</p>
  {/if}
  <Failure error={error ?? found.error ?? there.error} />
{/if}
