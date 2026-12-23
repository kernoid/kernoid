<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Somebody else's event that is private (KPR 0004, 9.1): when it is, whose calendar it is in, and why there is no
     more. -->
<script lang="ts">
  import Dialog from "../admin/ui/Dialog.svelte";
  import { locale, t } from "../i18n.js";
  import { focused } from "../ui/focus.js";
  import type { Calendar, CalendarEvent } from "./model.js";

  let { event, calendar, onclose }: { event: CalendarEvent; calendar: Calendar | undefined; onclose: () => void } = $props();

  const when = $derived.by(() => {
    const day = (date: Date): string => date.toLocaleDateString(locale, { dateStyle: "full" });
    if (event.showWithoutTime) return day(new Date(`${event.start.slice(0, 10)}T00:00:00`));
    const start = new Date(event.utcStart ?? event.start);
    const time = (date: Date): string => date.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
    return `${day(start)}, ${time(start)}${event.utcEnd ? ` – ${time(new Date(event.utcEnd))}` : ""}`;
  });
</script>

<Dialog title={t("Private event")} onClose={onclose}>
  <p>{when}{event.recurrenceRule || event.baseEventId ? ` · ${t("Part of a series")}` : ""}</p>
  {#if calendar}<p class="muted">{calendar.name} ({calendar.shared})</p>{/if}
  <p class="muted">{t("Whoever shares this calendar keeps this event private: you see when it is, nothing else.")}</p>
  <div class="actions end">
    <button type="button" {@attach focused} onclick={onclose}>{t("Close")}</button>
  </div>
</Dialog>
