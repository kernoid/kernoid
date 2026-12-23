<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- With whom a task list is shared, and what they may do in it (KPR 0004, 14). -->
<script lang="ts">
  import Dialog from "../admin/ui/Dialog.svelte";
  import { useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { principals } from "../files/model.js";
  import { t } from "../i18n.js";
  import People, { type Shared } from "../ui/People.svelte";
  import { LEVELS, type List, level, updateList } from "./model.js";

  let { list, onclose }: { list: List; onclose: (saved: boolean) => void } = $props();

  const jmap = useJmap();
  let entries = $state<Shared[]>([]);
  let error = $state<unknown>();
  // Saved before they are known, those shared with already would be taken away.
  let ready = $state(false);
  // svelte-ignore state_referenced_locally
  const current = list.shareWith ?? {};
  principals(jmap, Object.keys(current))
    .then((known) => {
      entries = known.map((principal) => ({ principal, level: level(current[principal.id] ?? LEVELS.read) }));
      ready = true;
    })
    .catch((failure: unknown) => (error = failure));

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    error = undefined;
    try {
      const shareWith = Object.fromEntries(entries.map((entry) => [entry.principal.id, LEVELS[entry.level]]));
      await updateList(jmap, list, { shareWith });
      onclose(true);
    } catch (failure) {
      error = failure;
    }
  }
</script>

<Dialog title={`${t("Share")} „${list.name}“`} onClose={() => onclose(false)}>
  <form onsubmit={(event) => void save(event)}>
    <People bind:entries />
    <Failure {error} />
    <div class="actions end">
      <button type="button" class="quiet" onclick={() => onclose(false)}>{t("Cancel")}</button>
      <button type="submit" class="primary" disabled={!ready}>{t("Save")}</button>
    </div>
  </form>
</Dialog>
