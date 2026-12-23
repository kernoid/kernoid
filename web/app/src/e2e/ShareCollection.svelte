<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- With whom a calendar, task list or address book is shared, and what they may do in it (KPR 0004, 9 and 14); an
     encrypted one hands over its key too (KPR 0006, 7). -->
<script lang="ts" generics="L extends Level">
  import Dialog from "../admin/ui/Dialog.svelte";
  import { useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { type Principal, principals } from "../files/model.js";
  import { t } from "../i18n.js";
  import People, { type Level, type Shared } from "../ui/People.svelte";
  import { shareSealed } from "./sealed.js";
  import Waiting from "./Waiting.svelte";

  let {
    using,
    collection,
    sealed,
    levels = ["read", "edit", "full"] as L[],
    levelOf,
    grant,
    onclose,
  }: {
    /** The JMAP capability it is of. */
    using: string;
    collection: { id: string; accountId: string; name: string; shareWith?: Record<string, unknown> | null };
    sealed: boolean;
    levels?: L[];
    /** At which level it is shared with a principal now. */
    levelOf: (principal: string) => L;
    /** Shares it with these and no one else. */
    grant: (entries: Shared<L>[]) => Promise<void>;
    onclose: (saved: boolean) => void;
  } = $props();

  const jmap = useJmap();
  let entries = $state<Shared<L>[]>([]);
  let waiting = $state<Principal[]>([]);
  let error = $state<unknown>();
  // Saved before they are known, those shared with already would be taken away.
  let ready = $state(false);
  let busy = $state(false);
  // svelte-ignore state_referenced_locally
  principals(jmap, Object.keys(collection.shareWith ?? {}))
    .then((known) => {
      entries = known.map((principal) => ({ principal, level: levelOf(principal.id) }));
      ready = true;
    })
    .catch((failure: unknown) => (error = failure));

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    error = undefined;
    busy = true;
    try {
      const people = entries.map((entry) => entry.principal);
      if (sealed) waiting = await shareSealed(jmap, using, collection.accountId, collection.id, people, () => grant(entries));
      else await grant(entries);
      if (waiting.length === 0) onclose(true);
    } catch (failure) {
      error = failure;
    } finally {
      busy = false;
    }
  }
</script>

<Dialog
  title={waiting.length > 0 ? t("Shared – some still wait for the key") : `${t("Share")} „${collection.name}“`}
  onClose={() => onclose(waiting.length > 0)}
>
  {#if waiting.length > 0}
    <Waiting {waiting} onclose={() => onclose(true)} />
  {:else}
    <form onsubmit={(event) => void save(event)}>
      <People bind:entries {levels} />
      {#if sealed}
        <p class="muted small">
          {t("Whoever it is not shared with any more gets nothing new from kernoid and no key. What they have read already, or a key an app of theirs has kept, cannot be taken back.")}
        </p>
      {/if}
      <Failure {error} />
      <div class="actions end">
        <button type="button" class="quiet" onclick={() => onclose(false)}>{t("Cancel")}</button>
        <button type="submit" class="primary" disabled={!ready || busy}>{t("Save")}</button>
      </div>
    </form>
  {/if}
</Dialog>
