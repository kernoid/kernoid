<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- With whom a folder is shared, and at which level: read, edit, or full (which may share on). -->
<script lang="ts">
  import { useJmap } from "../app.svelte.js";
  import Waiting from "../e2e/Waiting.svelte";
  import Failure from "../Failure.svelte";
  import { t } from "../i18n.js";
  import { modal } from "../ui/modal.js";
  import People, { type Shared } from "../ui/People.svelte";
  import { type FileNode, LEVELS, type Principal, level, rightsAt, share, sharedWith } from "./model.js";
  import { share as shareSpace } from "./spaces.js";
  import { giveKeys } from "./vault.js";

  let { account, node, onclose }: { account: string; node: FileNode; onclose: (saved: boolean) => void } = $props();

  const jmap = useJmap();
  let entries = $state<Shared[]>([]);
  let error = $state<unknown>();
  // Saved before they are known, those shared with already would be taken away.
  let ready = $state(false);
  let busy = $state(false);

  // svelte-ignore state_referenced_locally
  const before = node.shareWith ?? {};
  sharedWith(jmap, before, (id) => level(before[id] ?? LEVELS.read))
    .then((known) => {
      entries = known;
      ready = true;
    })
    .catch((failure: unknown) => (error = failure));

  /** Who was shared a vault with but has no key of it yet: groups, and people without a key of their own. */
  let waiting = $state<Principal[]>([]);

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!ready || busy) return;
    busy = true;
    error = undefined;
    try {
      await share(jmap, account, node, rightsAt(entries, before));
      // A vault's key goes to everyone it is shared with, wrapped for their key (KPR 0006, 6).
      // A vault on a space makes them members, each with a code of the space sealed to their key (KPR 0006, 10).
      if (node["kernoid:vaultKey"] || node["kernoid:space"]) {
        waiting = node["kernoid:space"]
          ? await shareSpace(jmap, account, node, entries)
          : await giveKeys(jmap, account, node.id, entries.map((entry) => entry.principal));
        if (waiting.length > 0) return;
      }
      onclose(true);
    } catch (failure) {
      error = failure;
    } finally {
      busy = false;
    }
  }

  const keyboard = modal(() => onclose(waiting.length > 0));
</script>

<div {@attach keyboard} class="overlay" role="dialog" aria-modal="true" aria-label={t("Share")}>
  {#if waiting.length > 0}
    <div class="dialog">
      <h2>{t("Shared – some still wait for the key")}</h2>
      <Waiting {waiting} onclose={() => onclose(true)} />
    </div>
  {:else}
    <form class="dialog" onsubmit={(event) => void save(event)}>
      <h2>{t("Share")} {t("“{name}”", { name: node.name })}</h2>
      <People bind:entries />
      <Failure {error} />
      <div class="actions end">
        <button type="button" class="quiet" onclick={() => onclose(false)}>{t("Cancel")}</button>
        <button type="submit" class="primary" disabled={!ready || busy}>{t("Save")}</button>
      </div>
    </form>
  {/if}
</div>
