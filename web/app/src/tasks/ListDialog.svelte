<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A task list: made, or its name and colour changed – those of a shared list for oneself alone. -->
<script lang="ts">
  import Dialog from "../admin/ui/Dialog.svelte";
  import { useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { t } from "../i18n.js";
  import { e2e } from "../e2e/e2e.svelte.js";
  import { focused } from "../ui/focus.js";
  import { type List, createEncryptedList, createList, encrypted, listKey, updateList } from "./model.js";

  let { list, onclose }: { list?: List | undefined; onclose: (saved?: string) => void } = $props();

  const jmap = useJmap();
  // svelte-ignore state_referenced_locally
  let name = $state(list?.name ?? "");
  // Only `#rrggbb` fits the field: another colour stays until one is chosen.
  // svelte-ignore state_referenced_locally
  const before = /^#[0-9a-f]{6}$/i.test(list?.color ?? "") ? (list?.color ?? "") : "#3ddc97";
  let color = $state(before);
  // svelte-ignore state_referenced_locally
  let isDefault = $state(list?.isDefault ?? false);
  // svelte-ignore state_referenced_locally
  let subscribed = $state(list?.isSubscribed ?? true);
  let sealed = $state(false);
  let error = $state<unknown>();
  let busy = $state(false);

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    error = undefined;
    try {
      if (!list) return onclose(await (sealed ? createEncryptedList : createList)(jmap, name.trim(), color));
      const patch = {
        ...(name.trim() === list.name ? {} : { name: name.trim() }),
        ...(color === before ? {} : { color }),
        ...(subscribed === list.isSubscribed ? {} : { isSubscribed: subscribed }),
      };
      await updateList(jmap, list, patch, isDefault && !list.isDefault);
      onclose(listKey(list));
    } catch (failure) {
      error = failure;
    } finally {
      busy = false;
    }
  }
</script>

<Dialog title={list ? t("Edit task list") : t("New task list")} onClose={() => onclose()}>
  <form onsubmit={(event) => void save(event)}>
    <label>
      <span>{t("Name")}</span>
      <input type="text" required {@attach focused} bind:value={name} />
      {#if list?.shared}<small class="muted">{t("Name and colour are yours alone; others keep theirs.")}</small>{/if}
    </label>
    <label>
      <span>{t("Colour")}</span>
      <input type="color" bind:value={color} />
    </label>
    {#if !list && e2e.available && e2e.settings?.policy.collections !== "forbidden"}
      <label class="inline">
        <input type="checkbox" name="sealed" bind:checked={sealed} disabled={!e2e.unlocked} />
        <span>
          {t("End-to-end encrypted")}
          <small class="muted">
            – {e2e.unlocked
              ? t("only you and those you share it with can read its tasks; no reminders, and calendar programs do not show it")
              : t("Unlock your key on the account page first")}
          </small>
        </span>
      </label>
    {/if}
    {#if list && !list.shared && !encrypted(list)}
      <label class="inline">
        <input type="checkbox" bind:checked={isDefault} disabled={list.isDefault} />
        <span>{t("New tasks go here unless another list is chosen")}</span>
      </label>
    {:else if list?.shared}
      <label class="inline">
        <input type="checkbox" bind:checked={subscribed} />
        <span>{t("Subscribe: reminders you set in this list come")}</span>
      </label>
    {/if}
    <Failure {error} />
    <div class="actions end">
      <button type="button" class="quiet" onclick={() => onclose()}>{t("Cancel")}</button>
      <button type="submit" class="primary" disabled={busy || !name.trim()}>{list ? t("Save") : t("Create")}</button>
    </div>
  </form>
</Dialog>
