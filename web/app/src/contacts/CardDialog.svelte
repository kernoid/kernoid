<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A contact made or changed: name, email, phone, organisation, address book, note. -->
<script lang="ts">
  import { useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { t } from "../i18n.js";
  import { JmapError } from "../errors.js";
  import { LARGEST_PICTURE, PICTURES, homeOf, upload } from "../ui/attachments.js";
  import Avatar from "../ui/Avatar.svelte";
  import { modal } from "../ui/modal.js";
  import { type AddressBook, type Card, type CardForm, create, encryptedBook, fullName, photoOf, update } from "./model.js";

  let { card, books, onclose }: { card: Card | undefined; books: AddressBook[]; onclose: (saved: boolean) => void } =
    $props();

  const jmap = useJmap();
  const first = <T,>(record: Record<string, T> | undefined) => Object.values(record ?? {})[0];
  // svelte-ignore state_referenced_locally
  const initial = card
    ? books.find((entry) => entry.accountId === card.accountId && card.addressBookIds[entry.id])
    : books.find((entry) => entry.isDefault);
  let book = $state(initial ? `${initial.accountId}/${initial.id}` : "");
  // svelte-ignore state_referenced_locally
  let name = $state(card ? fullName(card) : "");
  // svelte-ignore state_referenced_locally
  let email = $state(first(card?.emails)?.address ?? "");
  // svelte-ignore state_referenced_locally
  let phone = $state(first(card?.phones)?.number ?? "");
  // svelte-ignore state_referenced_locally
  let organization = $state(first(card?.organizations)?.name ?? "");
  // svelte-ignore state_referenced_locally
  let note = $state(first(card?.notes)?.note ?? "");
  let error = $state<unknown>();
  // Another photo, or none; without a choice it stays as it is.
  let chosen = $state.raw<CardForm["photo"]>();
  let sending = $state(false);
  // svelte-ignore state_referenced_locally
  const photo = $derived(chosen === undefined ? card && photoOf(card) : chosen);
  const target = $derived(books.find((entry) => `${entry.accountId}/${entry.id}` === book));
  const sealed = $derived(target ? encryptedBook(target) : false);

  async function choose(file: File | undefined): Promise<void> {
    if (!file || !target) return;
    error = undefined;
    sending = true;
    try {
      if (file.type && !PICTURES.split(",").includes(file.type)) throw new JmapError("invalidProperties", "media: this is not a picture");
      const blobId = await upload(jmap, target.accountId, file, LARGEST_PICTURE, () => undefined);
      chosen = { blobId, mediaType: file.type || "application/octet-stream" };
    } catch (failure) {
      error = failure;
    } finally {
      sending = false;
    }
  }

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!target) return;
    const form: CardForm = { book: target, name, email, phone, organization, note, ...(chosen === undefined || sealed ? {} : { photo: chosen }) };
    try {
      if (card) await update(jmap, card, form, books);
      else await create(jmap, form);
      onclose(true);
    } catch (failure) {
      error = failure;
    }
  }

  const keyboard = modal(() => onclose(false));
</script>

<div {@attach keyboard} class="overlay" role="dialog" aria-modal="true" aria-label={t("New contact")}>
  <form class="dialog" onsubmit={(event) => void save(event)}>
    <div class="field">
      <span>{t("Picture")}</span>
      {#if sealed}
        <p class="muted small">
          {photo ? t("The picture does not go along into an encrypted address book.") : t("A contact of an encrypted address book has no picture.")}
        </p>
      {:else}
        <div class="row">
          <Avatar
            {name}
            address={email}
            size={56}
            src={photo?.blobId
              ? jmap.downloadPath(homeOf(photo.blobId, card?.accountId ?? target?.accountId ?? ""), photo.blobId, "photo", photo.mediaType ?? "image/png")
              : undefined}
          />
          <label class="button">
            {sending ? t("Uploading") : t("Choose a picture")}
            <input
              type="file"
              accept={PICTURES}
              class="unseen"
              disabled={sending}
              onchange={(event) => {
                const { currentTarget: input } = event;
                void choose(input.files?.[0]).finally(() => (input.value = ""));
              }}
            />
          </label>
          {#if photo}
            <button type="button" onclick={() => (chosen = null)}>{t("Remove")}</button>
          {/if}
        </div>
        <p class="muted small">{t("Up to 5 MB.")}</p>
      {/if}
    </div>
    <label>
      <span>{t("Name")}</span>
      <input type="text" required bind:value={name} />
    </label>
    <label>
      <span>{t("Email")}</span>
      <input type="email" bind:value={email} />
    </label>
    <label>
      <span>{t("Phone")}</span>
      <input type="tel" bind:value={phone} />
    </label>
    <label>
      <span>{t("Organization")}</span>
      <input type="text" bind:value={organization} />
    </label>
    <label>
      <span>{t("Address books")}</span>
      <select bind:value={book}>
        {#each books as entry (`${entry.accountId}/${entry.id}`)}
          <option value={`${entry.accountId}/${entry.id}`}>{entry.shared ? `${entry.name} (${entry.shared})` : entry.name}</option>
        {/each}
      </select>
    </label>
    <label>
      <span>{t("Note")}</span>
      <textarea rows={3} bind:value={note}></textarea>
    </label>
    <Failure {error} />
    <div class="actions end">
      <button type="button" class="quiet" onclick={() => onclose(false)}>{t("Cancel")}</button>
      <button type="submit" class="primary" disabled={sending}>{t("Save")}</button>
    </div>
  </form>
</div>

<style>
  label.button {
    margin: 0;
  }
  label.button:focus-within {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  /* There for the keyboard and for screen readers. */
  .unseen {
    position: absolute;
    width: 1px;
    height: 1px;
    opacity: 0;
    overflow: hidden;
  }
</style>
