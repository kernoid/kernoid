<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Contacts: the address books' cards, one shown, made and changed here. -->
<script lang="ts">
  import { Lock, Pencil, Search, Share2, Trash2, UserPlus } from "../ui/icons.js";
  import Icon from "../ui/Icon.svelte";

  import Avatar from "../ui/Avatar.svelte";
  import { changed, resource, touch, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { t } from "../i18n.js";
  import { sure } from "../ui/sure.svelte.js";
  import { ask } from "../ui/ask.svelte.js";
  import CardDialog from "./CardDialog.svelte";
  import { type AddressBook, type Card, addressBooks, cards, LEVELS, encryptedBook, fullName, photoOf, level, remove, shareBook } from "./model.js";
  import { current, e2e, refresh as refreshE2e } from "../e2e/e2e.svelte.js";
  import { createSealedCollection } from "../e2e/sealed.js";
  import ShareCollection from "../e2e/ShareCollection.svelte";
  import Unlock from "../e2e/Unlock.svelte";
  import { CONTACTS } from "../jmap.js";

  const jmap = useJmap();
  const books = resource(() => changed("AddressBook") + 1, () => addressBooks(jmap));
  let search = $state("");
  let query = $state("");
  const list = resource(
    () => (books.value ? { shown: books.value, text: query, version: changed("ContactCard") } : undefined),
    ({ shown, text }) => cards(jmap, shown, text),
  );
  let open = $state<Card>();
  let editing = $state<Card | "new">();

  const bookOf = (card: Card) =>
    books.value?.find((book) => book.accountId === card.accountId && card.addressBookIds[book.id]);

  // Encrypted address books (KPR 0006, 7) need the account's key unlocked on this page.
  void refreshE2e(jmap).catch(() => undefined);
  let making = $state<unknown>();
  let sharing = $state<AddressBook>();
  const withoutKey = $derived(list.value ? (books.value ?? []).filter((book) => book.locked) : []);

  async function newEncryptedBook(): Promise<void> {
    const name = await ask(t("Name of the new encrypted address book"));
    if (!name?.trim()) return;
    making = undefined;
    createSealedCollection(jmap, CONTACTS, "AddressBook", jmap.account(CONTACTS), name.trim())
      .then(() => touch("AddressBook"))
      .catch((failure: unknown) => (making = failure));
  }

  async function removeCard(card: Card): Promise<void> {
    if (!(await sure(t("Delete this?"), t("Delete")))) return;
    making = undefined;
    try {
      await remove(jmap, card, books.value ?? []);
      open = undefined;
      touch("ContactCard");
    } catch (failure) {
      making = failure;
    }
  }

  /** Where the photo kernoid keeps of a contact is. */
  function photoUrl(card: Card): string | undefined {
    const photo = photoOf(card);
    return photo?.blobId && jmap.downloadPath(card.accountId, photo.blobId, "photo", photo.mediaType ?? "image/png");
  }
</script>

<main class="two">
  <section class="list">
    <div class="search row">
      <form
        class="grow"
        onsubmit={(event) => {
          event.preventDefault();
          query = search;
        }}
      >
        <Icon icon={Search} size={16} />
        <input type="search" placeholder={t("Search")} aria-label={t("Search")} bind:value={search} />
      </form>
      <button type="button" class="primary icon" aria-label={t("New contact")} data-tip={t("New contact")} onclick={() => (editing = "new")}>
        <Icon icon={UserPlus} size={18} />
      </button>
    </div>
    <Failure error={books.error ?? list.error ?? making} />
    {#if e2e.available && current() && !e2e.unlocked && (books.value ?? []).some(encryptedBook)}
      <div class="pad">
        <p class="muted small">{t("Encrypted address books show their contacts once your key is unlocked on this page.")}</p>
        <Unlock onunlock={() => touch("ContactCard")} />
      </div>
    {/if}
    {#if e2e.available && e2e.settings?.policy.collections !== "forbidden"}
      <div class="pad">
        <button
          type="button"
          class="quiet small"
          disabled={!e2e.unlocked}
          data-tip={e2e.unlocked ? t("Its contacts only those it is shared with can read") : t("Unlock your key on the account page first")}
          onclick={() => void newEncryptedBook()}><Icon icon={Lock} size={13} />{t("New encrypted address book")}</button
        >
      </div>
    {/if}
    {#if e2e.unlocked && withoutKey.length > 0}
      <p class="muted small pad">
        {t("End-to-end encrypted, and nobody has given you the key yet: whoever shared it does so by sharing it again.")}
        {withoutKey.map((book) => book.name).join(", ")}
      </p>
    {/if}
    <ul class="legend pad" aria-label={t("Address books")}>
      {#each books.value ?? [] as book (`${book.accountId}/${book.id}`)}
        <li class="chip">
          {#if encryptedBook(book)}<Icon icon={Lock} size={12} aria-label={t("End-to-end encrypted")} />{/if}
          {book.name}
          {#if book.shared}<small class="muted"> · {book.shared}</small>{/if}
          {#if book.myRights.mayShare}
            <button
              type="button"
              class="icon quiet"
              aria-label={`${t("Share")}: ${book.name}`}
              data-tip={t("Share")}
              onclick={() => (sharing = book)}><Icon icon={Share2} size={13} /></button
            >
          {/if}
        </li>
      {/each}
    </ul>
    {#if list.value?.length === 0}
      <p class="muted pad">{t("No contacts")}</p>
    {/if}
    <ul class="items">
      {#each list.value ?? [] as card (`${card.accountId}/${card.id}`)}
        <li>
          <button type="button" class:active={open?.id === card.id} onclick={() => (open = card)}>
            <Avatar name={fullName(card)} address={Object.values(card.emails ?? {})[0]?.address ?? ""} src={photoUrl(card)} size={36} />
            <span class="text">
              <span class="who">{fullName(card)}</span>
              <span class="preview">{Object.values(card.emails ?? {})[0]?.address ?? ""}</span>
            </span>
          </button>
        </li>
      {/each}
    </ul>
  </section>
  <section class="read">
    {#if open}
      {@const card = open}
      {@const book = bookOf(card)}
      <article>
        <div class="actions">
          {#if book?.myRights.mayWrite}
            <button type="button" onclick={() => (editing = card)}><Icon icon={Pencil} size={17} />{t("Edit")}</button>
            <button type="button" class="icon danger" aria-label={t("Delete")} data-tip={t("Delete")} onclick={() => removeCard(card)}>
              <Icon icon={Trash2} size={17} />
            </button>
          {/if}
        </div>
        <div class="sender contact-head">
          <Avatar name={fullName(card)} address={Object.values(card.emails ?? {})[0]?.address ?? ""} src={photoUrl(card)} size={56} />
          <h2>{fullName(card)}</h2>
        </div>
        <dl class="headers">
          {#each Object.values(card.emails ?? {}) as email, index (index)}
            <dt>{t("Email")}</dt>
            <dd><a href={`mailto:${email.address}`}>{email.address}</a></dd>
          {/each}
          {#each Object.values(card.phones ?? {}) as phone, index (index)}
            <dt>{t("Phone")}</dt>
            <dd><a href={`tel:${phone.number}`}>{phone.number}</a></dd>
          {/each}
          {#each Object.values(card.organizations ?? {}) as organization, index (index)}
            <dt>{t("Organization")}</dt>
            <dd>{organization.name}</dd>
          {/each}
          {#if book}
            <dt>{t("Address books")}</dt>
            <dd>{book.shared ? `${book.name} (${t("Shared by")} ${book.shared})` : book.name}</dd>
          {/if}
        </dl>
        {#each Object.values(card.notes ?? {}) as note, index (index)}
          <pre class="body">{note.note}</pre>
        {/each}
      </article>
    {:else}
      <p class="muted pad">{t("Select a contact")}</p>
    {/if}
  </section>
  {#if editing}
    <CardDialog
      card={editing === "new" ? undefined : editing}
      books={(books.value ?? []).filter((book) => book.myRights.mayWrite)}
      onclose={(saved) => {
        editing = undefined;
        open = undefined;
        if (saved) touch("ContactCard");
      }}
    />
  {/if}
</main>

{#if sharing}
  {@const book = sharing}
  <ShareCollection
    using={CONTACTS}
    collection={book}
    sealed={encryptedBook(book)}
    levelOf={(id) => level(book.shareWith?.[id] ?? LEVELS.read)}
    grant={(people) => shareBook(jmap, book, Object.fromEntries(people.map((one) => [one.principal.id, LEVELS[one.level]])))}
    onclose={(saved) => {
      sharing = undefined;
      if (saved) touch("AddressBook");
    }}
  />
{/if}
