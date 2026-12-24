<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Mail: the mailboxes (Folders.svelte), the emails of the one chosen, the one read, and writing. Emails are chosen one
     by one, with Ctrl or ⌘ more, with Shift a range – and dragged onto a folder to move them there. -->
<script lang="ts">
  import {
    ArrowLeft,
    Download,
    Flag,
    FolderInput,
    Forward,
    Lock,
    MailOpen,
    Paperclip,
    Reply,
    ReplyAll,
    Search,
    Settings,
    SquarePen,
    Trash2,
    X,
  } from "../ui/icons.js";
  import Icon from "../ui/Icon.svelte";

  import { admin, need } from "../admin/api.svelte.js";
  import { changed, loaded, resource, touch, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import Viewer from "../files/Viewer.svelte";
  import { kindOf } from "../files/kind.js";
  import { formatSize } from "../files/model.js";
  import { NotDestroyed } from "../errors.js";
  import { counted, locale, t } from "../i18n.js";
  import { saveFile } from "../ui/save.js";
  import { sure } from "../ui/sure.svelte.js";
  import Avatar from "../ui/Avatar.svelte";
  import FileIcon from "../ui/FileIcon.svelte";
  import type { Closed, ComposeStart } from "./Compose.svelte";
  import { toast } from "../ui/toasts.svelte.js";
  import { deletesForGood, emailsQuestion } from "./deleting.js";
  import Folders, { EMAILS } from "./Folders.svelte";
  import { showHtml } from "./html.js";
  import {
    PAGE,
    type BodyPart,
    type Email,
    type EmailSummary,
    type Mailbox,
    answered,
    bodyHtml,
    bodyText,
    destroy,
    email,
    emails,
    emptyMailbox,
    formatAddresses,
    mailStores,
    mailboxTree,
    mailboxes,
    moveMany,
    originalPath,
    setKeyword,
    unsend,
  } from "./model.js";
  import { boxName } from "./names.js";
  import { refresh as refreshE2e } from "../e2e/e2e.svelte.js";
  import Unlock from "../e2e/Unlock.svelte";
  import Invitation from "./Invitation.svelte";
  import { type Organized, calendarFiles, hasCalendars, organized } from "./invitation.js";

  function when(iso: string): string {
    const date = new Date(iso);
    const today = new Date();
    return date.toDateString() === today.toDateString()
      ? date.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" })
      : date.toLocaleDateString(locale, {
          day: "numeric",
          month: "short",
          ...(date.getFullYear() === today.getFullYear() ? {} : { year: "numeric" }),
        });
  }

  function sender(summary: EmailSummary): string {
    const from = summary.from?.[0];
    return from ? from.name || from.email : "";
  }

  function storedOriginal(): boolean {
    try {
      return localStorage.getItem("kernoid.mail.original") === "on";
    } catch {
      return false;
    }
  }

  const jmap = useJmap();
  /** The own mail account and the shared mailboxes reached; each with its folders. */
  const stores = mailStores(jmap);
  const allBoxes = resource(
    () => [changed("Mailbox"), changed("Email")],
    async () => Object.fromEntries(await Promise.all(stores.map(async (entry) => [entry.id, await mailboxes(jmap, entry.id)] as const))),
  );
  /** The mail account shown. */
  let store = $state(stores[0]?.id ?? "");
  const boxes = $derived(allBoxes.value?.[store] ?? []);
  const settings = loaded(() => need(admin.GET("/v1/account/mail-settings")).catch(() => undefined));
  let selected = $state<string>();
  let search = $state("");
  let query = $state("");
  let open = $state<string>();
  /** The emails chosen beyond the one open – for moving or deleting several at once. */
  let chosen = $state<string[]>([]);
  let anchor = $state<string>();
  // HTML emails readable (cleaned) or as their sender laid them out; kept per browser.
  let original = $state(storedOriginal());
  let composing = $state<ComposeStart>();
  /** The event the email forwarded is about, if the reader organizes it – and whether it is open, to invite somebody. */
  let organizes = $state.raw<Organized>();
  let inviting = $state.raw<Organized>();
  let viewing = $state<BodyPart>();
  let error = $state<unknown>();

  function setOriginal(on: boolean): void {
    original = on;
    try {
      localStorage.setItem("kernoid.mail.original", on ? "on" : "off");
    } catch {
      // Not kept: readable next time.
    }
  }

  $effect(() => {
    const list = boxes;
    if (list.length > 0 && (!selected || !list.some((box) => box.id === selected))) {
      selected = list.find((box) => box.role === "inbox")?.id ?? list[0]?.id;
    }
  });

  /** How many emails the list shows, if there are so many. */
  let count = $state(PAGE);
  const list = resource(
    () => (selected ? { account: store, box: selected, text: query, count, version: changed("Email") } : undefined),
    ({ account, box, text, count }) => emails(jmap, account, box, text, count),
  );
  const message = resource(
    () => (open ? { account: store, id: open, version: changed("Email") } : undefined),
    ({ account, id }) => email(jmap, account, id),
  );
  // Whether the account encrypts, and its keys: encrypted mail is shown once they are unlocked.
  void refreshE2e(jmap).catch(() => undefined);

  // Reading marks as read.
  $effect(() => {
    const current = message.value;
    if (current && !current.keywords.$seen) {
      void setKeyword(jmap, store, current.id, "$seen", true).then(
        () => touch("Email"),
        (failure: unknown) => (error = failure),
      );
    }
  });

  function act(run: () => Promise<void>): void {
    error = undefined;
    run()
      .catch((failure: unknown) => {
        error = failure;
        // What is still there stays chosen.
        if (!(failure instanceof NotDestroyed)) return;
        const left = (id: string) => failure.ids.includes(id);
        chosen = chosen.filter(left);
        if (open && !left(open)) open = undefined;
      })
      // Some of it may have been done all the same.
      .finally(() => touch("Email", "Mailbox"));
  }

  const here = $derived(boxes.find((box) => box.id === selected));
  const trash = $derived(boxes.find((box) => box.role === "trash"));
  const inTrash = $derived(here?.role === "trash");
  const forGood = $derived(deletesForGood(selected, trash));
  const trashDays = $derived(settings.value?.trash_retention_days ?? settings.value?.tenant_trash_retention_days ?? null);

  /** The emails acted on: those chosen, else the one open. */
  const acting = $derived(chosen.length > 0 ? chosen : open ? [open] : []);

  async function empty(box: Mailbox): Promise<void> {
    const account = store;
    const question = counted(box.totalEmails, "Delete the one email in {name} for good?", "Delete the {count} emails in {name} for good?", { name: boxName(box) });
    if (!(await sure(question, t("Empty")))) return;
    act(async () => {
      await emptyMailbox(jmap, account, box.id);
      open = undefined;
    });
  }

  function remove(ids: string[]): void {
    act(async () => {
      // As it is now: the question leaves time for the page to change.
      const [account, from, target] = [store, selected, trash];
      if (!from) return;
      const question = emailsQuestion(ids.length, from, target);
      if (question && !(await sure(question, t("Delete for good")))) return;
      if (!target || target.id === from) {
        await destroy(jmap, account, ids, from);
      } else {
        await moveMany(jmap, account, ids, from, target.id);
      }
      open = undefined;
      chosen = [];
    });
  }

  function moveTo(ids: string[], to: string): void {
    const from = selected;
    if (!from) return;
    act(async () => {
      await moveMany(jmap, store, ids, from, to);
      open = undefined;
      chosen = [];
    });
  }

  function pick(summary: EmailSummary, event: MouseEvent): void {
    const ids = (list.value?.list ?? []).map((entry) => entry.id);
    if (event.shiftKey && (anchor ?? open)) {
      const from = ids.indexOf(anchor ?? open ?? "");
      const to = ids.indexOf(summary.id);
      chosen = ids.slice(Math.min(from, to), Math.max(from, to) + 1);
      return;
    }
    if (event.metaKey || event.ctrlKey) {
      const current = chosen.length > 0 ? chosen : open ? [open] : [];
      chosen = current.includes(summary.id) ? current.filter((id) => id !== summary.id) : [...current, summary.id];
      anchor = summary.id;
      return;
    }
    chosen = [];
    anchor = summary.id;
    open = summary.id;
  }

  function reply(current: Email, all: boolean): void {
    const { to, cc } = answered(current, all);
    const subject = current.subject ?? "";
    composing = {
      to: formatAddresses(to),
      cc: formatAddresses(cc),
      subject: /^re:/i.test(subject) ? subject : `Re: ${subject}`,
      body: "",
      quote: { from: formatAddresses(current.from), date: current.sentAt ?? current.receivedAt, text: bodyText(current), html: bodyHtml(current) },
      inReplyTo: current.messageId,
      references: [...(current.references ?? []), ...(current.messageId ?? [])],
      excludeOwn: all,
    };
  }

  function forward(current: Email): void {
    composing = {
      to: "",
      cc: "",
      subject: `Fwd: ${current.subject ?? ""}`,
      body: "",
      quote: {
        from: formatAddresses(current.from),
        date: current.sentAt ?? current.receivedAt,
        text: bodyText(current),
        html: bodyHtml(current),
        forward: current.subject ?? "",
      },
    };
    organizes = undefined;
    if (!hasCalendars(jmap) || calendarFiles(current).length === 0) return;
    const written = composing;
    // Only a hint: without it the email is forwarded all the same.
    void organized(jmap, store, current)
      .then((found) => composing === written && (organizes = found))
      .catch(() => undefined);
  }

  /** After sending: say so – with a way to take it back while it is held. */
  function sent(closed: Closed): void {
    touch("Email", "Mailbox");
    if (!closed.sent.pending) {
      toast(t("Message sent"));
      return;
    }
    const seconds = settings.value?.undo_send_seconds ?? 0;
    toast(t("Sending …"), {
      seconds,
      action: {
        label: t("Undo"),
        run: async () => {
          try {
            await unsend(jmap, closed.sent);
            touch("Email", "Mailbox");
            composing = closed.again;
          } catch {
            toast(t("Too late – the message was sent."), { kind: "error" });
          }
        },
      },
    });
    setTimeout(() => touch("Email", "Mailbox"), (seconds + 3) * 1000);
  }

  function choose(account: string, box: string): void {
    error = undefined;
    store = account;
    selected = box;
    count = PAGE;
    open = undefined;
    chosen = [];
  }

  function attachmentUrl(part: BodyPart): string {
    return jmap.downloadPath(store, part.blobId ?? "", part.name ?? "attachment", part.type);
  }

  /** A part decrypted here is saved, never opened: a `blob:` page would run as the app. */
  function saveDecrypted(part: BodyPart): void {
    if (part.content) saveFile(part.name ?? "attachment", part.content);
  }

  const blank: ComposeStart = { to: "", cc: "", subject: "", body: "" };
  const places = $derived(mailboxTree(boxes));
</script>

<main class="three mail" class:reading={Boolean(open) || chosen.length > 0}>
  <aside class="side">
    <button type="button" class="primary wide" onclick={() => (composing = { ...blank })}>
      <Icon icon={SquarePen} size={18} />{t("Write")}
    </button>
    {#each stores as entry (entry.id)}
      <Folders
        account={entry.id}
        title={settings.value?.mailbox_names?.[entry.id] || entry.name}
        address={entry.name}
        shared={!entry.own}
        onrename={async (name) => {
          await need(admin.PUT("/v1/account/mail-settings/mailbox-names/{account}", { params: { path: { account: entry.id } }, body: { name } }));
          await settings.refetch();
        }}
        boxes={allBoxes.value?.[entry.id] ?? []}
        selected={store === entry.id ? selected : undefined}
        onchoose={(box) => choose(entry.id, box)}
        onchanged={() => touch("Email", "Mailbox")}
        onerror={(failure) => (error = failure)}
      />
    {/each}
  </aside>
  <section class="list">
    <!-- On a phone the side is hidden: the mailbox and writing are here. -->
    <div class="narrow-only phone-bar">
      <select
        aria-label={t("Mailboxes")}
        value={`${store}/${selected ?? ""}`}
        onchange={(event) => {
          const [account = "", box = ""] = event.currentTarget.value.split("/");
          choose(account, box);
        }}
      >
        {#each stores as entry (entry.id)}
          <optgroup label={settings.value?.mailbox_names?.[entry.id] || entry.name}>
            {#each mailboxTree(allBoxes.value?.[entry.id] ?? []) as { box, depth } (box.id)}
              <option value={`${entry.id}/${box.id}`}>{" ".repeat(depth)}{boxName(box)}{box.unreadEmails > 0 ? ` (${box.unreadEmails})` : ""}</option>
            {/each}
          </optgroup>
        {/each}
      </select>
      <button type="button" class="primary icon" aria-label={t("Write")} onclick={() => (composing = { ...blank })}>
        <Icon icon={SquarePen} size={18} />
      </button>
    </div>
    <form
      class="search"
      onsubmit={(event) => {
        event.preventDefault();
        query = search;
        count = PAGE;
      }}
    >
      <Icon icon={Search} size={16} />
      <input type="search" placeholder={t("Search")} aria-label={t("Search")} bind:value={search} oninput={() => search === "" && (query = "")} />
    </form>
    {#if inTrash && here}
      <div class="trash-note">
        <Icon icon={Trash2} size={16} />
        <span class="grow small">
          {trashDays
            ? counted(trashDays, "Emails here are deleted for good after one day.", "Emails here are deleted for good after {days} days.")
            : t("Emails stay here until you delete them.")}
          <a href="#/account" data-tip={t("Change in your account")} aria-label={t("Change in your account")}><Icon icon={Settings} size={13} /></a>
        </span>
        {#if here.totalEmails > 0}
          <button
            type="button"
            class="danger small-button"
            onclick={() => void empty(here)}
          >
            {t("Empty")}
          </button>
        {/if}
      </div>
    {/if}
    <Failure error={list.error} />
    <!-- A phone shows the list or what is read, not both. -->
    <div class="phone"><Failure {error} /></div>
    {#if list.value?.list.length === 0}
      <p class="muted pad empty">{inTrash ? t("The Trash is empty") : t("No messages")}</p>
    {/if}
    <ul class="items">
      {#each list.value?.list ?? [] as summary (summary.id)}
        {@const picked = chosen.includes(summary.id)}
        <li>
          <button
            type="button"
            aria-label={`${sender(summary)}: ${summary.subject || t("(no subject)")}`}
            class:active={open === summary.id && chosen.length === 0}
            class:picked
            class:unread={!summary.keywords.$seen}
            draggable="true"
            ondragstart={(event) => {
              const ids = picked ? chosen : [summary.id];
              event.dataTransfer?.setData(EMAILS, JSON.stringify({ account: store, box: selected, ids }));
              event.dataTransfer?.setData("text/plain", ids.length === 1 ? summary.subject || "" : t("{count} emails", { count: ids.length }));
              if (event.dataTransfer) event.dataTransfer.effectAllowed = "move";
            }}
            onclick={(event) => pick(summary, event)}
          >
            <Avatar name={summary.from?.[0]?.name ?? ""} address={summary.from?.[0]?.email ?? ""} size={36} />
            <span class="text">
              <span class="line">
                <span class="who">{sender(summary)}</span>
                <span class="time">
                  {#if summary.hasAttachment}<Icon icon={Paperclip} size={13} aria-label={t("Attachments")} />{/if}
                  {#if summary.keywords.$flagged}<Icon icon={Flag} size={13} class="flag" aria-label={t("Flag")} />{/if}
                  {when(summary.receivedAt)}
                </span>
              </span>
              <span class="subject">
                {#if summary["kernoid:encrypted"]}<Icon icon={Lock} size={13} aria-label={t("End-to-end encrypted")} />{/if}
                {summary.subject || (summary["kernoid:encrypted"] && !summary.preview ? t("Encrypted message") : t("(no subject)"))}
              </span>
              <span class="preview">{summary.preview}</span>
            </span>
          </button>
        </li>
      {/each}
    </ul>
    {#if list.value && list.value.total > list.value.list.length}
      <div class="pad actions">
        <span class="muted small">{t("{count} of {total} emails", { count: list.value.list.length, total: list.value.total })}</span>
        <button type="button" disabled={list.loading} onclick={() => (count += PAGE)}>{t("Show more")}</button>
      </div>
    {/if}
  </section>
  <section class="read">
    <Failure error={error ?? message.error} />
    {#if chosen.length > 0}
      <div class="many">
        <h2>{counted(chosen.length, "1 email chosen", "{count} emails chosen")}</h2>
        <p class="muted">{t("Drag them onto a folder, or:")}</p>
        <div class="actions">
          <Icon icon={FolderInput} size={17} class="muted" aria-hidden="true" />
          <select
            aria-label={t("Move to")}
            onchange={(event) => {
              const to = event.currentTarget.value;
              if (to) moveTo(chosen, to);
            }}
          >
            <option value="">{t("Move to")}</option>
            {#each places.filter(({ box }) => box.id !== selected) as { box, depth } (box.id)}
              <option value={box.id}>{" ".repeat(depth)}{boxName(box)}</option>
            {/each}
          </select>
          <button type="button" class="danger" onclick={() => remove(chosen)}><Icon icon={Trash2} size={17} />{forGood ? t("Delete for good") : t("Delete")}</button>
          <button type="button" class="quiet" onclick={() => (chosen = [])}><Icon icon={X} size={17} />{t("Cancel")}</button>
        </div>
      </div>
    {:else if message.value}
      {@const current = message.value}
      {@const html = bodyHtml(current)}
      {@const path = originalPath(store, current)}
      <article>
        <div class="actions reading">
          <button type="button" class="icon quiet narrow-only" aria-label={t("Back")} onclick={() => (open = undefined)}><Icon icon={ArrowLeft} size={18} /></button>
          <button type="button" onclick={() => reply(current, false)}><Icon icon={Reply} size={17} />{t("Reply")}</button>
          <button type="button" class="icon" aria-label={t("Reply all")} data-tip={t("Reply all")} onclick={() => reply(current, true)}>
            <Icon icon={ReplyAll} size={17} />
          </button>
          <button type="button" class="icon" aria-label={t("Forward")} data-tip={t("Forward")} onclick={() => forward(current)}>
            <Icon icon={Forward} size={17} />
          </button>
          <span class="divider"></span>
          <button
            type="button"
            class="icon"
            class:on={current.keywords.$flagged}
            aria-label={current.keywords.$flagged ? t("Unflag") : t("Flag")}
            aria-pressed={Boolean(current.keywords.$flagged)}
            data-tip={current.keywords.$flagged ? t("Unflag") : t("Flag")}
            onclick={() => act(() => setKeyword(jmap, store, current.id, "$flagged", !current.keywords.$flagged))}
          >
            <Icon icon={Flag} size={17} />
          </button>
          <button
            type="button"
            class="icon"
            aria-label={t("Mark unread")}
            data-tip={t("Mark unread")}
            onclick={() =>
              act(async () => {
                await setKeyword(jmap, store, current.id, "$seen", false);
                open = undefined;
              })}
          >
            <Icon icon={MailOpen} size={17} />
          </button>
          <Icon icon={FolderInput} size={17} class="muted" aria-hidden="true" />
          <select
            aria-label={t("Move to")}
            onchange={(event) => {
              const to = event.currentTarget.value;
              if (to) moveTo([current.id], to);
            }}
          >
            <option value="">{t("Move to")}</option>
            {#each places.filter(({ box }) => !current.mailboxIds[box.id]) as { box, depth } (box.id)}
              <option value={box.id}>{" ".repeat(depth)}{boxName(box)}</option>
            {/each}
          </select>
          <button
            type="button"
            class="icon danger"
            aria-label={forGood ? t("Delete for good") : t("Delete")}
            data-tip={forGood ? t("Delete for good") : t("Delete")}
            onclick={() => remove([current.id])}
          >
            <Icon icon={Trash2} size={17} />
          </button>
        </div>
        <h2 class="subject-line">{current.subject || (current.sealed?.locked ? t("Encrypted message") : t("(no subject)"))}</h2>
        {#if current.sealed}
          <p class="small sealed" class:muted={current.sealed.locked}>
            <Icon icon={Lock} size={14} />
            {#if current.sealed.locked}
              {t("End-to-end encrypted. Unlock your key to read it.")}
            {:else if current.sealed.verified}
              {t("End-to-end encrypted, signed by the sender.")}
            {:else if current.sealed.signed}
              {t("End-to-end encrypted. Signed, but with a key that is not the sender's known one.")}
            {:else}
              {t("Stored encrypted to your key. Not signed: it may have arrived in plain text.")}
            {/if}
          </p>
          {#if current.sealed.claimed}
            <p class="error" role="alert">
              {t("This message names another sender inside: {names}. Do not trust it: it came from the address shown here, and that is where a reply goes.", {
                names: formatAddresses(current.sealed.claimed),
              })}
            </p>
          {/if}
          {#if current.sealed.locked}
            <Unlock onunlock={() => void message.refetch()} />
          {/if}
        {/if}
        <div class="sender">
          <Avatar name={current.from?.[0]?.name ?? ""} address={current.from?.[0]?.email ?? ""} size={42} />
          <div>
            <strong>{current.from?.[0]?.name || current.from?.[0]?.email}</strong>
            {#if current.from?.[0]?.name}<span class="muted small">&lt;{current.from[0].email}&gt;</span>{/if}
            <div class="muted small">{new Date(current.sentAt ?? current.receivedAt).toLocaleString(locale)}</div>
          </div>
        </div>
        <dl class="headers">
          <dt>{t("To")}</dt>
          <dd>{formatAddresses(current.to)}</dd>
          {#if current.cc?.length}
            <dt>{t("Cc")}</dt>
            <dd>{formatAddresses(current.cc)}</dd>
          {/if}
        </dl>
        {#if hasCalendars(jmap) && calendarFiles(current).length > 0}
          <Invitation {store} email={current} />
        {/if}
        {#if current.attachments.length > 0}
          <ul class="attachments">
            {#each current.attachments as part, index (index)}
              {@const name = part.name ?? part.type}
              {@const viewable = !part.content && kindOf(name, part.type) !== "other"}
              <li class="attachment">
                <button
                  type="button"
                  class="quiet"
                  data-tip={viewable ? t("Show") : t("Download")}
                  onclick={() => {
                    if (viewable) viewing = part;
                    else if (part.content) saveDecrypted(part);
                    else window.location.assign(attachmentUrl(part));
                  }}
                >
                  <FileIcon {name} type={part.type} size={22} />
                  <span class="text">
                    <span class="name">{name}</span>
                    <span class="muted small">{formatSize(part.size, locale)}</span>
                  </span>
                </button>
                <a class="button icon quiet small" href={attachmentUrl(part)} download={name} aria-label={t("Download")} data-tip={t("Download")}>
                  <Icon icon={Download} size={16} />
                </a>
              </li>
            {/each}
          </ul>
        {/if}
        {#if html}
          {#if path}
            <div class="segmented view-switch" role="group" aria-label={t("View")}>
              <button type="button" class:active={!original} aria-pressed={!original} onclick={() => setOriginal(false)}>
                {t("Readable")}
              </button>
              <button type="button" class:active={original} aria-pressed={original} onclick={() => setOriginal(true)}>
                {t("Original")}
              </button>
            </div>
          {/if}
          {#if original && path}
            <iframe
              class="body original"
              src={path}
              title={current.subject ?? t("(no subject)")}
              sandbox="allow-popups allow-popups-to-escape-sandbox"
              referrerpolicy="no-referrer"
            ></iframe>
            <p class="muted small">
              {t("Images from elsewhere are not loaded, so the sender does not learn that you read it.")}
            </p>
          {:else}
            <div class="body html" {@attach (element) => showHtml(element, html)}></div>
          {/if}
        {:else}
          <pre class="body">{bodyText(current)}</pre>
        {/if}
      </article>
    {:else}
      <div class="nothing">
        <Icon icon={MailOpen} size={48} />
        <p class="muted">{t("Select a message")}</p>
      </div>
    {/if}
  </section>
  {#if composing}
    <!-- Writing (with its editor) loads when first needed: most visits only read. -->
    {#await import("./Compose.svelte") then { default: Compose }}
      <Compose
        start={composing}
        defaultFrom={settings.value?.default_from ?? null}
        replyFrom={store}
        holdSeconds={settings.value?.undo_send_seconds ?? 0}
        oninvite={organizes &&
          (() => {
            composing = undefined;
            inviting = organizes;
            organizes = undefined;
          })}
        onclose={(closed) => {
          composing = undefined;
          organizes = undefined;
          if (closed) sent(closed);
        }}
      />
    {/await}
  {/if}
  {#if inviting}
    {@const { event, calendars, own } = inviting}
    {#await import("../calendar/EventDialog.svelte") then { default: EventDialog }}
      <EventDialog
        start={{ day: new Date(event.utcStart ?? ""), event }}
        {calendars}
        addresses={own}
        onclose={(saved) => {
          inviting = undefined;
          if (saved) touch("CalendarEvent");
        }}
      />
    {/await}
  {/if}
  {#if viewing}
    {@const url = attachmentUrl(viewing)}
    <Viewer
      name={viewing.name ?? viewing.type}
      type={viewing.type}
      size={viewing.size}
      {url}
      inline={`${url}${url.includes("?") ? "&" : "?"}inline=1`}
      onclose={() => (viewing = undefined)}
    />
  {/if}
</main>
