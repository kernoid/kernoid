<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Writing an email: from one of the account's identities or of a shared mailbox it may send as – the one chosen as
     default unless another is picked, or the shared mailbox's own when answering an email in it –,
     with formatting (Editor.svelte), the email answered or forwarded quoted beneath, and attachments. It goes out as
     HTML with the plain text alongside. -->
<script lang="ts" module>
  export interface ComposeStart {
    to: string;
    cc: string;
    subject: string;
    body: string;
    /** The email answered or forwarded, quoted beneath what is written. */
    quote?: { from: string; date: string; text: string; html?: string | undefined; forward?: string };
    inReplyTo?: string[] | null;
    references?: string[] | null;
    /** Reply all: leave the own addresses out. */
    excludeOwn?: boolean;
    /** Written already, as HTML (an email taken back): instead of `body` and `quote`. */
    html?: string;
    /** Chosen already: the identity, and files attached (an email taken back). */
    identity?: string;
    files?: AttachedFile[];
  }

  /** A file attached: uploaded to the account it goes out from – or kept here while the key is unlocked, as an
   * end-to-end encrypted email carries it inside (KPR 0006, 5.3). */
  export interface AttachedFile {
    file: File;
    attachment?: import("./model.js").Attachment;
    account: string;
  }

  /** What closing the window brings: what was sent – and how to open it again, if it is taken back. */
  export interface Closed {
    sent: import("./model.js").Sent;
    again: ComposeStart;
  }
</script>

<script lang="ts">
  import { untrack } from "svelte";

  import { Lock, LockOpen, Paperclip, Send, X } from "../ui/icons.js";
  import Icon from "../ui/Icon.svelte";

  import { loaded, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { formatSize } from "../files/model.js";
  import { locale, t } from "../i18n.js";
  import { MAIL } from "../jmap.js";
  import { sure } from "../ui/sure.svelte.js";
  import FileIcon from "../ui/FileIcon.svelte";
  import Editor from "./Editor.svelte";
  import { e2e } from "../e2e/e2e.svelte.js";
  import { NotSealed, identities, parseAddresses, sealedTo, send, upload } from "./model.js";

  let {
    start,
    defaultFrom = null,
    replyFrom,
    holdSeconds = 0,
    oninvite,
    onclose,
  }: {
    start: ComposeStart;
    defaultFrom?: string | null;
    /** The mail account of the email answered or forwarded: its identity comes first. */
    replyFrom?: string | undefined;
    /** Seconds an email is held before it goes out, to be taken back (the account's setting). */
    holdSeconds?: number;
    /** What is forwarded is about an event the reader organizes: opens it, to invite somebody. */
    oninvite?: (() => void) | undefined;
    onclose: (closed?: Closed) => void;
  } = $props();

  const escape = (text: string) => text.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c] ?? c);
  const paragraphs = (text: string) =>
    text
      .split(/\n{2,}/)
      .map((block) => `<p>${escape(block).replace(/\n/g, "<br>")}</p>`)
      .join("");

  /** What the editor starts with: the text given, then the quoted email. */
  function initial(): string {
    if (start.html !== undefined) return start.html;
    const quote = start.quote;
    const own = start.body ? paragraphs(start.body) : "<p></p>";
    if (!quote) return own;
    const date = new Date(quote.date).toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" });
    const original = quote.html ?? paragraphs(quote.text);
    if (quote.forward !== undefined) {
      return `${own}<p>${escape(`---------- ${t("Forwarded message")} ----------`)}<br>${escape(`${t("From")}: ${quote.from}`)}<br>${escape(
        `${t("Date")}: ${date}`,
      )}<br>${escape(`${t("Subject")}: ${quote.forward}`)}</p>${original}`;
    }
    return `${own}<p>${escape(t("On {date}, {from} wrote:", { date, from: quote.from }))}</p><blockquote>${original}</blockquote>`;
  }

  const jmap = useJmap();
  const from = loaded(() => identities(jmap));
  // svelte-ignore state_referenced_locally
  let { to, cc, subject } = $state({ to: start.to, cc: start.cc, subject: start.subject });
  // svelte-ignore state_referenced_locally
  let showCc = $state(Boolean(start.cc));
  let html = $state("");
  let text = $state("");
  // svelte-ignore state_referenced_locally
  let identity = $state(start.identity ?? "");
  let busy = $state(false);
  let error = $state<unknown>();
  /** The files attached, uploaded to the account they go out from (again if the sender changes account). */
  // svelte-ignore state_referenced_locally
  let files = $state<AttachedFile[]>(start.files ?? []);
  let uploading = $state(0);
  let dropping = $state(false);
  // svelte-ignore state_referenced_locally
  const content = initial();

  // The sender, once the identities are known: a shared mailbox's own when answering in it, else the default.
  $effect(() => {
    const list = from.value;
    if (!list || identity) return;
    const own = list[0]?.accountId;
    const fromShared = start.quote && replyFrom && replyFrom !== own ? list.find((entry) => entry.accountId === replyFrom) : undefined;
    const fromDefault = list.find((entry) => defaultFrom && entry.email.toLowerCase() === defaultFrom.toLowerCase());
    identity = (fromShared ?? fromDefault ?? list[0])?.id ?? "";
  });

  const sender = $derived((from.value ?? []).find((entry) => entry.id === identity) ?? from.value?.[0]);

  const ownAddresses = $derived(new Set((from.value ?? []).map((entry) => entry.email.toLowerCase())));
  const recipientsIn = (value: string) =>
    parseAddresses(value).filter((address) => !start.excludeOwn || !ownAddresses.has(address.email.toLowerCase()));

  /** Whether it goes out end-to-end encrypted, as far as the recipients typed so far tell. */
  let sealed = $state(false);
  $effect(() => {
    const chosen = sender;
    const recipients = { to: recipientsIn(to), cc: recipientsIn(cc) };
    if (!chosen || !e2e.unlocked) {
      sealed = false;
      return;
    }
    // An answer about recipients that are others by now does not count.
    let current = true;
    const timer = setTimeout(() => {
      sealedTo(jmap, { identity: chosen, ...recipients })
        .then((keys) => current && (sealed = Boolean(keys)))
        .catch(() => current && (sealed = false));
    }, 400);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  });

  async function add(list: FileList | null | undefined): Promise<void> {
    const account = sender?.accountId ?? jmap.account(MAIL);
    for (const file of Array.from(list ?? [])) {
      // With the key unlocked, the file stays here until it is known whether the email goes out encrypted.
      if (e2e.unlocked) {
        files = [...files, { file, account }];
        continue;
      }
      uploading += 1;
      try {
        files = [...files, { file, attachment: await upload(jmap, account, file), account }];
      } catch (failure) {
        error = failure;
      } finally {
        uploading -= 1;
      }
    }
  }

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const chosen = sender;
    if (!chosen || busy) return;
    busy = true;
    error = undefined;
    try {
      // Attachments go out from the sender's account: what went to another is uploaded again, if needed at all.
      const attached = files.map((entry) => ({ file: entry.file, ...(entry.account === chosen.accountId && entry.attachment ? { attachment: entry.attachment } : {}) }));
      const draft = {
        identity: chosen,
        files: attached,
        to: recipientsIn(to),
        cc: recipientsIn(cc),
        subject,
        body: text,
        html,
        inReplyTo: start.inReplyTo ?? null,
        references: start.references ?? null,
      };
      // As the lock said when Send was pressed; without it only on a yes.
      const sent = await send(jmap, { ...draft, sealed }, holdSeconds).catch(async (failure: unknown) => {
        if (!(failure instanceof NotSealed)) throw failure;
        sealed = false;
        const plain = await sure(t("Send it without end-to-end encryption? The lock was still shown, but this email cannot be encrypted for all its recipients."), t("Send anyway"));
        return plain ? send(jmap, draft, holdSeconds) : undefined;
      });
      if (!sent) return;
      const again: ComposeStart = { ...start, to, cc, subject, body: "", html, identity: chosen.id, files };
      onclose({ sent, again });
    } catch (failure) {
      error = failure;
    } finally {
      busy = false;
    }
  }

  /** The editor's text as it began: it gives it back in its own words. */
  let begun = $state<string>();
  const written = $derived(
    start.html !== undefined || files.length > 0 || to !== start.to || cc !== start.cc || subject !== start.subject || (begun !== undefined && html !== begun),
  );
  const discard = async (): Promise<boolean> => !written || sure(t("Discard this email? What you have written is not kept."), t("Discard"));
  async function close(): Promise<void> {
    if (!busy && (await discard())) onclose();
  }

  /** The browser's Back, or a link: what is written stays until somebody says it may go. */
  function leaving(event: HashChangeEvent): void {
    const target = window.location.hash;
    if (!written || ["", "mail"].includes(target.replace(/^#\/?/, "").split("/")[0] ?? "")) return;
    // Heard before the page follows the address (`capture`).
    event.stopImmediatePropagation();
    history.pushState(null, "", new URL(event.oldURL).hash || "#/mail");
    void discard().then((yes) => {
      if (!yes) return;
      onclose();
      window.location.hash = target;
    });
  }
  $effect(() => {
    window.addEventListener("hashchange", leaving, true);
    return () => window.removeEventListener("hashchange", leaving, true);
  });
</script>

<svelte:window onbeforeunload={(event) => written && event.preventDefault()} />
<div class="overlay" role="dialog" aria-modal="true" aria-label={t("Write")}>
  <form
    class="dialog wide compose"
    class:dropping
    onsubmit={(event) => void submit(event)}
    ondragover={(event) => {
      if (event.dataTransfer?.types.includes("Files")) {
        event.preventDefault();
        dropping = true;
      }
    }}
    ondragleave={() => (dropping = false)}
    ondrop={(event) => {
      if (!event.dataTransfer?.files.length) return;
      event.preventDefault();
      dropping = false;
      void add(event.dataTransfer.files);
    }}
  >
    <div class="compose-head">
      <h2>{subject.trim() || t("New message")}</h2>
      <button type="button" class="icon quiet" aria-label={t("Cancel")} data-tip={t("Cancel")} onclick={() => void close()}>
        <Icon icon={X} size={18} />
      </button>
    </div>
    <div class="fields">
      <label class="field-row">
        <span>{t("From")}</span>
        <select bind:value={identity}>
          {#each from.value ?? [] as entry (entry.id)}
            <option value={entry.id}>{entry.name ? `${entry.name} <${entry.email}>` : entry.email}</option>
          {/each}
        </select>
      </label>
      <div class="field-row">
        <label for="compose-to">{t("To")}</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="compose-to" type="text" required bind:value={to} autofocus={!start.to} />
        {#if !showCc}
          <button type="button" class="quiet small-button" onclick={() => (showCc = true)}>{t("Cc")}</button>
        {/if}
      </div>
      {#if showCc}
        <label class="field-row">
          <span>{t("Cc")}</span>
          <input type="text" bind:value={cc} />
        </label>
      {/if}
      <label class="field-row">
        <span>{t("Subject")}</span>
        <input type="text" bind:value={subject} />
      </label>
    </div>
    <Editor
      {content}
      autofocus={Boolean(start.to)}
      onchange={(nextHtml, nextText) => {
        // Called while the editor is made, which is not to be made again for this.
        if (untrack(() => begun) === undefined) begun = nextHtml;
        html = nextHtml;
        text = nextText;
      }}
    />
    {#if files.length > 0 || uploading > 0}
      <ul class="attachments">
        {#each files as entry, index (index)}
          {@const file = { name: entry.file.name, type: entry.file.type, size: entry.file.size }}
          <li class="attachment">
            <span class="quiet">
              <FileIcon name={file.name} type={file.type} size={22} />
              <span class="text">
                <span class="name">{file.name}</span>
                <span class="muted small">{formatSize(file.size, locale)}</span>
              </span>
            </span>
            <button
              type="button"
              class="icon quiet small"
              aria-label={t("Remove")}
              data-tip={t("Remove")}
              onclick={() => (files = files.filter((other) => other !== entry))}
            >
              <Icon icon={X} size={15} />
            </button>
          </li>
        {/each}
        {#if uploading > 0}
          <li class="muted small">{t("Uploading")}</li>
        {/if}
      </ul>
    {/if}
    {#if oninvite}
      <div class="notice">
        <span>{t("You organize this event. Forwarding the email invites nobody: add people to the event, and they get an invitation they can answer.")}</span>
        <button type="button" disabled={busy} onclick={() => void discard().then((yes) => yes && oninvite())}>{t("Open the event")}</button>
      </div>
    {/if}
    <Failure {error} />
    <div class="compose-foot">
      <button type="submit" class="primary" disabled={busy || uploading > 0 || !from.value}>
        <Icon icon={Send} size={17} />{busy ? t("Sending") : t("Send")}
      </button>
      <label class="button icon quiet" data-tip={t("Attach files")} aria-label={t("Attach files")}>
        <Icon icon={Paperclip} size={18} />
        <input type="file" multiple hidden onchange={(event) => void add(event.currentTarget.files)} />
      </label>
      <span class="grow"></span>
      {#if e2e.unlocked}
        <span class="small" class:muted={!sealed} data-tip={sealed ? t("Only the recipients can read it") : t("A recipient has no key: it goes out as usual")}>
          {#if sealed}<Icon icon={Lock} size={15} />{t("End-to-end encrypted")}{:else}<Icon icon={LockOpen} size={15} />{t("Not end-to-end encrypted")}{/if}
        </span>
      {:else}
        <span class="muted small">{t("Drop files here to attach them")}</span>
      {/if}
    </div>
  </form>
</div>
