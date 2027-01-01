<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Links to a file or folder for people without an account: made with an expiry and a password if wanted, shown once
     when made (kernoid keeps only a hash), removed when no longer wanted. -->
<script lang="ts">
  import { emptyText, loaded, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { counted, locale, t } from "../i18n.js";
  import { modal } from "../ui/modal.js";
  import { declaredTitle } from "../admin/policies/titles.js";
  import { type FileLink, type FileNode, type LinkMode, createLink, isDirectory, linkMode, links, removeLink } from "./model.js";

  let { account, node, onclose }: { account: string; node: FileNode; onclose: () => void } = $props();

  const jmap = useJmap();
  const list = loaded(() => links(jmap, account, node));
  let made = $state<string>();
  let error = $state<unknown>();
  let busy = $state(false);

  async function run(work: () => Promise<void>): Promise<void> {
    busy = true;
    error = undefined;
    try {
      await work();
      await list.refetch();
    } catch (failure) {
      error = failure;
    } finally {
      busy = false;
    }
  }

  function make(event: SubmitEvent): void {
    event.preventDefault();
    const target = event.currentTarget as HTMLFormElement;
    const form = new FormData(target);
    const date = String(form.get("expires") ?? "");
    const password = String(form.get("password") ?? "");
    const mode = (String(form.get("mode") ?? "view") as LinkMode) || "view";
    // The link works through the whole day chosen.
    const expires = date ? new Date(`${date}T23:59:59`).toISOString() : null;
    void run(async () => {
      made = await createLink(jmap, account, node, mode, expires, password || null, saving && (rules?.mayDownload ?? true));
      // Not reset(): it would show the choices as the page began, not as they are.
      for (const name of ["expires", "password"]) (target.elements.namedItem(name) as HTMLInputElement).value = "";
    });
  }

  const when = (date: string) => new Date(date).toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" });
  // People may add files through a link to a folder the user may add to.
  const adds = $derived(isDirectory(node) && (node.myRights?.mayAddChildren ?? false));
  const rules = $derived(list.value?.rules);
  let mode = $state<LinkMode>("view");
  let saving = $state(true);
  const modeLabel = (mode: LinkMode, download: boolean) =>
    ({
      view: download ? t("View and download") : t("Only view"),
      add: download ? t("View, download and add files") : t("View and add files"),
      drop: t("Only add files (drop box)"),
    })[mode];
  const modes: LinkMode[] = ["view", "add", "drop"];
  const day = (date: Date) => date.toISOString().slice(0, 10);
  // The last day a link may be open: chosen, it works through that day, which must not be later than the rule's end.
  const latest = $derived(rules?.maxDays ? day(new Date(Date.now() + (rules.maxDays - 1) * 86_400_000)) : undefined);

  function until(link: FileLink): string {
    if (link.closedBy) return t("closed by the rule “{rule}”", { rule: declaredTitle(link.closedBy) });
    if (!link.open) return t("ended");
    return link.ends ? t("valid until {date}", { date: when(link.ends) }) : t("no expiry");
  }

  const keyboard = modal(() => onclose());
</script>

<div {@attach keyboard} class="overlay" role="dialog" aria-modal="true" aria-label={t("Links")}>
  <div class="dialog">
    <h2>{t("Links")} {t("“{name}”", { name: node.name })}</h2>
    <p class="muted small">
      {adds
        ? t("Anyone with a link can view and download what it leads to, or add files to it – without an account.")
        : t("Anyone with a link can view and download what it leads to – without an account.")}
    </p>
    {#if made}
      {@const url = made}
      <div class="notice">
        <p>{t("The new link – copy it now; it is not shown again:")}</p>
        <div class="row">
          <input class="grow" readonly value={url} aria-label={t("Link")} onfocus={(event) => event.currentTarget.select()} />
          <button type="button" onclick={() => void navigator.clipboard?.writeText(url)}>{t("Copy")}</button>
        </div>
      </div>
    {/if}
    <table class="nodes">
      <tbody>
        {#each list.value?.list ?? [] as link (link.id)}
          <tr>
            <td class="name small">
              {modeLabel(linkMode(link), link.mayDownload)}
              <div class="muted">
                {t("made {date}", { date: when(link.created) })} ·
                {until(link)}
                {link.hasPassword ? ` · ${t("with password")}` : ""}
              </div>
            </td>
            <td class="end">
              <button
                type="button"
                class="quiet danger"
                disabled={busy}
                onclick={() => void run(() => removeLink(jmap, account, link))}>{t("Remove")}</button
              >
            </td>
          </tr>
        {:else}
          <tr><td class="muted">{emptyText(list, t("No links yet."))}</td></tr>
        {/each}
      </tbody>
    </table>
    {#if rules && !rules.allowed}
      <p class="muted">{t("The administration does not allow public links here.")}</p>
      <Failure error={error ?? list.error} />
      <div class="actions end">
        <button type="button" onclick={() => onclose()}>{t("Close")}</button>
      </div>
    {:else}
    <form onsubmit={make}>
      <h3>{t("New link")}</h3>
      {#if adds && (rules?.mayAdd ?? true)}
        <label>
          <span>{t("People can")}</span>
          <select name="mode" bind:value={mode}>
            {#each modes as mode (mode)}
              <option value={mode}>{modeLabel(mode, saving && (rules?.mayDownload ?? true))}</option>
            {/each}
          </select>
        </label>
      {/if}
      {#if mode !== "drop"}
        <label class="inline">
          <input type="checkbox" checked={saving && (rules?.mayDownload ?? true)} disabled={rules?.mayDownload === false} onchange={(event) => (saving = event.currentTarget.checked)} />
          <span>
            {t("People can save files")}
            <small class="muted">
              – {rules?.mayDownload === false
                ? t("the administration does not allow it")
                : t("without it they see only what a browser shows, which they can still copy")}
            </small>
          </span>
        </label>
      {/if}
      <label>
        <span>{rules?.expiryRequired ? t("Valid until") : t("Valid until (optional)")}</span>
        <input type="date" name="expires" min={day(new Date())} max={latest} required={rules?.expiryRequired ?? false} />
        {#if rules?.maxDays}
          <small class="muted">{counted(rules.maxDays, "A link lasts one day at most.", "A link lasts {count} days at most.")}</small>
        {/if}
      </label>
      <label>
        <span>{rules?.passwordRequired ? t("Password") : t("Password (optional)")}</span>
        <input type="password" name="password" autocomplete="new-password" required={rules?.passwordRequired ?? false} />
      </label>
      <Failure error={error ?? list.error} />
      <div class="actions end">
        <button type="button" class="quiet" onclick={() => onclose()}>{t("Close")}</button>
        <button type="submit" class="primary" disabled={busy}>{t("Make a link")}</button>
      </div>
    </form>
    {/if}
  </div>
</div>
