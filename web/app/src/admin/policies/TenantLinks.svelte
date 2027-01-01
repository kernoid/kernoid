<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Every link into the tenant's files for people without an account: whose files, what it lets people do, whether it
     opens by the rules in force – and closing one for good. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { type Schema, admin, every, need } from "../api.svelte.js";
  import Outcome from "../ui/Outcome.svelte";
  import { Action, when } from "../ui.svelte.js";
  import { declaredTitle } from "./titles.js";

  let { manage }: { manage: boolean } = $props();

  type Link = Schema<"TenantLinkView">;
  const action = new Action();
  const links = loaded(() => every((page) => admin.GET("/v1/tenant/links", { params: { query: page } })));
  const list = $derived(links.error ? [] : (links.value ?? []));
  const open = $derived(list.filter((link) => link.open).length);

  function lets(link: Link): string {
    const said: string[] = [];
    if (link.may_read) said.push(link.may_download ? t("view and download") : t("only view"));
    if (link.may_add) said.push(t("add files"));
    return said.join(", ");
  }

  function state(link: Link): string {
    if (link.open) return link.ends_at ? t("open until {date}", { date: when(link.ends_at) }) : t("open without an end");
    return link.closed_by ? t("closed by the rule “{rule}”", { rule: declaredTitle(link.closed_by) }) : t("ended");
  }

  async function close(link: Link): Promise<void> {
    const question = t("Remove this link for good? Whoever has it can no longer open anything with it.");
    if (!(await sure(question, t("Remove")))) return;
    if (await action.run(() => need(admin.DELETE("/v1/tenant/links/{id}", { params: { path: { id: link.id } } })), t("The link is removed."))) {
      await links.refetch();
    }
  }
</script>

<p class="muted">
  {t("Links for people without an account. What people named their own files is not shown, only whose they are.")}
  {#if list.length > 0}{t("{open} of {all} open.", { open, all: list.length })}{/if}
</p>
<Outcome {action} />
<ul class="rules">
  {#each list as link (link.id)}
    <li>
      <div class="grow">
        <strong>{link.owner_name}</strong>
        {link.name ? `· ${link.name}` : `· ${link.directory ? t("a folder") : t("a file")}`}
        <p class="muted small">
          {lets(link)} · {link.password ? t("with password") : t("without password")} · {t("made {date}", { date: when(link.created_at) })}
        </p>
      </div>
      <div class="holds"><span class:muted={!link.open}>{state(link)}</span></div>
      {#if manage}
        <button type="button" class="quiet danger" disabled={action.busy} onclick={() => void close(link)}>{t("Remove")}</button>
      {/if}
    </li>
  {:else}
    <li class="muted">{emptyText(links, t("There are no links."))}</li>
  {/each}
</ul>
