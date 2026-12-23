<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- For instance administrators: the instance's tenants – creating, renaming, deactivating and deleting them, and managing one. -->
<script lang="ts">
  import { loaded } from "../app.svelte.js";
  import { t } from "../i18n.js";
  import { sure } from "../ui/sure.svelte.js";
  import { ask } from "../ui/ask.svelte.js";
  import { type TenantSummary, admin, every, need, setTenant, tenant } from "./api.svelte.js";
  import { Action, go, useDirectory } from "./ui.svelte.js";
  import Buttons from "./ui/Buttons.svelte";
  import Dialog from "./ui/Dialog.svelte";
  import Field from "./ui/Field.svelte";
  import Form from "./ui/Form.svelte";
  import Head from "./ui/Head.svelte";
  import Outcome from "./ui/Outcome.svelte";

  const directory = useDirectory();
  const action = new Action();
  const tenants = loaded(() => every((page) => admin.GET("/v1/instance/tenants", { params: { query: page } })));
  let creating = $state(false);

  async function change(work: () => Promise<unknown>, done?: string): Promise<boolean> {
    const succeeded = await action.run(work, done);
    if (succeeded) {
      directory.reload();
      await tenants.refetch();
    }
    return succeeded;
  }

  /** Deletes a deactivated tenant with everything it owns, which the question says – so it is not asked twice. */
  async function remove(gone: TenantSummary): Promise<void> {
    const yes = await sure(t("Delete the tenant {name} for good? This cannot be undone, and there is no time to withdraw it.", { name: gone.name }), t("Delete for good"), {
      details: [
        t("All its accounts with their mail, calendars, tasks, contacts and files"),
        t("Its team folders and shared mailboxes with everything in them"),
        t("Its groups, projects, applications, webhooks, settings and keys"),
        t("Its domains, which can be used for another tenant at once"),
        t("If a backup from before is restored, kernoid deletes the tenant again"),
      ],
      typed: gone.name,
    });
    if (!yes) return;
    const done = await change(
      () => need(admin.DELETE("/v1/instance/tenants/{id}", { params: { path: { id: gone.id }, query: { with_content: true } } })),
      t("The tenant {name} is deleted. What its accounts kept is erased within minutes.", { name: gone.name }),
    );
    if (done && tenant() === gone.id) setTenant(undefined);
  }
</script>

<Head title={t("Tenants")} description={t("Organisations on this instance, each with its own domains, accounts and settings.")}>
  <button type="button" class="primary" onclick={() => (creating = true)}>{t("New tenant")}</button>
</Head>
<Outcome {action} />
<table class="nodes">
  <tbody>
    {#each tenants.value ?? [] as entry (entry.id)}
      <tr>
        <td class="name">
          {entry.name}
          <div class="small muted">{entry.id}</div>
        </td>
        <td class="small">
          {#if !entry.active}
            <span class="warn">{t("inactive")}</span>
          {/if}
        </td>
        <td class="end">
          <button
            type="button"
            class="quiet"
            onclick={() => {
              setTenant(entry.id);
              go("settings");
            }}
          >
            {t("Manage")}
          </button>
          <button
            type="button"
            class="quiet"
            disabled={action.busy}
            onclick={async () => {
              const name = (await ask(t("New name"), entry.name))?.trim();
              if (name) void change(() => need(admin.PATCH("/v1/instance/tenants/{id}", { params: { path: { id: entry.id } }, body: { name } })));
            }}
          >
            {t("Rename")}
          </button>
          <button
            type="button"
            class="quiet"
            class:danger={entry.active}
            disabled={action.busy}
            onclick={async () =>
              (!entry.active || (await sure(t("Deactivate {name}? Its accounts can no longer log in.", { name: entry.name }), t("Deactivate")))) &&
              void change(() => need(admin.PATCH("/v1/instance/tenants/{id}", { params: { path: { id: entry.id } }, body: { active: !entry.active } })))}
          >
            {entry.active ? t("Deactivate") : t("Reactivate")}
          </button>
          {#if !entry.active}
            <button type="button" class="quiet danger" disabled={action.busy} onclick={() => void remove(entry)}>{t("Delete for good")}</button>
          {/if}
        </td>
      </tr>
    {/each}
  </tbody>
</table>
{#if creating}
  <Dialog title={t("New tenant")} onClose={() => (creating = false)}>
    <Form
      submit={(field) =>
        void change(() => need(admin.POST("/v1/instance/tenants", { body: { name: field("name") } })), t("The tenant is created.")).then(
          (succeeded) => succeeded && (creating = false),
        )}
    >
      <Field label={t("Name")} name="name" required />
      <Buttons busy={action.busy} onCancel={() => (creating = false)} label={t("Create")} />
    </Form>
  </Dialog>
{/if}
