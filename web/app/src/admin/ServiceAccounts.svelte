<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Service accounts (KPR 0023, 5): accounts of programs, which log in with a secret and act with the roles they hold –
     given like a person's, on the page of the roles. Each may have up to five secrets, so that one can replace
     another without a gap. -->
<script lang="ts">
  import { emptyText, loaded } from "../app.svelte.js";
  import { t } from "../i18n.js";
  import { sure } from "../ui/sure.svelte.js";
  import { type Schema, admin, every, need } from "./api.svelte.js";
  import Buttons from "./ui/Buttons.svelte";
  import Dialog from "./ui/Dialog.svelte";
  import Field from "./ui/Field.svelte";
  import Form from "./ui/Form.svelte";
  import Head from "./ui/Head.svelte";
  import Outcome from "./ui/Outcome.svelte";
  import Secret from "./ui/Secret.svelte";
  import { Action, go, useDirectory, when } from "./ui.svelte.js";

  let { id }: { id: string | undefined } = $props();

  const directory = useDirectory();
  const action = new Action();
  const account = $derived(directory.programs.find((entry) => entry.id === id));
  let creating = $state(false);
  let made = $state<Schema<"ServiceSecretCreated">>();
  const secrets = loaded(() =>
    id ? every((page) => admin.GET("/v1/service-accounts/{id}/secrets", { params: { path: { id }, query: page } })) : Promise.resolve([]),
  );

  async function change(work: () => Promise<unknown>, done?: string): Promise<void> {
    if (await action.run(work, done)) {
      directory.reload();
      await secrets.refetch();
    }
  }

  async function remove(gone: string, name: string): Promise<void> {
    const question = t("Delete the service account {name} for good? This cannot be undone. Its secrets and roles go with it.", { name });
    if (!(await sure(question, t("Delete for good"), { typed: name }))) return;
    const done = await action.run(() => need(admin.DELETE("/v1/service-accounts/{id}", { params: { path: { id: gone } } })));
    if (done) {
      directory.reload();
      go("service-accounts");
    }
  }
</script>

{#if id}
  <Head title={account?.display_name ?? id}>
    <button type="button" onclick={() => go("service-accounts")}>{t("Back")}</button>
    {#if account}
      <button
        type="button"
        disabled={action.busy}
        onclick={async () => {
          const active = !account.active;
          if (active || (await sure(t("Deactivate {name}? Its programs stop working at once.", { name: account.display_name }), t("Deactivate")))) {
            void change(() => need(admin.PATCH("/v1/accounts/{id}", { params: { path: { id } }, body: { active } })));
          }
        }}>{account.active ? t("Deactivate") : t("Activate")}</button
      >
      {#if !account.active}
        <button type="button" class="danger" disabled={action.busy} onclick={() => void remove(account.id, account.display_name)}>{t("Delete for good")}</button>
      {/if}
    {/if}
  </Head>
  <Outcome {action} />
  <p>
    {t("Client ID")}: <code>{id}</code>
    {#if account && !account.active}<span class="warn">{t("inactive")}</span>{/if}
  </p>
  <h2>{t("Secrets")}</h2>
  {#if made?.secret}
    <Secret label={t("Secret:")} value={made.secret} onDone={() => (made = undefined)} />
  {/if}
  <ul class="rows">
    {#each secrets.value ?? [] as secret (secret.id)}
      <li>
        <span class="grow">
          {t("made {date}", { date: when(secret.created_at) })}
          <small class="muted">
            – {secret.expires_at ? t("expires {date}", { date: when(secret.expires_at) }) : t("does not expire")}
            · {t("last used {date}", { date: when(secret.last_used_at) })}
          </small>
        </span>
        <button
          type="button"
          class="quiet danger"
          disabled={action.busy}
          onclick={async () =>
            (await sure(t("Remove this secret? What uses it stops working at once."), t("Remove"))) &&
            void change(() =>
              need(admin.DELETE("/v1/service-accounts/{id}/secrets/{secret}", { params: { path: { id, secret: secret.id } } })),
            )}>{t("Remove")}</button
        >
      </li>
    {:else}
      <li class="muted">{emptyText(secrets, t("No secrets yet."))}</li>
    {/each}
  </ul>
  <Form
    class="stack"
    submit={(field) =>
      void change(async () => {
        const day = field("expires");
        const body = day ? { expires_at: new Date(`${day}T00:00:00`).toISOString() } : {};
        made = await need(admin.POST("/v1/service-accounts/{id}/secrets", { params: { path: { id } }, body }));
      })}
  >
    <Field
      label={t("Expires on")}
      name="expires"
      type="date"
      hint={t("optional; required, and at most a year ahead, for an account with a role of the instance")}
    />
    <Buttons busy={action.busy} label={t("Make a secret")} />
  </Form>
{:else}
  <Head
    title={t("Service accounts")}
    description={t("Accounts of programs: they log in with a secret and may do what their roles allow. Give them roles on the page Roles.")}
  >
    <button type="button" class="primary" onclick={() => (creating = true)}>{t("New service account")}</button>
  </Head>
  <Outcome {action} />
  <table class="nodes">
    <tbody>
      {#each directory.programs as program (program.id)}
        <tr>
          <td class="name">
            <button type="button" class="quiet file" onclick={() => go("service-accounts", program.id)}>{program.display_name}</button>
          </td>
          <td class="small">
            {#if !program.active}<span class="warn">{t("inactive")}</span>{/if}
          </td>
        </tr>
      {:else}
        <tr><td class="muted">{directory.loading ? t("Loading") : t("No service accounts yet.")}</td></tr>
      {/each}
    </tbody>
  </table>
  {#if creating}
    <Dialog title={t("New service account")} onClose={() => (creating = false)}>
      <Form
        submit={(field) =>
          void action.run(async () => {
            const created = await need(admin.POST("/v1/service-accounts", { body: { name: field("name") } }));
            creating = false;
            directory.reload();
            go("service-accounts", created.id);
          })}
      >
        <Field label={t("Name")} name="name" required placeholder={t("e.g. OpenTofu, Backup")} />
        <Buttons busy={action.busy} onCancel={() => (creating = false)} label={t("Create")} />
      </Form>
    </Dialog>
  {/if}
{/if}
