<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The tenant as a SAML identity provider: what a service must be told, and the keys that sign. -->
<script lang="ts">
  import { emptyText, loaded } from "../app.svelte.js";
  import { t } from "../i18n.js";
  import { admin, every, need } from "./api.svelte.js";
  import { Action, when } from "./ui.svelte.js";
  import Outcome from "./ui/Outcome.svelte";

  const action = new Action();
  const provider = loaded(() => need(admin.GET("/v1/saml-idp")));
  const keys = loaded(() => every((page) => admin.GET("/v1/saml-idp/keys", { params: { query: page } })));

  async function change(work: () => Promise<unknown>, done?: string): Promise<void> {
    if (await action.run(work, done)) await keys.refetch();
  }
</script>

<section>
  <div class="toolbar">
    <h2 class="grow">{t("For SAML services")}</h2>
    <button
      type="button"
      disabled={action.busy}
      onclick={() =>
        void change(() => need(admin.POST("/v1/saml-idp/keys")), t("A new SAML key is in the metadata now. Once the services have taken it in, sign with it."))}
    >
      {t("New key")}
    </button>
  </div>
  <p class="muted small">{t("What a service needs to know to log people in here. Many read it all from the metadata, at the address that is also the entity id.")}</p>
  <Outcome {action} />
  {#if provider.value}
    <dl class="headers small">
      <dt>{t("Entity id and metadata")}</dt>
      <dd><a href={provider.value.entity_id} target="_blank" rel="noreferrer"><code>{provider.value.entity_id}</code></a></dd>
      <dt>{t("Single sign-on URL")}</dt>
      <dd><code>{provider.value.sso_url}</code></dd>
      <dt>{t("Single logout URL")}</dt>
      <dd><code>{provider.value.slo_url}</code></dd>
    </dl>
  {/if}
  <table class="nodes">
    <tbody>
      {#each keys.value ?? [] as key (key.id)}
        <tr>
          <td class="name">
            <code class="small">{key.fingerprint.match(/.{2}/g)?.join(":")}</code>
            <div class="small muted">{t("made {date}", { date: when(key.created_at) })}</div>
          </td>
          <td class="small">
            {t(key.state)} <span class="muted">{t("since {date}", { date: when(key.state_since) })}</span>
          </td>
          {#if key.state === "next"}
            <td class="end">
              <button
                type="button"
                class="quiet"
                disabled={action.busy}
                onclick={() => void change(() => need(admin.POST("/v1/saml-idp/keys/{id}/activate", { params: { path: { id: key.id } } })))}
              >
                {t("Sign with it now")}
              </button>
            </td>
          {:else}
            <td></td>
          {/if}
        </tr>
      {:else}
        <tr><td class="muted">{emptyText(keys, t("No SAML key yet; one is made with the first SAML application."))}</td></tr>
      {/each}
    </tbody>
  </table>
</section>
