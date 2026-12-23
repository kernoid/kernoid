<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- For instance administrators: the access key (signs requests to wallets) and the issuing key (signs credentials and
     status lists) – KPR 0022, 9.3 and 10.4. kernoid certifies a new key with a certification authority of its own,
     until the chain of a certificate the operator obtained for its request is imported; a new key waits until it is
     activated. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { admin, every, need } from "../api.svelte.js";
  import { Action, when } from "../ui.svelte.js";
  import Area from "../ui/Area.svelte";
  import Buttons from "../ui/Buttons.svelte";
  import Dialog from "../ui/Dialog.svelte";
  import Form from "../ui/Form.svelte";
  import Head from "../ui/Head.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import { type CredentialKey, download } from "./shared.js";

  const action = new Action();
  const keys = loaded(() => every((page) => admin.GET("/v1/credentials/keys", { params: { query: page } })));
  /** What a dialog shows: a key's request or anchor, or the import of its chain. */
  let open = $state<{ key: CredentialKey; show: "request"; pem: string } | { key: CredentialKey; show: "anchor" | "chain" | "import" }>();

  const purposeName = (purpose: string) => (purpose === "access" ? t("Access key") : purpose === "issuing" ? t("Issuing key") : purpose);
  // The end of the id: its start is the time it was made (UUIDv7), the same for keys made together.
  const short = (id: string) => id.slice(-8);

  async function change(work: () => Promise<unknown>, done?: string): Promise<boolean> {
    const succeeded = await action.run(work, done);
    if (succeeded) await keys.refetch();
    return succeeded;
  }

  // The OpenAPI document names this body like the one of signing keys (`NewKey`), so the generated type is that one's.
  const addKey = (purpose: "access" | "issuing") => need(admin.POST("/v1/credentials/keys", { body: { purpose } }));

  async function request(key: CredentialKey): Promise<void> {
    await action.run(async () => {
      const answer = await need(admin.GET("/v1/credentials/keys/{id}/request", { params: { path: { id: key.id } } }));
      open = { key, show: "request", pem: answer.request };
    });
  }
</script>

<Head
  title={t("Keys of digital credentials")}
  description={t("The access key signs the requests kernoid sends to wallets, the issuing key the credentials and status lists its tenants issue. Until a chain is imported, kernoid certifies a key with a certification authority of its own.")}
>
  <button
    type="button"
    class="primary"
    disabled={action.busy}
    onclick={() => void change(() => addKey("access"), t("A new key is made; it is used once it is activated."))}
  >
    {t("New access key")}
  </button>
  <button
    type="button"
    disabled={action.busy}
    onclick={() => void change(() => addKey("issuing"), t("A new key is made; it is used once it is activated."))}
  >
    {t("New issuing key")}
  </button>
</Head>
<Outcome {action} />
<table class="nodes">
  <tbody>
    {#each keys.value ?? [] as key (key.id)}
      <tr>
        <td class="name">
          {purposeName(key.purpose)} <code class="small muted">{short(key.id)}</code>
          <div class="small muted">
            {t("made {date}", { date: when(key.created_at) })}
            {#if key.chain[0]}· {key.chain[0]}{/if}
            {#if key.anchor_pem}· {t("certified by kernoid")}{/if}
          </div>
          <div class="small muted" title={t("SHA-256 of the certificate: the client identifier x509_hash")}><code>{key.leaf_hash}</code></div>
        </td>
        <td class="small">
          {#if key.active}<span class="notice">{t("active")}</span>{:else}<span class="muted">{t("waiting")}</span>{/if}
        </td>
        <td class="end">
          <button type="button" class="quiet" onclick={() => (open = { key, show: "chain" })}>{t("Chain")}</button>
          {#if key.anchor_pem}
            <button type="button" class="quiet" onclick={() => (open = { key, show: "anchor" })}>{t("Anchor")}</button>
          {/if}
          <button type="button" class="quiet" disabled={action.busy} onclick={() => void request(key)}>{t("Certificate request")}</button>
          <button type="button" class="quiet" onclick={() => (open = { key, show: "import" })}>{t("Import chain")}</button>
          {#if !key.active}
            <button
              type="button"
              class="quiet"
              disabled={action.busy}
              onclick={async () =>
                (await sure(t("Use this key from now on? The key active now is replaced."), t("Activate"), { danger: false })) &&
                void change(() => need(admin.POST("/v1/credentials/keys/{id}/activate", { params: { path: { id: key.id } } })), t("The key is active."))}
            >
              {t("Activate")}
            </button>
            <button
              type="button"
              class="quiet danger"
              disabled={action.busy}
              onclick={async () =>
                (await sure(t("Delete this key?"), t("Delete"))) &&
                void change(() => need(admin.DELETE("/v1/credentials/keys/{id}", { params: { path: { id: key.id } } })))}
            >
              {t("Delete")}
            </button>
          {/if}
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{emptyText(keys, t("No keys yet."))}</td></tr>
    {/each}
  </tbody>
</table>

{#if open}
  {@const key = open.key}
  {@const name = `kernoid-${key.purpose}-${short(key.id)}`}
  {#if open.show === "import"}
    <Dialog title={t("Import a chain")} onClose={() => (open = undefined)} wide>
      <p class="muted">{t("The certificates in PEM, the key's certificate first. Its certificate must certify this key – the one of its certificate request.")}</p>
      <Form
        submit={(field) =>
          void change(
            () => need(admin.PUT("/v1/credentials/keys/{id}/chain", { params: { path: { id: key.id } }, body: { chain: field("chain") } })),
            t("The chain is imported."),
          ).then((done) => done && (open = undefined))}
      >
        <Area label={t("Chain (PEM)")} name="chain" rows={12} />
        <Buttons busy={action.busy} onCancel={() => (open = undefined)} label={t("Import")} />
      </Form>
    </Dialog>
  {:else}
    {@const pem = open.show === "request" ? open.pem : open.show === "anchor" ? (key.anchor_pem ?? "") : key.chain_pem}
    {@const title = open.show === "request" ? t("Certificate request (PKCS #10)") : open.show === "anchor" ? t("Certification authority of the key") : t("Chain")}
    {@const file = open.show === "request" ? `${name}.csr` : open.show === "anchor" ? `${name}-ca.pem` : `${name}-chain.pem`}
    <Dialog {title} onClose={() => (open = undefined)} wide>
      {#if open.show === "request"}
        <p class="muted">{t("Have it certified by your certification authority, then import the chain.")}</p>
      {:else if open.show === "anchor"}
        <p class="muted">{t("kernoid made this authority for the key. Those who check what the key signs trust it until a chain of your own is imported.")}</p>
      {:else if key.chain.length > 0}
        <ul class="rows small">
          {#each key.chain as subject, index (index)}
            <li>{subject}</li>
          {/each}
        </ul>
      {/if}
      <pre class="payload">{pem}</pre>
      <div class="actions end">
        <button type="button" onclick={() => void navigator.clipboard?.writeText(pem)}>{t("Copy")}</button>
        <button type="button" onclick={() => download(file, pem)}>{t("Download")}</button>
        <button type="button" class="primary" onclick={() => (open = undefined)}>{t("Done")}</button>
      </div>
    </Dialog>
  {/if}
{/if}
