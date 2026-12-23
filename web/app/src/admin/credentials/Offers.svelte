<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Credential offers (KPR 0022, 10.2): a credential of a type for an account, offered to its wallet by a link
     (`openid-credential-offer://`, valid 24 hours), perhaps with a transaction code shown only once; withdrawn while not
     redeemed. -->
<script lang="ts">
  import { emptyText, loaded, resource } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { type Schema, admin, every, need } from "../api.svelte.js";
  import { Action, useDirectory, when } from "../ui.svelte.js";
  import Buttons from "../ui/Buttons.svelte";
  import Check from "../ui/Check.svelte";
  import Dialog from "../ui/Dialog.svelte";
  import Form from "../ui/Form.svelte";
  import Head from "../ui/Head.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import Secret from "../ui/Secret.svelte";
  import Select from "../ui/Select.svelte";
  import AccountFilter from "./AccountFilter.svelte";
  import { type CredentialType, type Offer } from "./shared.js";

  let { manage }: { manage: boolean } = $props();

  const directory = useDirectory();
  const action = new Action();
  let account = $state("");
  // The source is never empty, so that the list loads for all accounts too.
  const offers = resource(
    () => `account:${account}`,
    () => every((page) => admin.GET("/v1/credentials/offers", { params: { query: { ...page, account: account || null } } })),
  );
  const types = loaded(async () => (await every((page) => admin.GET("/v1/credentials/types", { params: { query: page } }))) as CredentialType[]);
  let making = $state(false);
  let made = $state<Schema<"MadeOfferView">>();

  const typeName = (id: string) => (types.value ?? []).find((type) => type.id === id)?.title ?? id;

  function stateOf(offer: Offer): string {
    if (offer.withdrawn) return t("withdrawn");
    if (offer.redeemed_at) return t("redeemed {date}", { date: when(offer.redeemed_at) });
    if (new Date(offer.expires_at) < new Date()) return t("expired");
    return t("open until {date}", { date: when(offer.expires_at) });
  }
  const open = (offer: Offer) => !offer.withdrawn && !offer.redeemed_at && new Date(offer.expires_at) >= new Date();

  async function change(work: () => Promise<unknown>, done?: string): Promise<void> {
    if (await action.run(work, done)) await offers.refetch();
  }

  function make(field: (name: string) => string, all: (name: string) => string[]): void {
    void change(async () => {
      made = await need(
        admin.POST("/v1/credentials/offers", {
          body: { account: field("account"), credential_type: field("type"), tx_code: all("tx_code").length > 0 },
        }),
      );
      making = false;
    });
  }
</script>

<Head
  title={t("Offers")}
  description={t("A credential of a type for an account: the person opens the link with their wallet, or scans it there, within 24 hours.")}
>
  {#if manage}
    <button type="button" class="primary" onclick={() => ((made = undefined), (making = true))}>{t("New offer")}</button>
  {/if}
</Head>
<AccountFilter bind:value={account} />
<Outcome {action} />
{#if made}
  <div class="answer">
    <span class="grow">
      {t("Offer for the wallet")}
      <br />
      <a href={made.uri}><code class="secret">{made.uri}</code></a>
      <br />
      <small class="muted">{t("Valid until {date}. Send the link to the person, or let them open it on the device with their wallet.", { date: when(made.expires_at) })}</small>
    </span>
    <button type="button" class="quiet" onclick={() => made?.uri && void navigator.clipboard?.writeText(made.uri)}>{t("Copy")}</button>
    {#if !made.tx_code}
      <button type="button" class="quiet" onclick={() => (made = undefined)}>{t("Done")}</button>
    {/if}
  </div>
  {#if made.tx_code}
    <Secret label={t("Transaction code – tell it to the person apart from the link:")} value={made.tx_code} onDone={() => (made = undefined)} />
  {/if}
{/if}
<table class="nodes">
  <tbody>
    {#each offers.value ?? [] as offer (offer.id)}
      <tr>
        <td class="name">
          {typeName(offer.credential_type)}
          <div class="small muted">{directory.name("account", offer.account)} · {t("made {date}", { date: when(offer.created_at) })}</div>
        </td>
        <td class="small">{stateOf(offer)}</td>
        <td class="end">
          {#if manage && open(offer)}
            <button
              type="button"
              class="quiet danger"
              disabled={action.busy}
              onclick={async () =>
                (await sure(t("Withdraw this offer? Its link no longer works."), t("Withdraw the offer"))) &&
                void change(() => need(admin.DELETE("/v1/credentials/offers/{id}", { params: { path: { id: offer.id } } })), t("The offer is withdrawn."))}
            >
              {t("Withdraw the offer")}
            </button>
          {/if}
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{emptyText(offers, t("No offers."))}</td></tr>
    {/each}
  </tbody>
</table>

{#if making}
  <Dialog title={t("New offer")} onClose={() => (making = false)}>
    {#if (types.value ?? []).length === 0}
      <p class="muted">{emptyText(types, t("The tenant has no credential types yet – add one first."))}</p>
      <div class="actions end"><button type="button" onclick={() => (making = false)}>{t("Close")}</button></div>
    {:else}
      <Form submit={make}>
        <label>
          <span>{t("For")}</span>
          <select name="account" required>
            <option value="">{t("Choose …")}</option>
            {#each directory.accounts as entry (entry.id)}
              <option value={entry.id} selected={entry.id === account}>{`${entry.display_name} <${entry.address}>`}</option>
            {/each}
          </select>
        </label>
        <Select label={t("Credential type")} name="type" options={(types.value ?? []).map((type): [string, string] => [type.id, type.title])} />
        <Check label={t("Ask for a transaction code")} name="tx_code" checked hint={t("six digits, shown once here; the wallet asks for them")} />
        <Buttons busy={action.busy} onCancel={() => (making = false)} label={t("Make the offer")} />
      </Form>
    {/if}
  </Dialog>
{/if}
