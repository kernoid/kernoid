<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The tenant as issuer (KPR 0022, 10.3): whether wallets must attest themselves, and whose attestations count. -->
<script lang="ts">
  import { loaded } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { admin, need } from "../api.svelte.js";
  import { Action } from "../ui.svelte.js";
  import Area from "../ui/Area.svelte";
  import Buttons from "../ui/Buttons.svelte";
  import Form from "../ui/Form.svelte";
  import Head from "../ui/Head.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import Select from "../ui/Select.svelte";
  import { type IssuerSettings, certificates } from "./shared.js";

  let { manage }: { manage: boolean } = $props();

  const action = new Action();
  const settings = loaded(async () => (await need(admin.GET("/v1/credentials/issuer"))) as IssuerSettings);

  const MODES: [string, string][] = [
    ["off", t("Off – attestations are ignored")],
    ["optional", t("Optional – an attestation presented is checked")],
    ["required", t("Required – wallets without one are refused")],
  ];

  function save(field: (name: string) => string): void {
    const body = { wallet_attestation: field("wallet_attestation"), attesters: certificates(field("attesters")) };
    void (async () => {
      if (await action.run(() => need(admin.PUT("/v1/credentials/issuer", { body })), t("Saved."))) await settings.refetch();
    })();
  }
</script>

<Head
  title={t("Wallet attestation")}
  description={t("Whether wallets that ask for the tenant's credentials must show an attestation of their provider, and which providers are trusted.")}
/>
<Outcome {action} />
{#if settings.value}
  {#key settings.value}
    <Form submit={save}>
      <Select label={t("Wallet attestation")} name="wallet_attestation" value={settings.value.wallet_attestation} options={MODES} />
      <Area
        label={t("Certification authorities of the wallet providers (PEM)")}
        name="attesters"
        rows={6}
        value={(settings.value.attesters ?? []).map((pem) => pem.trim()).join("\n")}
      />
      {#if manage}
        <Buttons busy={action.busy} />
      {/if}
    </Form>
  {/key}
{/if}
