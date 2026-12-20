<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Digital credentials of the tenant (KPR 0022, 12): what it asks of wallets (purposes), what it issues (types), its
     offers, the requests waiting for approval and the credentials it issued. Changes are offered as the account's permissions allow; kernoid checks
     them again. -->
<script lang="ts">
  import { t } from "../../i18n.js";
  import { go } from "../ui.svelte.js";
  import Tabs from "../ui/Tabs.svelte";
  import CredentialTypes from "./CredentialTypes.svelte";
  import Deferred from "./Deferred.svelte";
  import IssuerSettings from "./IssuerSettings.svelte";
  import Issued from "./Issued.svelte";
  import Offers from "./Offers.svelte";
  import Purposes from "./Purposes.svelte";

  let { tab, may }: { tab: string | undefined; may: (permission: string) => boolean } = $props();

  const TABS: [string, string][] = [
    ["purposes", t("Purposes")],
    ["types", t("Credential types")],
    ["offers", t("Offers")],
    ["waiting", t("Waiting")],
    ["issued", t("Issued")],
    ["issuer", t("Wallet attestation")],
  ];
  const active = $derived(TABS.some(([key]) => key === tab) ? (tab as string) : "purposes");
</script>

<Tabs tabs={TABS} {active} label={t("Digital credentials")} onSelect={(key) => go("credentials", key)} />
{#if active === "purposes"}
  <Purposes manage={may("identity_providers.manage")} />
{:else if active === "types"}
  <CredentialTypes manage={may("identity_providers.manage")} />
{:else if active === "offers"}
  <Offers manage={may("accounts.manage")} />
{:else if active === "waiting"}
  <Deferred manage={may("accounts.manage")} />
{:else if active === "issuer"}
  <IssuerSettings manage={may("identity_providers.manage")} />
{:else}
  <Issued manage={may("accounts.manage")} />
{/if}
