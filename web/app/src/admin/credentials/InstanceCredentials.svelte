<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Digital credentials of the instance (KPR 0022, 12): its access and issuing keys, the trust configurations
     purposes choose from, and the status lists of what its tenants issued. -->
<script lang="ts">
  import { t } from "../../i18n.js";
  import { go } from "../ui.svelte.js";
  import Tabs from "../ui/Tabs.svelte";
  import CredentialKeys from "./CredentialKeys.svelte";
  import StatusLists from "./StatusLists.svelte";
  import TrustConfigs from "./TrustConfigs.svelte";

  let { tab }: { tab: string | undefined } = $props();

  const TABS: [string, string][] = [
    ["keys", t("Keys")],
    ["trust", t("Trust configurations")],
    ["status", t("Status lists")],
  ];
  const active = $derived(TABS.some(([key]) => key === tab) ? (tab as string) : "keys");
</script>

<Tabs tabs={TABS} {active} label={t("Digital credentials")} onSelect={(key) => go("instance-credentials", key)} />
{#if active === "keys"}
  <CredentialKeys />
{:else if active === "trust"}
  <TrustConfigs />
{:else}
  <StatusLists />
{/if}
