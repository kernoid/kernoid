<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The tenant's security: what could be stronger, the rules, and the links for people without an account. -->
<script lang="ts">
  import { t } from "../../i18n.js";
  import { services } from "../../services.svelte.js";
  import Head from "../ui/Head.svelte";
  import Tabs from "../ui/Tabs.svelte";
  import { go } from "../ui.svelte.js";
  import Overview from "./Overview.svelte";
  import Policies from "./Policies.svelte";
  import TenantLinks from "./TenantLinks.svelte";

  let { tab, may }: { tab: string | undefined; may: (permission: string) => boolean } = $props();

  const tabs = $derived<[string, string][]>([
    ["overview", t("Overview")],
    ["rules", t("Rules")],
    ...(services().files ? ([["links", t("Public links")]] as [string, string][]) : []),
  ]);
  const active = $derived(tabs.find(([key]) => key === tab)?.[0] ?? "overview");
  const manage = $derived(may("policies.manage"));
</script>

<Head title={t("Security")} description={t("What people may do here, and what could be stronger. A rule holds at once, on every way into the data.")} />
<Tabs {tabs} {active} label={t("Security")} onSelect={(key) => go("security", key)} />
{#if active === "rules"}
  <Policies level="tenant" {manage} />
{:else if active === "links"}
  <TenantLinks {manage} />
{:else}
  <Overview {may} />
{/if}
