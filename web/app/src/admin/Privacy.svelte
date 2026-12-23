<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- What is kept of people (KPR 0020), for those with `privacy.manage`: the requests to hand it over, to stop using it
     or to erase it, and what was erased; holds; how long kinds of data are kept; the texts people are asked to agree to;
     and the periods and what people may ask for themselves. -->
<script lang="ts">
  import { t } from "../i18n.js";
  import Consents from "./privacy/Consents.svelte";
  import Holds from "./privacy/Holds.svelte";
  import Periods from "./privacy/Periods.svelte";
  import Records from "./privacy/Records.svelte";
  import Requests from "./privacy/Requests.svelte";
  import Retention from "./privacy/Retention.svelte";
  import { go } from "./ui.svelte.js";
  import Head from "./ui/Head.svelte";
  import Tabs from "./ui/Tabs.svelte";

  let { tab }: { tab: string | undefined } = $props();

  const TABS: [string, string][] = [
    ["requests", t("Requests")],
    ["records", t("Erased")],
    ["holds", t("Holds")],
    ["retention", t("Retention")],
    ["consents", t("Consent texts")],
    ["periods", t("Periods and own requests")],
  ];
  const active = $derived(TABS.some(([key]) => key === tab) ? (tab as string) : "requests");
</script>

<Head title={t("Privacy")} description={t("What is kept of people: handing it over, no longer using it, erasing it – and what must stay.")} />
<Tabs tabs={TABS} {active} label={t("Privacy")} onSelect={(key) => go("privacy", key)} />
{#if active === "requests"}
  <Requests />
{:else if active === "records"}
  <Records />
{:else if active === "holds"}
  <Holds />
{:else if active === "retention"}
  <Retention />
{:else if active === "consents"}
  <Consents />
{:else}
  <Periods />
{/if}
