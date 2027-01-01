<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Says where a link of a mail leads, and goes there when asked to. A button, not a link: a browser may connect to where
     a link leads before it is followed. -->
<script lang="ts">
  import { t } from "../i18n.js";
  import Wordmark from "../ui/Wordmark.svelte";
  import { asked } from "./leave.js";

  const target = asked(window.location.hash);
</script>

<main class="link-page">
  <h1><Wordmark>kern0id</Wordmark></h1>
  {#if target}
    <p class="muted">{t("This link leads to")}</p>
    <h2 class="leave-host">{target.host}</h2>
    {#if target.hasUser}
      <p class="error">{t("What stands before the “@” in this address is not the site. It leads to {host}.", { host: target.host })}</p>
    {/if}
    {#if target.isInternational}
      <p class="error">
        {t("The name of this site has letters outside of a–z. Some of them look just like others: check that it is the site you expect.")}
      </p>
    {/if}
    <p class="leave-address">{target.address}</p>
    <button type="button" class="primary" onclick={() => window.location.replace(target.address)}>{t("Open")}</button>
  {:else}
    <p>{t("This link leads to no valid address.")}</p>
  {/if}
</main>
