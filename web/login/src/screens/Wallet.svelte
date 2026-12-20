<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Logging in with a credential where the browser has no Digital Credentials API: a link for a wallet on this device,
     a QR code for one on another – this page asks kernoid until that one answered. -->
<script lang="ts">
  import type { StartedPresentation } from "@kernoid/sdk";

  import { describe } from "../describe.js";
  import { t } from "../i18n.js";
  import { client } from "../session.js";
  import Card from "../ui/Card.svelte";
  import Message from "../ui/Message.svelte";

  let {
    name,
    here,
    across,
    done,
    notice,
  }: { name: string; here: StartedPresentation; across: StartedPresentation; done: () => Promise<void>; notice?: string } = $props();

  let failure = $state<string>();

  $effect(() => {
    let stopped = false;
    const poll = async (): Promise<void> => {
      while (!stopped) {
        await new Promise((resolve) => setTimeout(resolve, 2000));
        if (stopped) return;
        try {
          const state = await client.presentationState(across.id, across.secret);
          if (state === "done") return await done();
          if (state === "failed") {
            failure = t("The wallet's credential was not accepted.");
            return;
          }
        } catch (error) {
          failure = describe(error);
          return;
        }
      }
    };
    void poll();
    return () => {
      stopped = true;
    };
  });
</script>

<Card title={t("Log in with {name}", { name })}>
  {#if notice}
    <Message text={notice} kind="info" />
  {/if}
  {#if failure}
    <Message text={failure} />
  {/if}
  {#if here.uri}
    <p><a class="button primary" href={here.uri}>{t("Open the wallet on this device")}</a></p>
  {/if}
  {#if across.qr_code}
    <p>{t("Or scan this code with the wallet on your phone:")}</p>
    <img class="qr" src={across.qr_code} alt={t("QR code for the wallet")} width="240" height="240" />
  {/if}
  <p class="muted">{t("This page goes on by itself once the wallet answered.")}</p>
  <p><a href="/login/account">{t("Cancel")}</a></p>
</Card>
