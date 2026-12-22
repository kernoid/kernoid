<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Asking for a link to set a new password (KPR 0003, 14). What follows says the same whether the account exists. -->
<script lang="ts">
  import { type LoginOptions, showLogin } from "../factors.js";
  import { t } from "../i18n.js";
  import { client } from "../session.js";
  import Action from "../ui/Action.svelte";
  import Card from "../ui/Card.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Message from "../ui/Message.svelte";

  let { address, done, options = {} }: { address: string; done: () => Promise<void>; options?: LoginOptions } = $props();

  let sent = $state(false);

  async function ask({ login = "" }: Record<string, string>): Promise<void> {
    await client.requestPasswordReset(login.trim());
    sent = true;
  }
</script>

<Card title={t("Set a new password")}>
  {#if sent}
    <div role="status">
      <Message
        text={t("If the account may set a new password by itself, a link is on its way to its contact address. It is good for 30 minutes.")}
        kind="info"
      />
    </div>
    <p class="muted">{t("No message? Then ask your administrator for a new password.")}</p>
  {:else}
    <p>{t("We send a link to the confirmed contact address of your account.")}</p>
    <Form label={t("Send the link")} submit={ask}>
      <Field label={t("Email address or username")} name="login" autocomplete="username" required value={address} spellcheck="false" />
    </Form>
  {/if}
  <Action label={t("Back to logging in")} run={async () => showLogin(done, { ...options, address })} kind="link" />
</Card>
