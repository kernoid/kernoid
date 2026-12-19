<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The user code a device without a browser shows (RFC 8628): entered here, its login is answered as any other. -->
<script lang="ts">
  import { t } from "../i18n.js";
  import Card from "../ui/Card.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Message from "../ui/Message.svelte";

  let { code, enter, notice }: { code: string; enter: (code: string) => Promise<void>; notice?: string } = $props();
</script>

<Card title={t("Log in a device")}>
  {#if notice}
    <Message text={notice} />
  {/if}
  <Message text={t("Enter the code your device shows. Only enter a code from a device you are using yourself.")} kind="info" />
  <Form label={t("Continue")} submit={async ({ code: entered = "" }) => enter(entered)}>
    <Field
      label={t("Code")}
      name="code"
      value={code}
      autocomplete="off"
      autocapitalize="characters"
      spellcheck="false"
      pattern={"[A-Za-z]{4}[\\- ]?[A-Za-z]{4}"}
      required
    />
  </Form>
</Card>
