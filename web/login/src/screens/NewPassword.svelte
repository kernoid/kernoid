<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A new password, typed twice, for the account a one-time link belongs to (password-link.ts). -->
<script lang="ts">
  import { t } from "../i18n.js";
  import Card from "../ui/Card.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Message from "../ui/Message.svelte";

  let { set }: { set: (password: string) => Promise<void> } = $props();
</script>

<Card title={t("Set your password")}>
  <Message text={t("At least 12 characters. You log in with it from now on.")} kind="info" />
  <Form
    label={t("Set the password")}
    submit={async ({ password = "", again = "" }) => {
      if (password !== again) throw new Error(t("The two passwords are not the same."));
      await set(password);
    }}
  >
    <Field label={t("New password")} name="password" type="password" autocomplete="new-password" required minlength={12} />
    <Field label={t("New password again")} name="again" type="password" autocomplete="new-password" required minlength={12} />
  </Form>
</Card>
