<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A new password with the token of a link (`/login#reset=…`, KPR 0003, 14); then one logs in with it. -->
<script lang="ts">
  import { t } from "../i18n.js";
  import { show } from "../screen.svelte.js";
  import { client } from "../session.js";
  import Card from "../ui/Card.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Choice from "./Choice.svelte";

  let { token }: { token: string } = $props();

  async function save({ password = "", again = "" }: Record<string, string>): Promise<void> {
    if (password !== again) throw new Error(t("The passwords are not the same."));
    await client.confirmPasswordReset(token, password);
    show(Choice, {
      title: t("Your new password is set"),
      notice: { text: t("You are logged out everywhere. Log in with the new password."), kind: "info" },
      link: { href: "/login/account", text: t("Log in") },
    });
  }
</script>

<Card title={t("Set a new password")}>
  <Form label={t("Set the password")} submit={save}>
    <Field label={t("New password")} name="password" type="password" autocomplete="new-password" required />
    <Field label={t("New password again")} name="again" type="password" autocomplete="new-password" required />
  </Form>
</Card>
