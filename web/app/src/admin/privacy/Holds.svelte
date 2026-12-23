<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Holds (KPR 0020, 5.2): what must not be erased – everything of an account, a kind of data in the whole tenant, or
     one object and what is in it –, why, and until when. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { dataText, objectId } from "../../privacy/model.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { type Schema, admin, every, need } from "../api.svelte.js";
  import { Action, principal, useDirectory, when } from "../ui.svelte.js";
  import Buttons from "../ui/Buttons.svelte";
  import Dialog from "../ui/Dialog.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import PrincipalSelect from "../ui/PrincipalSelect.svelte";
  import Select from "../ui/Select.svelte";

  const directory = useDirectory();
  const action = new Action();
  const holds = loaded(() => every((page) => admin.GET("/v1/privacy/holds", { params: { query: page } })));
  const kinds = loaded(() => every((page) => admin.GET("/v1/privacy/kinds", { params: { query: page } })));
  let setting = $state<"account" | "kind" | "object">();

  const TITLES = {
    account: () => t("Hold an account"),
    kind: () => t("Hold a kind of data"),
    object: () => t("Hold a single object"),
  };

  /** What a held object is, in a word: its kind of data; nothing else of it is told. */
  const kindOf = (hold: Schema<"PrivacyHoldView">) => (hold.object_kind ? dataText(hold.object_kind) : undefined);

  function covers(hold: Schema<"PrivacyHoldView">): string {
    if (hold.account) return directory.name("account", hold.account);
    // What is in it stays with those who may see it: here there are its kind and its id alone.
    if (hold.object) {
      const kind = kindOf(hold);
      return kind ? t("a single object ({kind}): {id}", { kind, id: hold.object }) : t("a single object: {id}", { id: hold.object });
    }
    return t("{kind} of everyone", { kind: dataText(hold.kind ?? "") });
  }

  const set = (hold: Schema<"NewPrivacyHold">) =>
    void action.run(async () => {
      await need(admin.POST("/v1/privacy/holds", { body: hold }));
      setting = undefined;
      await holds.refetch();
    }, t("The hold is set."));

  /** The object by what was pasted; the server knows whether the tenant has it. */
  function hold(pasted: string, more: { reason: string; end?: string }): void {
    const object = objectId(pasted);
    if (object) set({ object, ...more });
    else void action.run(() => Promise.reject(new Error(t("There is no id in this link."))));
  }

  async function lift(hold: Schema<"PrivacyHoldView">): Promise<void> {
    const question = t("Lift the hold on {name}? Erasures it kept back go on within minutes, and what they erase cannot be brought back.", { name: covers(hold) });
    if (!(await sure(question, t("Lift the hold")))) return;
    await action.run(() => need(admin.DELETE("/v1/privacy/holds/{id}", { params: { path: { id: hold.id } } })), t("The hold is lifted."));
    await holds.refetch();
  }
</script>

<div class="toolbar">
  <p class="muted grow">
    {t("What a hold covers no erasure and no retention period removes, and its accounts cannot be deleted.")}
  </p>
  <button type="button" onclick={() => (setting = "object")}>{TITLES.object()}</button>
  <button type="button" onclick={() => (setting = "kind")}>{TITLES.kind()}</button>
  <button type="button" class="primary" onclick={() => (setting = "account")}>{TITLES.account()}</button>
</div>
{#if !setting}<Outcome {action} />{/if}
<table class="nodes">
  <tbody>
    {#each holds.value ?? [] as hold (hold.id)}
      <tr>
        <td class="name">
          {#if hold.object}
            {t("A single object, with what is in it")}
            {#if kindOf(hold)}<div class="small">{kindOf(hold)}</div>{/if}
            <div class="small id"><code>{hold.object}</code></div>
          {:else}
            {covers(hold)}
          {/if}
          <div class="small muted">{hold.reason}</div>
        </td>
        <td class="small">
          {hold.end ? t("until {date}", { date: when(hold.end) }) : t("until it is lifted")}
          <div class="muted">{t("set {date}", { date: when(hold.set_at) })}</div>
        </td>
        <td class="end">
          <button type="button" class="quiet danger" disabled={action.busy} onclick={() => void lift(hold)}>{t("Lift the hold")}</button>
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{emptyText(holds, t("No holds."))}</td></tr>
    {/each}
  </tbody>
</table>
{#if setting}
  <Dialog title={TITLES[setting]()} onClose={() => (setting = undefined)}>
    <Outcome {action} />
    <Form
      submit={(field) => {
        const end = field("end");
        const more = { reason: field("reason"), ...(end ? { end: new Date(`${end}T00:00:00`).toISOString() } : {}) };
        if (setting === "account") set({ account: principal(field("who"))[1], ...more });
        else if (setting === "kind") set({ kind: field("kind"), ...more });
        else hold(field("object"), more);
      }}
    >
      {#if setting === "account"}
        <PrincipalSelect name="who" label={t("Account")} groups={false} />
      {:else if setting === "object"}
        <Field
          label={t("Id or link")}
          name="object"
          required
          hint={t("of an email, a folder, a file, a calendar, a task list, an address book, an entry of one or an encrypted space – as JMAP names it, or the link of a folder or a task in this app")}
        />
        <p class="small muted">{t("Nobody deletes it for good, nor what is in it. If its account is erased, everything of the same kind is kept with it.")}</p>
      {:else}
        <Select label={t("Kind of data, of everyone in the tenant")} name="kind" options={(kinds.value ?? []).map((entry) => [entry.kind, dataText(entry.kind)])} />
      {/if}
      <Field label={t("Reason")} name="reason" required placeholder={t("e.g. a dispute, an audit")} />
      <Field label={t("Ends on")} name="end" type="date" hint={t("empty: when it is lifted")} />
      <Buttons busy={action.busy} onCancel={() => (setting = undefined)} label={t("Set the hold")} />
    </Form>
  </Dialog>
{/if}

<style>
  .id {
    overflow-wrap: anywhere;
  }
</style>
