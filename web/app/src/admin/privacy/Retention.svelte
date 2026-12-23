<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- How long kinds of data are kept (KPR 0020, 5.1): kernoid empties the trash and the junk of mail and files itself – the
     same settings as under Settings –; rules of other kinds are for programs, which read and apply them. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import { counted, t } from "../../i18n.js";
  import { dataText } from "../../privacy/model.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { admin, every, need } from "../api.svelte.js";
  import { Action } from "../ui.svelte.js";
  import Buttons from "../ui/Buttons.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Outcome from "../ui/Outcome.svelte";

  /** What kernoid empties itself. */
  const OWN = ["mail.trash", "mail.junk", "files.trash"];

  const action = new Action();
  const rules = loaded(() => every((page) => admin.GET("/v1/privacy/retention", { params: { query: page } })));
  const maximum = (kind: string) => rules.value?.find((rule) => rule.kind === kind)?.maximum_days ?? undefined;
  const others = $derived((rules.value ?? []).filter((rule) => !OWN.includes(rule.kind)));
  const days = (text: string): number | null => (text ? Number.parseInt(text, 10) : null);

  const put = (kind: string, least: number | null, most: number | null) =>
    need(admin.PUT("/v1/privacy/retention/{kind}", { params: { path: { kind } }, body: { minimum_days: least, maximum_days: most } }));
  const drop = (kind: string) => need(admin.DELETE("/v1/privacy/retention/{kind}", { params: { path: { kind } } }));

  async function remove(kind: string): Promise<void> {
    if (!(await sure(t("Remove the rule for {name}?", { name: dataText(kind) }), t("Remove")))) return;
    await action.run(() => drop(kind));
    await rules.refetch();
  }
</script>

<Outcome {action} />
{#if rules.ready}
  <section>
    <h2>{t("Emptied by kernoid")}</h2>
    <p class="muted">{t("Days a deleted email or file, and an email in junk, stays before it is removed for good. Empty: for ever.")}</p>
    <Form
      class="stack"
      submit={(field) =>
        void action
          .run(async () => {
            for (const kind of OWN) {
              const most = days(field(kind));
              if (most === (maximum(kind) ?? null)) continue;
              await (most === null ? drop(kind) : put(kind, null, most));
            }
          }, t("Saved."))
          .then(() => rules.refetch())}
    >
      {#each OWN as kind (kind)}
        <Field label={dataText(kind)} name={kind} type="number" min="1" max="3650" placeholder={t("for ever")} value={maximum(kind) ?? ""} />
      {/each}
      <Buttons busy={action.busy} />
    </Form>
  </section>
{/if}
<section>
  <h2>{t("Rules for programs")}</h2>
  <p class="muted">{t("Programs that keep data of their own read these rules and apply them; kernoid does not.")}</p>
  <ul class="rows">
    {#each others as rule (rule.kind)}
      <li>
        <span class="grow">
          {rule.kind}
          <small class="muted">
            –
            {[
              rule.minimum_days != null ? counted(rule.minimum_days, "kept at least one day", "kept at least {days} days") : "",
              rule.maximum_days != null ? counted(rule.maximum_days, "removed after one day", "removed after {days} days") : "",
            ]
              .filter(Boolean)
              .join(", ")}
          </small>
        </span>
        <button type="button" class="quiet danger" disabled={action.busy} onclick={() => void remove(rule.kind)}>{t("Remove")}</button>
      </li>
    {:else}
      <li class="muted">{emptyText(rules, t("No rules for programs."))}</li>
    {/each}
  </ul>
  <Form
    class="stack"
    submit={(field) => void action.run(() => put(field("kind"), days(field("least")), days(field("most"))), t("Saved.")).then(() => rules.refetch())}
  >
    <Field label={t("Kind of data, as the program names it")} name="kind" required placeholder="crm.notes" />
    <Field label={t("Days kept at least")} name="least" type="number" min="1" max="3650" />
    <Field label={t("Days until it is removed")} name="most" type="number" min="1" max="3650" />
    <Buttons busy={action.busy} label={t("Set the rule")} />
  </Form>
</section>
