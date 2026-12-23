<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- By when requests are to be done and how long they can be withdrawn (KPR 0020, 4), and whether people may ask for their
     own erasure. -->
<script lang="ts">
  import { loaded } from "../../app.svelte.js";
  import Failure from "../../Failure.svelte";
  import { t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { admin, need } from "../api.svelte.js";
  import { Action } from "../ui.svelte.js";
  import Buttons from "../ui/Buttons.svelte";
  import Check from "../ui/Check.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Outcome from "../ui/Outcome.svelte";

  const action = new Action();
  const periods = loaded(() => need(admin.GET("/v1/privacy/periods")));
  const own = loaded(() => need(admin.GET("/v1/privacy/own-requests")));
  const days = (text: string): number | null => (text ? Number.parseInt(text, 10) : null);

  async function save(field: (name: string) => string): Promise<void> {
    const grace = Number.parseInt(field("grace"), 10);
    if (grace === 0 && periods.value?.grace_days !== 0) {
      const question = t("Set no grace period? An erasure then begins within minutes, also one asked for before, and cannot be withdrawn.");
      if (!(await sure(question, t("No grace period")))) return;
    }
    await action.run(async () => {
      await need(
        admin.PUT("/v1/privacy/periods", {
          body: {
            grace_days: grace,
            link_days: Number.parseInt(field("link"), 10),
            warn_days: Number.parseInt(field("warn"), 10),
            export_due_days: days(field("export")),
            erase_due_days: days(field("erase")),
            restrict_due_days: days(field("restrict")),
            release_due_days: days(field("release")),
          },
        }),
      );
      await periods.refetch();
    }, t("Saved."));
  }
</script>

<Outcome {action} />
<Failure error={periods.error ?? own.error} />
{#if own.value}
  <section>
    <h2>{t("What people may ask for themselves")}</h2>
    <Form
      class="stack"
      submit={(_, all) =>
        void action.run(async () => {
          own.set(await need(admin.PUT("/v1/privacy/own-requests", { body: { erasure: all("erasure").length > 0 } })));
        }, t("Saved."))}
    >
      <Check
        label={t("Their own erasure")}
        name="erasure"
        checked={own.value.erasure}
        hint={t("switched off, they are told to ask the administrators; what was asked for before goes on")}
      />
      <p class="muted small">{t("A copy of their data they can always ask for.")}</p>
      <Buttons busy={action.busy} />
    </Form>
  </section>
{/if}
{#if periods.value}
  {@const now = periods.value}
  <section>
    <h2>{t("Periods, in days")}</h2>
    <Form class="stack" submit={(field) => void save(field)}>
      <Field label={t("An erasure can be withdrawn for")} name="grace" type="number" min="0" max="3650" required value={now.grace_days} hint={t("0: it begins within minutes and cannot be undone")} />
      <Field label={t("The archive of a copy can be fetched for")} name="link" type="number" min="1" max="3650" required value={now.link_days} />
      <h3>{t("Requests are to be done within")}</h3>
      <p class="muted small">{t("Those that near their date are marked, and those past it. Empty: no date.")}</p>
      <Field label={t("Copy of the data")} name="export" type="number" min="1" max="3650" value={now.export_due_days ?? ""} />
      <Field label={t("Erasure")} name="erase" type="number" min="1" max="3650" value={now.erase_due_days ?? ""} />
      <Field label={t("Restriction")} name="restrict" type="number" min="1" max="3650" value={now.restrict_due_days ?? ""} />
      <Field label={t("End of a restriction")} name="release" type="number" min="1" max="3650" value={now.release_due_days ?? ""} />
      <Field label={t("Marked so many days before")} name="warn" type="number" min="0" max="3650" required value={now.warn_days} />
      <Buttons busy={action.busy} />
    </Form>
  </section>
{/if}
