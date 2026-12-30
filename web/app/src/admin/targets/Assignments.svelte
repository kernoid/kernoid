<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The accounts and groups named for a connected service. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { type Schema, admin, every, need } from "../api.svelte.js";
  import type { Target } from "../scimTargets.js";
  import { Action, principal } from "../ui.svelte.js";
  import Check from "../ui/Check.svelte";
  import Form from "../ui/Form.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import PrincipalSelect from "../ui/PrincipalSelect.svelte";

  let { target, onChange }: { target: Target; onChange: () => void } = $props();

  const action = new Action();
  const id = $derived(target.id);
  const named = loaded(() => every((page) => admin.GET("/v1/scim-targets/{id}/assignments", { params: { path: { id }, query: page } })));

  async function change(work: () => Promise<unknown>): Promise<void> {
    await action.run(work);
    await named.refetch();
    onChange();
  }

  const at = (kind: string, who: string) => ({ params: { path: { id, kind, principal: who } } });

  async function remove(one: Schema<"ScimTargetAssignmentView">): Promise<void> {
    const question = t("Take {name} from {service}? Whoever is not named otherwise is removed there.", { name: one.name, service: target.name });
    if (!(await sure(question, t("Remove")))) return;
    await change(() => need(admin.DELETE("/v1/scim-targets/{id}/assignments/{kind}/{principal}", at(one.principal_kind, one.principal_id))));
  }
</script>

<section>
  <h2>{t("Who goes there")}</h2>
  {#if target.everyone}
    <p class="muted">{t("Every person of the tenant goes there. Groups go there if they are named here.")}</p>
  {/if}
  <Outcome {action} />
  <ul class="rows">
    {#each named.value ?? [] as one (one.principal_id)}
      <li>
        <span class="grow">
          {one.name}
          {#if one.principal_kind === "group"}
            <small class="muted">– {one.as_group ? t("the group and its members") : t("the members")}</small>
          {/if}
        </span>
        <button type="button" class="quiet danger" disabled={action.busy} onclick={() => void remove(one)}>{t("Remove")}</button>
      </li>
    {:else}
      <li class="muted">{emptyText(named, t("Nobody is named yet."))}</li>
    {/each}
  </ul>
  <Form
    class="row"
    submit={(field) => {
      const [kind, who] = principal(field("principal"));
      const body = { as_group: kind === "group" && field("as_group") === "on" };
      void change(() => need(admin.PUT("/v1/scim-targets/{id}/assignments/{kind}/{principal}", { ...at(kind, who), body })));
    }}
  >
    <PrincipalSelect name="principal" label={t("Account or group")} shared={false} />
    <Check label={t("a group goes there itself, too")} name="as_group" checked />
    <button type="submit" disabled={action.busy}>{t("Add")}</button>
  </Form>
</section>
