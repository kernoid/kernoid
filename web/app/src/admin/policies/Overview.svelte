<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- What could be stronger in the tenant, each with the way to change it, and who has a role there. kernoid computes it
     when it is opened; nothing leaves the installation. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import Failure from "../../Failure.svelte";
  import { counted, t } from "../../i18n.js";
  import { type Schema, admin, need } from "../api.svelte.js";
  import { go } from "../ui.svelte.js";

  let { may }: { may: (permission: string) => boolean } = $props();

  type Hint = Schema<"HintView">;
  const overview = loaded(() => need(admin.GET("/v1/tenant/security")));
  const shown = $derived(overview.error ? undefined : overview.value);

  function said(hint: Hint): string {
    const n = hint.count;
    switch (hint.kind) {
      case "admins_without_factor":
        return counted(n, "One administrator logs in without a second factor.", "{count} administrators log in without a second factor.");
      case "one_administrator":
        return t("Only one person administers the tenant fully. If they cannot log in, nobody here can help them.");
      case "factor_not_required":
        return counted(n, "A second factor is not required; one account has none.", "A second factor is not required; {count} accounts have none.");
      case "links_without_end":
        return counted(n, "One open link has no end.", "{count} open links have no end.");
      case "links_without_password":
        return counted(n, "One open link has no password.", "{count} open links have no password.");
      case "app_passwords":
        return counted(n, "One app password logs in without a second factor.", "{count} app passwords log in without a second factor.");
      case "unused_accounts":
        return counted(n, "One active account was not used for half a year.", "{count} active accounts were not used for half a year.");
      case "forwarding_allowed":
        return counted(n, "One mail script passes mail on to another address.", "{count} mail scripts pass mail on to other addresses.");
      default:
        return hint.kind;
    }
  }

  /** Where it is changed: a page and its tab. */
  function where(hint: Hint): [string, string | undefined, string] | undefined {
    if (hint.kind.startsWith("links_")) return ["security", "links", t("See the links")];
    if (hint.policy) return ["security", "rules", t("To the rules")];
    if (hint.kind === "one_administrator" && may("roles.manage")) return ["roles", undefined, t("To the roles")];
    if (may("accounts.manage")) return ["accounts", undefined, t("To the accounts")];
    return undefined;
  }
</script>

<Failure error={overview.error} />
<section>
  <h2>{t("What could be stronger")}</h2>
  <p class="muted">{t("Hints, not faults: whether they matter here is yours to decide.")}</p>
  <ul class="rules">
    {#each shown?.hints ?? [] as hint (hint.kind)}
      {@const way = where(hint)}
      <li>
        <div class="grow">{said(hint)}</div>
        {#if way}
          <button type="button" class="quiet" onclick={() => go(way[0], way[1])}>{way[2]}</button>
        {/if}
      </li>
    {:else}
      <li class="muted">{emptyText(overview, t("Nothing stands out."))}</li>
    {/each}
  </ul>
</section>
<section>
  <h2>{t("Who may administer")}</h2>
  <ul class="rules">
    {#each shown?.administrators ?? [] as person (person.account)}
      <li>
        <div class="grow">
          <strong>{person.display_name}</strong>
          <p class="muted small">{person.roles.join(", ")}</p>
        </div>
        <div class="holds">
          <span class:muted={person.second_factor}>{person.second_factor ? t("with a second factor") : t("without a second factor")}</span>
        </div>
      </li>
    {/each}
  </ul>
</section>
