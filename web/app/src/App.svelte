<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Loads the JMAP session – and whether the account may administer something –, then shows the frame. -->
<script lang="ts">
  import { adminAccess } from "./admin/access.js";
  import { message, touch, touchAll } from "./app.svelte.js";
  import { t } from "./i18n.js";
  import { Jmap, fetchSession } from "./jmap.js";
  import { hasJmap, loadServices } from "./services.svelte.js";
  import { remind } from "./tasks/alerts.js";
  import Shell from "./Shell.svelte";

  let jmap = $state<Jmap>();
  // Identity alone has no JMAP: the frame shows the account and the administration only.
  let ready = $state(false);
  let failure = $state<unknown>();
  let admin = $state(false);

  $effect(() => {
    let stop = () => {};
    loadServices()
      .then(async (services) => {
        if (!hasJmap(services)) return;
        const value = new Jmap(await fetchSession());
        stop = value.listen(
          (types) => touch(...types),
          (alert) => void remind(value, alert).catch(() => undefined),
          touchAll,
        );
        jmap = value;
      })
      .then(() => (ready = true))
      .catch((error: unknown) => (failure = error));
    // Administration appears for those who may administer something.
    adminAccess()
      .then((access) => (admin = access.instance || access.permissions.length > 0))
      .catch(() => (admin = false));
    return () => stop();
  });
</script>

{#if failure}
  <main class="center">
    <h1>{t("Something went wrong")}</h1>
    <p class="muted">{message(failure)}</p>
    <button type="button" onclick={() => window.location.reload()}>{t("Try again")}</button>
  </main>
{:else if ready}
  <Shell {jmap} {admin} />
{:else}
  <main class="center muted">{t("Loading")}</main>
{/if}
