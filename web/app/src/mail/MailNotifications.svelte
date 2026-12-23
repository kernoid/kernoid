<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Watches the inbox while mounted and shows what arrives, if the user wants it (notify.svelte.ts) and has mail; keeps the
     Web Push subscription for when the app is closed in line with that wish. -->
<script lang="ts">
  import { changed, useJmap } from "../app.svelte.js";
  import { inboxWatcher, notificationsWanted, syncPush } from "./notify.svelte.js";

  let { mail }: { mail: boolean } = $props();

  const jmap = useJmap();
  const watcher = inboxWatcher(jmap);
  $effect(() => {
    void syncPush(jmap, notificationsWanted()).catch(() => undefined);
  });
  let first = true;
  $effect(() => {
    changed("Email");
    if (first) {
      first = false;
      return;
    }
    if (mail) void watcher.check().catch(() => undefined);
  });
  $effect(() => () => watcher.stop());
</script>
