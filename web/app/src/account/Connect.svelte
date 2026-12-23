<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- How programs connect: mail (from the instance's mail autoconfiguration), calendars and contacts (CalDAV, CardDAV),
     files (WebDAV), as far as the account has them – each with the address as user name and an app password. -->
<script lang="ts">
  import { loaded, useJmap } from "../app.svelte.js";
  import { t } from "../i18n.js";
  import { CALENDARS, FILENODE, MAIL } from "../jmap.js";
  import { hasJmap } from "../services.svelte.js";
  import { mailServers } from "./connect.js";
  import WebDavHelp from "./WebDavHelp.svelte";

  let { address }: { address: string } = $props();

  const has = hasJmap() ? useJmap().session.primaryAccounts : {};
  const servers = loaded(() => (has[MAIL] ? mailServers() : Promise.resolve([])));
</script>

<div class="connect">
  {#if (servers.value ?? []).length > 0}
    <h3>{t("Mail (IMAP, SMTP)")}</h3>
    <table class="settings">
      <tbody>
        {#each servers.value ?? [] as server, index (index)}
          <tr>
            <td>{server.protocol}</td>
            <td><code>{server.host}</code></td>
            <td>{t("Port {port}", { port: server.port })}</td>
            <td>{server.socket}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    <p class="muted small">
      {t("User name: your address {address}. Thunderbird finds these settings by itself.", { address })}
    </p>
  {/if}
  {#if has[CALENDARS]}
    <h3>{t("Calendars and contacts (CalDAV, CardDAV)")}</h3>
    <p>
      {t("Server")}: <code>{window.location.host}</code> –
      {t("programs find the rest themselves; otherwise {url}.", { url: `${window.location.origin}/dav/` })}
    </p>
  {/if}
  {#if has[FILENODE]}
    <h3>{t("Files (WebDAV)")}</h3>
    <WebDavHelp {address} />
  {/if}
</div>
