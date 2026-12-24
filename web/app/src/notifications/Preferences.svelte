<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- How one hears of each kind of notice besides the inbox (KPR 0019, 1.3): as the organisation sets it, or as chosen
     here – pushed to devices, by email, at once or collected. -->
<script lang="ts">
  import { client } from "../account/account.js";
  import { loaded } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { locale, t } from "../i18n.js";
  import { type Cadence, type Kind, type Preferences, type Setting, kindName, withChannel, withDelivery } from "./model.js";

  const PATH = "/v1/account/notification-preferences";
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const cadences: [Cadence["every"], string][] = [
    ["now", "At once"],
    ["hourly", "Hourly, in one email"],
    ["daily", "Daily at 8:00, in one email"],
    ["weekly", "Mondays at 8:00, in one email"],
  ];

  const known = loaded(() => client.http.request<Preferences>("GET", PATH));
  let error = $state<unknown>();
  let busy = $state(false);

  const settingOf = (kind: Kind): Setting | undefined =>
    known.value?.preferences.find((entry) => entry.program === kind.program && entry.kind === kind.spec.name)?.setting ?? undefined;

  async function set(kind: Kind, setting: Setting | null): Promise<void> {
    busy = true;
    error = undefined;
    try {
      await client.http.request("PUT", PATH, { program: kind.program, kind: kind.spec.name, setting });
    } catch (failure) {
      error = failure;
    }
    await known.refetch();
    busy = false;
  }
</script>

<h3>{t("By kind")}</h3>
<p class="muted small">{t("Every notice is in the inbox behind the bell. Here you choose how else you hear of it.")}</p>
<Failure error={error ?? known.error} />
<ul class="kinds">
  {#each known.value?.kinds ?? [] as kind (`${kind.program}/${kind.spec.name}`)}
    {@const setting = settingOf(kind)}
    {@const name = kindName(kind, locale.slice(0, 2))}
    {@const channels = setting?.channels ?? kind.spec.channels}
    <li>
      <fieldset disabled={busy}>
        <legend>{name}</legend>
        <select aria-label={name} value={setting ? "own" : ""} onchange={(event) => void set(kind, event.currentTarget.value ? withChannel({}, kind) : null)}>
          <option value="">{t("As your organisation sets it")}</option>
          <option value="own">{t("My own choice")}</option>
        </select>
        {#if setting}
          <label class="inline">
            <input
              type="checkbox"
              checked={channels.includes("push") || kind.required.includes("push")}
              disabled={kind.required.includes("push")}
              onchange={(event) => void set(kind, withChannel(setting, kind, "push", event.currentTarget.checked))}
            />
            <span>{t("On my devices")}</span>
          </label>
          <label class="inline">
            <input
              type="checkbox"
              checked={kind.spec.security || channels.includes("mail") || kind.required.includes("mail")}
              disabled={kind.spec.security || kind.required.includes("mail")}
              onchange={(event) => void set(kind, withChannel(setting, kind, "mail", event.currentTarget.checked))}
            />
            <span>{t("By email")}</span>
          </label>
          {#if channels.includes("mail") && !kind.spec.security}
            <select
              aria-label={t("When emails come")}
              value={(setting.delivery ?? kind.spec.delivery).every}
              onchange={(event) => void set(kind, withDelivery(setting, event.currentTarget.value as Cadence["every"], zone))}
            >
              {#each cadences as [every, text] (every)}
                <option value={every}>{t(text)}</option>
              {/each}
            </select>
          {/if}
        {/if}
        {#if kind.required.length > 0}<small class="muted">{t("Your organisation requires it: what it chose stays on.")}</small>{/if}
        {#if kind.spec.security}<small class="muted">{t("It concerns your security: the email always comes.")}</small>{/if}
      </fieldset>
    </li>
  {/each}
</ul>

<style>
  .kinds {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  fieldset {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 14px;
    margin: 0;
    padding: 10px 0;
    border: 0;
    border-bottom: 1px solid var(--line);
  }
  legend {
    float: left;
    width: 100%;
    padding: 0;
    font-weight: 560;
  }
</style>
