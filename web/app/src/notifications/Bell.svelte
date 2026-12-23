<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The bell in the bar: how many notices are unread, and the inbox behind it – read, opened, deleted there. Escape or a
     click elsewhere closes it. -->
<script lang="ts">
  import { changed, resource, touch, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { locale, t } from "../i18n.js";
  import { Bell, Mail, MailOpen, Settings, Trash2 } from "../ui/icons.js";
  import Icon from "../ui/Icon.svelte";
  import { type Notice, type Target, badge, markRead, notices, remove, targetOf, targetOfLink, unread } from "./model.js";

  const PAGE = 30;

  const jmap = useJmap();
  let open = $state(false);
  let limit = $state(PAGE);
  let root = $state<HTMLElement>();
  let bell = $state<HTMLButtonElement>();
  let error = $state<unknown>();

  const waiting = resource(() => changed("Notification") + 1, () => unread(jmap));
  const list = resource(
    () => (open ? { limit, version: changed("Notification") } : undefined),
    ({ limit: most }) => notices(jmap, most),
  );
  const count = $derived(waiting.value?.length ?? 0);
  const label = $derived(count > 0 ? t("Notifications, {count} unread", { count: badge(count) }) : t("Notifications"));

  async function run(action: () => Promise<void>): Promise<void> {
    error = undefined;
    try {
      await action();
    } catch (failure) {
      error = failure;
    }
    touch("Notification");
  }

  function follow(notice: Notice, target: Target | undefined): void {
    if (!notice.isRead) void run(() => markRead(jmap, [notice.id], true));
    if (!target) return;
    if (target.outside) {
      window.open(target.href, "_blank", "noopener,noreferrer");
      return;
    }
    open = false;
    window.location.hash = target.href;
  }

  const when = (date: string): string => {
    const at = new Date(date);
    return at.toDateString() === new Date().toDateString()
      ? at.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" })
      : at.toLocaleDateString(locale, { day: "numeric", month: "short" });
  };
</script>

<svelte:window
  onpointerdown={(event) => open && root && !root.contains(event.target as Node) && (open = false)}
  onkeydown={(event) => {
    if (event.key !== "Escape" || !open) return;
    open = false;
    bell?.focus();
  }}
/>

<div class="bell" bind:this={root}>
  <button
    type="button"
    class="icon quiet"
    bind:this={bell}
    aria-haspopup="dialog"
    aria-expanded={open}
    aria-label={label}
    data-tip={open ? undefined : label}
    onclick={() => {
      open = !open;
      limit = PAGE;
    }}
  >
    <Icon icon={Bell} size={19} />
    {#if count > 0}<span class="number" aria-hidden="true">{badge(count)}</span>{/if}
  </button>
  {#if open}
    <div class="inbox" role="dialog" aria-label={t("Notifications")}>
      <div class="head">
        <strong class="grow">{t("Notifications")}</strong>
        <button type="button" class="quiet small" disabled={count === 0} onclick={() => void run(() => markRead(jmap, (waiting.value ?? []).map((notice) => notice.id), true))}>
          {t("Mark all read")}
        </button>
        <a class="button icon" href="#/account/notifications" aria-label={t("Settings")} data-tip={t("Settings")} onclick={() => (open = false)}><Icon icon={Settings} size={17} /></a>
      </div>
      <Failure error={error ?? list.error} />
      {#if !list.value && !list.error}
        <p class="muted pad">{t("Loading")}</p>
      {:else if list.value?.list.length === 0}
        <p class="muted pad">{t("No notifications.")}</p>
      {/if}
      <ul>
        {#each list.value?.list ?? [] as notice (notice.id)}
          {@const target = targetOf(notice, window.location.origin)}
          <li class:unread={!notice.isRead}>
            <button type="button" class="quiet what" onclick={() => follow(notice, target)}>
              <span class="title">
                {#if !notice.isRead}<span class="dot" role="img" aria-label={t("Unread")}></span>{/if}
                {notice.title}
              </span>
              {#if notice.text}<span class="text muted small">{notice.text}</span>{/if}
              <time class="muted small" datetime={notice.created}>{when(notice.created)}</time>
            </button>
            <span class="small-icons">
              <button
                type="button"
                class="icon quiet"
                aria-label={notice.isRead ? t("Mark unread") : t("Mark read")}
                data-tip={notice.isRead ? t("Mark unread") : t("Mark read")}
                onclick={() => void run(() => markRead(jmap, [notice.id], !notice.isRead))}
              >
                <Icon icon={notice.isRead ? Mail : MailOpen} size={16} />
              </button>
              <button type="button" class="icon quiet" aria-label={t("Delete")} data-tip={t("Delete")} onclick={() => void run(() => remove(jmap, notice.id))}>
                <Icon icon={Trash2} size={16} />
              </button>
            </span>
            {#if notice.actions.length > 0}
              <span class="more">
                {#each notice.actions as action, index (index)}
                  {@const to = targetOfLink(action.link, window.location.origin)}
                  {#if to}<button type="button" class="small" onclick={() => follow(notice, to)}>{action.label}</button>{/if}
                {/each}
              </span>
            {/if}
          </li>
        {/each}
      </ul>
      {#if list.value?.more}
        <button type="button" class="quiet wide" onclick={() => (limit += PAGE)}>{t("Load older")}</button>
      {/if}
    </div>
  {/if}
</div>

<style>
  .bell {
    position: relative;
  }
  .bell > button {
    position: relative;
  }
  .number {
    position: absolute;
    top: 0;
    right: -2px;
    min-width: 17px;
    padding: 0 4px;
    border-radius: 999px;
    background: var(--accent);
    color: var(--accent-text);
    font-size: 0.7rem;
    font-weight: 650;
    line-height: 17px;
  }
  .inbox {
    position: absolute;
    right: 0;
    top: calc(100% + 8px);
    z-index: 20;
    width: 400px;
    max-height: min(620px, calc(100vh - 80px));
    overflow: auto;
    background: var(--surface);
    border: 1px solid var(--line);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
  }
  .head {
    position: sticky;
    top: 0;
    z-index: 1;
    display: flex;
    flex-wrap: nowrap;
    align-items: center;
    gap: 6px;
    padding: 8px 8px 8px 14px;
    background: var(--surface);
    border-bottom: 1px solid var(--line);
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  li {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: start;
    border-bottom: 1px solid var(--line);
  }
  .small-icons {
    display: inline-flex;
    padding: 6px 4px;
  }
  .what {
    display: grid;
    justify-content: stretch;
    gap: 2px;
    padding: 9px 4px 9px 14px;
    border-radius: 0;
    text-align: left;
    white-space: normal;
    font-weight: 450;
  }
  .title,
  .text {
    overflow-wrap: anywhere;
  }
  .text {
    white-space: pre-line;
  }
  .unread .title {
    font-weight: 660;
  }
  .dot {
    display: inline-block;
    width: 7px;
    height: 7px;
    margin: 0 5px 1px 0;
    border-radius: 50%;
    background: var(--accent);
    vertical-align: middle;
  }
  .more {
    grid-column: 1 / -1;
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    padding: 0 14px 10px;
  }
  @media (max-width: 760px) {
    .inbox {
      position: fixed;
      left: 8px;
      right: 8px;
      top: 58px;
      width: auto;
      max-height: calc(100vh - 140px);
    }
  }
</style>
