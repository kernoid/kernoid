<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- What is attached to an event or a task: shown and downloaded as the attachments of mail are, added by choosing or
     dropping files, removed again. It is kept with the object once that is saved. -->
<script lang="ts">
  import { useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { formatSize } from "../files/model.js";
  import Viewer from "../files/Viewer.svelte";
  import { locale, t } from "../i18n.js";
  import { openAway, targetOf } from "../leave/leave.js";
  import { type Links, MOST, attached, followable, homeOf, largest, nameOf, showable, upload, withFile } from "./attachments.js";
  import FileIcon from "./FileIcon.svelte";
  import Icon from "./Icon.svelte";
  import { Download, Paperclip, X } from "./icons.js";

  let {
    links = $bindable(),
    accountId,
    from = accountId,
    canEdit,
    sealed = false,
    invites = false,
    uploading = $bindable(0),
  }: {
    links: Links;
    /** Where the object will be. */
    accountId: string;
    /** Where it is. */
    from?: string;
    canEdit: boolean;
    /** Of an encrypted calendar or list, which takes none. */
    sealed?: boolean;
    /** People are invited, who may be elsewhere. */
    invites?: boolean;
    /** How many files are on their way. */
    uploading?: number;
  } = $props();

  const jmap = useJmap();
  const limit = largest(jmap);
  interface Upload {
    key: number;
    name: string;
    type: string;
    sent: number;
    total: number;
  }
  let uploads = $state<Upload[]>([]);
  let next = 0;
  let error = $state<unknown>();
  let dropping = $state(false);
  let viewing = $state<{ name: string; type: string; size: number | null; url: string }>();
  const entries = $derived(Object.entries(links));
  const mayAdd = $derived(canEdit && !sealed);
  const full = $derived(attached(links) + uploads.length >= MOST);

  async function add(files: FileList | File[] | null): Promise<void> {
    const chosen = [...(files ?? [])];
    if (chosen.length === 0) return;
    error = undefined;
    if (attached(links) + uploads.length + chosen.length > MOST) {
      error = new Error(t("At most {count} files can be attached.", { count: MOST }));
      return;
    }
    const waiting = chosen.map((file) => ({ key: next++, file }));
    uploads.push(...waiting.map(({ key, file }) => ({ key, name: file.name, type: file.type, sent: 0, total: file.size })));
    uploading += waiting.length;
    // One after the other: the server takes only a few at once.
    for (const { key, file } of waiting) {
      try {
        const blobId = await upload(jmap, accountId, file, limit, (sent, total) => {
          const one = uploads.find((entry) => entry.key === key);
          if (one) Object.assign(one, { sent, total });
        });
        links = withFile(links, blobId, file);
      } catch (failure) {
        error = failure;
      } finally {
        uploads = uploads.filter((entry) => entry.key !== key);
        uploading--;
      }
    }
  }

  const url = (blobId: string, name: string, type: string): string => jmap.downloadPath(homeOf(blobId, from), blobId, name, type);
</script>

<!-- Dropping is for the mouse; the button does the same. -->
<!-- svelte-ignore a11y_no_static_element_interactions -->
<div
  class="field attach"
  class:dropping
  ondragover={(event) => {
    if (!mayAdd || !event.dataTransfer?.types.includes("Files")) return;
    event.preventDefault();
    dropping = true;
  }}
  ondragleave={() => (dropping = false)}
  ondrop={(event) => {
    if (!mayAdd || !event.dataTransfer?.files.length) return;
    event.preventDefault();
    dropping = false;
    void add(event.dataTransfer.files);
  }}
>
  {#if canEdit || entries.length > 0}<span>{t("Attachments")}</span>{/if}
  {#if entries.length > 0 || uploads.length > 0}
    <ul class="attachments">
      {#each entries as [id, link] (id)}
        {@const name = nameOf(link)}
        {@const type = link.contentType ?? "application/octet-stream"}
        {@const target = link.blobId ? url(link.blobId, name, type) : undefined}
        {@const away = followable(link)}
        <li class="attachment">
          {#if target}
            {@const viewable = showable(name, type)}
            <button
              type="button"
              class="quiet"
              data-tip={viewable ? t("Show") : t("Download")}
              onclick={() => {
                if (viewable) viewing = { name, type, size: link.size ?? null, url: target };
                else window.location.assign(target);
              }}
            >
              <FileIcon {name} {type} size={22} />
              <span class="text">
                <span class="name">{name}</span>
                {#if link.size !== undefined}<span class="muted small">{formatSize(link.size, locale)}</span>{/if}
              </span>
            </button>
            <a class="button icon quiet small" href={target} download={name} aria-label={`${t("Download")}: ${name}`} data-tip={t("Download")}>
              <Icon icon={Download} size={16} />
            </a>
          {:else if away && targetOf(away)}
            <!-- A button, not a link: the address may be someone else's (leave.ts). -->
            <button type="button" class="link away" title={away} onclick={() => openAway(away)}>{name}</button>
          {:else if away}
            <a class="away" href={away} target="_blank" rel="noopener noreferrer">{name}</a>
          {:else}
            <span class="away">{name}</span>
          {/if}
          {#if canEdit}
            <button
              type="button"
              class="icon quiet small"
              aria-label={`${t("Remove")}: ${name}`}
              data-tip={t("Remove")}
              onclick={() => (links = Object.fromEntries(entries.filter(([other]) => other !== id)))}
            >
              <Icon icon={X} size={15} />
            </button>
          {/if}
        </li>
      {/each}
      {#each uploads as one (one.key)}
        <li class="attachment sending">
          <FileIcon name={one.name} type={one.type} size={22} />
          <span class="text">
            <span class="name">{one.name}</span>
            <progress max={one.total || 1} value={one.sent} aria-label={`${t("Uploading")}: ${one.name}`}></progress>
          </span>
        </li>
      {/each}
    </ul>
  {/if}
  {#if sealed && canEdit}
    {#if attached(links) > 0}<p class="error">{t("The files do not go along into what is encrypted.")}</p>{/if}
    <p class="muted small">{t("Nothing can be attached to what is encrypted: {product} keeps files with what it can read.")}</p>
  {:else if mayAdd}
    <div class="row">
      <label class="button" class:disabled={full}>
        <Icon icon={Paperclip} size={16} />{t("Attach files")}
        <input
          type="file"
          multiple
          class="unseen"
          disabled={full}
          onchange={(event) => {
            const { currentTarget: input } = event;
            void add(input.files).finally(() => (input.value = ""));
          }}
        />
      </label>
      <span class="muted small">
        {limit === undefined
          ? t("Up to {count} files. You can drop them here.", { count: MOST })
          : t("Up to {count} files, each up to {size}. You can drop them here.", { count: MOST, size: formatSize(limit, locale) })}
      </span>
    </div>
    {#if invites && attached(links) > 0}
      <p class="muted small">{t("Who is invited elsewhere gets the files with the invitation: at most 5 MB in all.")}</p>
    {/if}
  {/if}
  <Failure {error} />
</div>
{#if viewing}
  <Viewer
    name={viewing.name}
    type={viewing.type}
    size={viewing.size}
    url={viewing.url}
    inline={`${viewing.url}${viewing.url.includes("?") ? "&" : "?"}inline=1`}
    onclose={() => (viewing = undefined)}
  />
{/if}

<style>
  .attach.dropping {
    outline: 2px dashed var(--accent);
    outline-offset: 4px;
  }
  .attach .attachments {
    margin: 4px 0 8px;
  }
  .attachment {
    max-width: 100%;
  }
  .attachment.sending {
    gap: 10px;
    padding: 6px 10px;
  }
  .attachment .away {
    overflow: hidden;
    padding: 0 10px;
    min-height: 46px;
    line-height: 46px;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  label.button {
    margin: 0;
    flex: none;
  }
  label.button.disabled {
    opacity: 0.5;
  }
  label.button:focus-within {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  /* There for the keyboard and for screen readers. */
  .unseen {
    position: absolute;
    width: 1px;
    height: 1px;
    opacity: 0;
    overflow: hidden;
  }
</style>
