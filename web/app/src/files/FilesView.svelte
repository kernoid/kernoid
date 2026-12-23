<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Files: the stores the user reaches on the side – their own, the tenant's drives, what others share –, one directory
     at a time with the way up; uploading with progress (also by dropping), new folders, renaming, the trash, sharing
     folders, links for people without an account, copying and moving to another store, earlier versions of files,
     files shown in place, how to connect a file manager (WebDAV). What the user may do follows the rights kernoid
     reports. -->
<script lang="ts">
  import {
    Building2,
    Cable,
    Copy,
    Folder,
    FolderLock,
    FolderPlus,
    FolderSync,
    Lock,
    HardDrive,
    History,
    Link,
    Pencil,
    Search,
    Share2,
    Trash2,
    Upload,
    UsersRound,
  } from "../ui/icons.js";
  import Icon from "../ui/Icon.svelte";

  import FileIcon from "../ui/FileIcon.svelte";
  import WebDavHelp from "../account/WebDavHelp.svelte";
  import { changed, resource, touch, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { locale, t } from "../i18n.js";
  import { modal } from "../ui/modal.js";
  import { sure } from "../ui/sure.svelte.js";
  import { ask } from "../ui/ask.svelte.js";
  import CopyDialog from "./CopyDialog.svelte";
  import LinkDialog from "./LinkDialog.svelte";
  import {
    type FileNode,
    LEVELS,
    NO_RIGHTS,
    type Rights,
    type Store,
    children,
    deletesForGood,
    destroy,
    downloadPath,
    formatSize,
    isDirectory,
    linksAvailable,
    path,
    rename,
    search,
    sortNodes,
    stores,
    toTrash,
    trash,
  } from "./model.js";
  import ShareDialog from "./ShareDialog.svelte";
  import { current, e2e, refresh as refreshE2e } from "../e2e/e2e.svelte.js";
  import Unlock from "../e2e/Unlock.svelte";
  import { toast } from "../ui/toasts.svelte.js";
  import { drop, newDirectoryIn, uploadAll } from "./into.js";
  import { inVault, renameIn, saveFrom } from "./vault.js";
  import * as spaces from "./spaces.js";
  import SpaceVault from "./SpaceVault.svelte";
  import VersionsDialog from "./VersionsDialog.svelte";
  import Viewer from "./Viewer.svelte";

  interface Upload {
    name: string;
    sent: number;
    total: number;
  }

  /** `#/files/<account>/<directory>`: the store and directory the URL names. */
  function location(): { account: string | null; directory: string | null } {
    const [, account, directory] = window.location.hash.replace(/^#\/?/, "").split("/");
    return {
      account: account ? decodeURIComponent(account) : null,
      directory: directory ? decodeURIComponent(directory) : null,
    };
  }

  function open(account: string, directory: string | null): void {
    spaceVault = undefined;
    window.location.hash = `#/files/${encodeURIComponent(account)}${directory ? `/${encodeURIComponent(directory)}` : ""}`;
  }

  const jmap = useJmap();
  let place = $state(location());
  $effect(() => {
    const onHash = () => (place = location());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  });

  const all = stores(jmap);
  const store = $derived<Store | undefined>(all.find((entry) => entry.id === place.account) ?? all[0]);
  const account = $derived(store?.id ?? "");
  const directory = $derived(place.account === account ? place.directory : null);

  // A search lists what matches anywhere in the store instead of one directory.
  let query = $state("");
  let typed = $state("");
  const list = resource(
    () => ({ account, id: directory, text: query.trim(), version: changed("FileNode") }),
    ({ account: store, id, text }) => (text ? search(jmap, store, text) : children(jmap, store, id)),
  );
  const trail = resource(
    () => ({ account, id: directory, version: changed("FileNode") }),
    ({ account: store, id }) => path(jmap, store, id),
  );
  const bin = resource(
    () => ({ account, version: changed("FileNode") }),
    ({ account: store }) => trash(jmap, store),
  );
  let busy = $state(false);
  let uploads = $state<Upload[]>([]);
  let error = $state<unknown>();
  let dragging = $state(false);
  let sharing = $state<FileNode>();
  let linking = $state<FileNode>();
  let history = $state<FileNode>();
  let copying = $state<FileNode>();
  let viewing = $state<FileNode>();
  let connecting = $state(false);
  /** A vault on a space opened (KPR 0006, 10): shown by SpaceVault instead of the list. */
  let spaceVault = $state<FileNode>();
  let vaultView = $state<SpaceVault>();
  // Another store or directory: the vault is left.
  $effect(() => {
    void [account, directory];
    spaceVault = undefined;
  });
  /** The names of vaults on spaces this page has opened, by their directory's id – the store knows only ids. */
  let spaceNames = $state<Record<string, string>>({});
  let note = $state<string>();

  // The names of vaults on spaces in the list, once the key is unlocked.
  $effect(() => {
    const nodes = list.value ?? [];
    if (!e2e.unlocked) return;
    for (const node of nodes) {
      if (!node["kernoid:space"] || spaceNames[node.id]) continue;
      void spaces
        .enter(jmap, account, node)
        .then((entered) => (entered ? spaces.name(jmap, node) : undefined))
        .then((name) => name && (spaceNames = { ...spaceNames, [node.id]: name }))
        .catch(() => undefined);
    }
  });

  /** The rights here: the directory's, or at the top whether the user may add there. */
  const here = $derived.by((): Rights => {
    const current = trail.value?.at(-1);
    if (current?.myRights) return current.myRights;
    if (directory) return NO_RIGHTS;
    return { ...NO_RIGHTS, mayRead: true, mayAddChildren: store?.mayCreateTopLevel ?? false };
  });

  /** The rights on a node: a directory's own, a file's those of where it lies – at the top all of them in one's own
   * store, else what adding there says. */
  function rightsOf(node: FileNode): Rights {
    if (node.myRights) return node.myRights;
    if (directory) return here;
    if (store?.kind === "own") return LEVELS.full;
    return store?.mayCreateTopLevel ? LEVELS.edit : LEVELS.read;
  }

  // Whether the account's key is unlocked here: vaults need it.
  void refreshE2e(jmap).catch(() => undefined);
  /** The vault the directory shown lies in, if any. */
  const vaultHere = $derived(trail.value?.at(-1)?.["kernoid:vault"] ?? null);

  const inTrash = $derived.by(() => {
    const id = bin.value?.id;
    // Of somebody else's store only a trash that shows, with what one deleted, has its role.
    return (trail.value ?? []).some((node) => node.role === "trash" || node.id === id);
  });

  async function run(work: () => Promise<void>): Promise<void> {
    busy = true;
    error = undefined;
    try {
      await work();
    } catch (failure) {
      error = failure;
    } finally {
      // Some of it may have been done although it failed.
      touch("FileNode");
      busy = false;
      uploads = [];
    }
  }

  function upload(chosen: File[]): void {
    if (chosen.length === 0 || !here.mayAddChildren) return;
    // Where it was dropped, whatever the page shows by the time it is there.
    const target = { account, directory };
    uploads = chosen.map((file) => ({ name: file.name, sent: 0, total: file.size }));
    void run(() =>
      uploadAll(jmap, target, chosen, (index, sent, total) => {
        const entry = uploads[index];
        if (entry) uploads[index] = { ...entry, sent, total };
      }),
    );
  }

  async function newDirectory(): Promise<void> {
    const target = { account, directory };
    const name = await ask(t("Name of the new folder"));
    if (name?.trim()) void run(() => newDirectoryIn(jmap, target, name.trim()));
  }

  async function newVault(): Promise<void> {
    const target = { account, directory };
    const name = await ask(t("Name of the new vault"));
    if (!name?.trim()) return;
    // Every new vault is a space (KPR 0006, 10).
    void run(async () => void (await spaces.create(jmap, target.account, target.directory, name.trim())));
  }

  async function moveOnto(node: FileNode): Promise<void> {
    const at = account;
    const question = t("Copy this vault into a new one beside it, kept end to end with post-quantum keys? The old vault stays until you remove it.");
    if (!(await sure(question, t("Copy into a new vault"), { danger: false }))) return;
    void run(async () => {
      await spaces.moveVault(jmap, at, node);
      note = t("Copied into a new vault. Check it, then remove the old one.");
    });
  }

  async function renameNode(node: FileNode): Promise<void> {
    const at = account;
    if (node["kernoid:space"]) {
      const name = await ask(t("Rename the vault"), label(node));
      if (!name?.trim()) return;
      void run(async () => {
        await spaces.renameVault(jmap, at, node, name.trim());
        spaceNames = { ...spaceNames, [node.id]: name.trim() };
      });
      return;
    }
    const name = await ask(t("New name"), node.name);
    if (!name?.trim() || name.trim() === node.name) return;
    if (inVault(node)) void run(() => renameIn(jmap, at, node, name.trim()));
    else void run(() => rename(jmap, at, node, name.trim()));
  }

  async function remove(node: FileNode): Promise<void> {
    const at = account;
    const from = store;
    const target = bin.value;
    if (!from || forGood(node)) {
      if (await sure(t("Delete this for good?"), t("Delete for good"))) void run(() => destroy(jmap, at, node));
    } else {
      void run(async () => {
        await toTrash(jmap, from, node, target);
        // That trash may be out of this account's sight: who has it can bring the file back.
        if (from.kind !== "own") toast(t("{name} is in the trash of {store}.", { name: label(node), store: storeName(from) }));
      });
    }
  }

  const forGood = (node: FileNode) => deletesForGood(node, store, inTrash, bin.value);

  const label = (node: FileNode) =>
    node.role === "trash" ? t("Trash") : node["kernoid:space"] ? (spaceNames[node.id] ?? t("Vault")) : node.name;
  const storeName = (entry: Store) => (entry.kind === "own" ? t("My files") : entry.name);
  const when = (iso: string) => new Date(iso).toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" });
</script>

<main class="two files-shell">
  <nav class="side" aria-label={t("Files")}>
    <ul class="boxes">
      {#each all as entry (entry.id)}
        {@const glyph = entry.kind === "own" ? HardDrive : entry.kind === "drive" ? Building2 : UsersRound}
        <li>
          <button type="button" class:active={entry.id === account} onclick={() => open(entry.id, null)}>
            <Icon icon={glyph} size={18} />
            <span class="label">
              {storeName(entry)}
              {#if entry.kind !== "own"}
                <small class="muted">{entry.kind === "drive" ? t("Drive") : t("Shared")}</small>
              {/if}
            </span>
          </button>
        </li>
      {/each}
    </ul>
  </nav>
  <div
    class="files"
    class:dropping={dragging}
    role="region"
    aria-label={t("Files")}
    ondragover={(event) => {
      event.preventDefault();
      if (spaceVault || here.mayAddChildren) dragging = true;
    }}
    ondragleave={() => (dragging = false)}
    ondrop={(event) => {
      event.preventDefault();
      dragging = false;
      const refused = drop(
        Array.from(event.dataTransfer?.files ?? []),
        // Shown but not made yet: it does not take them, and nothing else does.
        spaceVault && (vaultView?.taking() ?? { entered: undefined, reader: false, trash: false, busy: false, upload: () => undefined }),
        { mayAdd: here.mayAddChildren, upload },
      );
      if (refused) toast(refused, { kind: "error" });
    }}
  >
    {#if spaceVault}
      <SpaceVault
        bind:this={vaultView}
        {account}
        vault={spaceVault}
        onclose={() => {
          spaceVault = undefined;
          touch("FileNode");
        }}
      />
    {:else}
    <div class="toolbar">
      <nav class="trail" aria-label={t("Folders")}>
        <button type="button" class="quiet" onclick={() => open(account, null)}>
          {store ? storeName(store) : t("Files")}
        </button>
        {#each trail.value ?? [] as node (node.id)}
          <span class="muted">/</span>
          <button type="button" class="quiet" onclick={() => open(account, node.id)}>{label(node)}</button>
        {/each}
      </nav>
      <div class="tools">
        <form
          role="search"
          onsubmit={(event) => {
            event.preventDefault();
            query = typed;
          }}
        >
          <Icon icon={Search} size={16} />
          <input
            type="search"
            placeholder={t("Search names and contents")}
            aria-label={t("Search")}
            bind:value={typed}
            oninput={() => typed === "" && (query = "")}
          />
        </form>
        <button
          type="button"
          class="icon quiet"
          aria-label={t("Connect a file manager")}
          data-tip={t("Connect a file manager")}
          onclick={() => (connecting = true)}
        >
          <Icon icon={Cable} size={18} />
        </button>
        {#if !inTrash && here.mayAddChildren}
          <button type="button" disabled={busy} onclick={() => void newDirectory()}><Icon icon={FolderPlus} size={17} />{t("New folder")}</button>
          {#if !vaultHere && e2e.available && spaces.available(jmap) && e2e.settings?.policy.vaults !== "forbidden"}
            <button
              type="button"
              disabled={busy || !e2e.unlocked}
              data-tip={e2e.unlocked ? t("Only those it is shared with can read what is in it") : t("Unlock your key on the account page first")}
              onclick={() => void newVault()}><Icon icon={FolderLock} size={17} />{t("New vault")}</button
            >
          {/if}
          <label class="button primary" class:disabled={busy}>
            <Icon icon={Upload} size={17} />{t("Upload")}
            <input type="file" multiple hidden disabled={busy} onchange={(event) => upload(Array.from(event.currentTarget.files ?? []))} />
          </label>
        {/if}
      </div>
    </div>
    <Failure error={error ?? list.error ?? trail.error} />
    {#if note}<p class="pad small">{note}</p>{/if}
    {#if e2e.available && current() && !e2e.unlocked}
      <div class="pad">
        <p class="muted small">{t("Vaults open – and new ones can be made – once your key is unlocked on this page.")}</p>
        <Unlock onunlock={() => touch("FileNode")} />
      </div>
    {/if}
    {#each uploads as entry, index (index)}
      <div class="progress">
        <span class="small">{entry.name}</span>
        <progress max={entry.total || 1} value={entry.sent}></progress>
        <span class="muted small">{formatSize(entry.sent, locale)} / {formatSize(entry.total, locale)}</span>
      </div>
    {/each}
    {#if list.value?.length === 0 && !list.loading}
      <p class="muted pad">
        {inTrash ? t("The trash is empty") : here.mayAddChildren ? t("No files yet – drop some here") : t("Nothing here")}
      </p>
    {/if}
    <table class="nodes">
      <tbody>
        {#each sortNodes(list.value ?? [], locale) as node (node.id)}
          {@const rights = rightsOf(node)}
          <tr>
            <td class="name">
              {#if isDirectory(node)}
                <button
                  type="button"
                  class="quiet folder"
                  onclick={() => {
                    query = "";
                    typed = "";
                    if (node["kernoid:space"]) spaceVault = node;
                    else open(account, node.id);
                  }}
                >
                  {#if node.role === "trash"}<Icon icon={Trash2} size={18} />{:else if inVault(node)}<Icon icon={FolderLock} size={18} />{:else}<Icon icon={Folder} size={18} />{/if}
                  {node.locked ? t("Encrypted folder") : label(node)}
                </button>
                {#if Object.keys(node.shareWith ?? {}).length > 0}
                  <span class="muted small"> · {t("Shared")}</span>
                {/if}
              {:else if node.blobId && inVault(node)}
                <button
                  type="button"
                  class="quiet file"
                  disabled={node.locked}
                  data-tip={t("Decrypted here and saved")}
                  onclick={() => void run(() => saveFrom(jmap, account, node, downloadPath(jmap, account, node.blobId ?? "", "encrypted", "application/octet-stream")))}
                >
                  <Icon icon={Lock} size={15} /><FileIcon name={node.name} type={node.mediaType} />{node.locked ? t("Encrypted file") : node.name}
                </button>
              {:else if node.blobId}
                <button type="button" class="quiet file" onclick={() => (viewing = node)}>
                  <FileIcon name={node.name} type={node.mediaType} />{node.name}
                </button>
              {:else}
                <span class="file"><FileIcon name={node.name} type={node.mediaType} />{node.name}</span>
              {/if}
            </td>
            <td class="muted small">{node.size == null || inVault(node) ? "" : formatSize(node.size, locale)}</td>
            <td class="muted small">{node.modified ? when(node.modified) : ""}</td>
            <td class="end">
              {#if !node.role}
                {#if node["kernoid:vaultKey"] && !node.locked && e2e.unlocked && spaces.available(jmap)}
                  <button type="button" class="quiet icon small" disabled={busy} aria-label={t("Move onto a space")} data-tip={t("Move onto a space")} onclick={() => moveOnto(node)}><Icon icon={FolderSync} size={17} /></button>
                {/if}
                {#if isDirectory(node) && rights.mayShare && (!inVault(node) || node["kernoid:vaultKey"] || node["kernoid:space"])}
                  <button type="button" class="quiet icon small" disabled={busy || node.locked} aria-label={t("Share")} data-tip={t("Share")} onclick={() => (sharing = node)}><Icon icon={Share2} size={17} /></button>
                {/if}
                <!-- Links, versions and copies of what is in a vault are not offered yet (KPR 0006, OPEN). -->
                {#if rights.mayShare && linksAvailable(jmap) && !inVault(node)}
                  <button type="button" class="quiet icon small" disabled={busy} aria-label={t("Link")} data-tip={t("Link")} onclick={() => (linking = node)}><Icon icon={Link} size={17} /></button>
                {/if}
                {#if !isDirectory(node) && rights.mayRead && !inVault(node)}
                  <button type="button" class="quiet icon small" disabled={busy} aria-label={t("Versions")} data-tip={t("Versions")} onclick={() => (history = node)}><Icon icon={History} size={17} /></button>
                {/if}
                {#if rights.mayRead && !inVault(node)}
                  <button type="button" class="quiet icon small" disabled={busy} aria-label={t("Copy or move")} data-tip={t("Copy or move")} onclick={() => (copying = node)}>
                    <Icon icon={Copy} size={17} />
                  </button>
                {/if}
                {#if rights.mayRename && !node.locked && (!node["kernoid:space"] || e2e.unlocked)}
                  <button type="button" class="quiet icon small" disabled={busy} aria-label={t("Rename")} data-tip={t("Rename")} onclick={() => void renameNode(node)}><Icon icon={Pencil} size={17} /></button>
                {/if}
                {#if rights.mayDelete}
                  <button
                    type="button"
                    class="quiet icon small danger"
                    disabled={busy}
                    aria-label={forGood(node) ? t("Delete for good") : t("Delete")}
                    data-tip={forGood(node) ? t("Delete for good") : t("Delete")}
                    onclick={() => remove(node)}
                  >
                    <Icon icon={Trash2} size={17} />
                  </button>
                {/if}
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
    {/if}
  </div>
  {#if sharing}
    <ShareDialog
      {account}
      node={sharing}
      onclose={(saved) => {
        sharing = undefined;
        if (saved) touch("FileNode");
      }}
    />
  {/if}
  {#if copying}
    <CopyDialog
      {account}
      node={copying}
      mayMove={rightsOf(copying).mayDelete}
      onclose={(done) => {
        copying = undefined;
        if (done) touch("FileNode");
      }}
    />
  {/if}
  {#if linking}
    <LinkDialog {account} node={linking} onclose={() => (linking = undefined)} />
  {/if}
  {#if viewing}
    {@const url = downloadPath(jmap, account, viewing.blobId ?? "", viewing.name, viewing.mediaType)}
    <Viewer
      name={viewing.name}
      type={viewing.mediaType}
      size={viewing.size ?? null}
      {url}
      inline={`${url}&inline=1`}
      onclose={() => (viewing = undefined)}
    />
  {/if}
  {#if connecting}
    <div {@attach modal(() => (connecting = false))} class="overlay" role="dialog" aria-modal="true" aria-label={t("Connect a file manager")}>
      <div class="dialog">
        <h2>{t("Connect a file manager")}</h2>
        <p class="muted">{t("Your files also appear in Finder, Explorer or the file manager of your phone (WebDAV).")}</p>
        <WebDavHelp address={jmap.session.username} />
        <div class="actions end">
          <a class="button" href="#/account">{t("Make an app password")}</a>
          <button type="button" class="primary" onclick={() => (connecting = false)}>{t("Close")}</button>
        </div>
      </div>
    </div>
  {/if}
  {#if history}
    <VersionsDialog
      {account}
      node={history}
      mayRestore={rightsOf(history).mayModifyContent}
      onclose={(restored) => {
        history = undefined;
        if (restored) touch("FileNode");
      }}
    />
  {/if}
</main>
