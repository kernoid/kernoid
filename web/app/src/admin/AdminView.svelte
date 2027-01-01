<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Administration, as a section of the app (#/admin/<page>/<id>): the tenant's settings, domains, accounts, groups,
     team folders, roles, projects and applications, identity providers, provisioning, connected services, webhooks, digital credentials and privacy – and,
     for instance administrators, the instance, its tenants, roles, webhooks, signing keys, keys and trust of digital
     credentials and mail queue. Pages appear as the account's
     permissions allow; kernoid checks them again on every request. Instance administrators pick the tenant they
     work on. -->
<script lang="ts">
  import { services } from "../services.svelte.js";
  import {
    AppWindow,
    BadgeCheck,
    Building,
    Building2,
    Cable,
    FileKey,
    Fingerprint,
    FolderKanban,
    Globe,
    IdCard,
    KeyRound,
    Mails,
    RefreshCw,
    ScrollText,
    Send,
    Server,
    Settings as SettingsIcon,
    Shield,
    ShieldCheck,
    ShieldUser,
    Users,
    UsersRound,
    Webhook,
  } from "../ui/icons.js";
  import Icon from "../ui/Icon.svelte";

  import { resource } from "../app.svelte.js";
  import { t } from "../i18n.js";
  import { adminAccess } from "./access.js";
  import { type AccountDetails, type GroupView, type TenantSummary, admin, every, setTenant, tenant } from "./api.svelte.js";
  import { type Directory, go, provideDirectory } from "./ui.svelte.js";
  import Accounts from "./Accounts.svelte";
  import Applications from "./Applications.svelte";
  import Audit from "./Audit.svelte";
  import Domains from "./Domains.svelte";
  import Drives from "./Drives.svelte";
  import Groups from "./Groups.svelte";
  import InstanceCredentials from "./credentials/InstanceCredentials.svelte";
  import TenantCredentials from "./credentials/TenantCredentials.svelte";
  import Instance from "./Instance.svelte";
  import MailQueue from "./MailQueue.svelte";
  import Privacy from "./Privacy.svelte";
  import Projects from "./Projects.svelte";
  import Policies from "./policies/Policies.svelte";
  import Security from "./policies/Security.svelte";
  import Head from "./ui/Head.svelte";
  import Providers from "./Providers.svelte";
  import Roles from "./Roles.svelte";
  import SamlKeys from "./SamlKeys.svelte";
  import Scim from "./Scim.svelte";
  import ScimTargets from "./ScimTargets.svelte";
  import Settings from "./Settings.svelte";
  import ServiceAccounts from "./ServiceAccounts.svelte";
  import SigningKeys from "./SigningKeys.svelte";
  import Tenants from "./Tenants.svelte";
  import Webhooks from "./Webhooks.svelte";

  type Page =
    | "settings"
    | "security"
    | "domains"
    | "accounts"
    | "service-accounts"
    | "groups"
    | "drives"
    | "roles"
    | "projects"
    | "applications"
    | "providers"
    | "scim"
    | "connected-services"
    | "webhooks"
    | "credentials"
    | "privacy"
    | "audit"
    | "instance"
    | "instance-rules"
    | "tenants"
    | "instance-roles"
    | "instance-webhooks"
    | "signing-keys"
    | "instance-credentials"
    | "mail-queue";

  const TENANT_PAGES: [Page, string, string][] = [
    ["settings", "Settings", "tenant.manage"],
    ["security", "Security", "directory.read"],
    ["domains", "Domains", "domains.manage"],
    ["accounts", "Accounts", "accounts.manage"],
    ["service-accounts", "Service accounts", "accounts.manage"],
    ["groups", "Groups", "groups.manage"],
    ["drives", "Team folders", "accounts.manage"],
    ["roles", "Roles", "roles.manage"],
    ["projects", "Projects", "projects.manage"],
    ["applications", "Applications", "applications.manage"],
    ["providers", "Identity providers", "identity_providers.manage"],
    ["scim", "Provisioning (SCIM)", "provisioning.manage"],
    ["connected-services", "Connected services", "provisioning.manage"],
    ["webhooks", "Webhooks", "webhooks.manage"],
    ["credentials", "Digital credentials", "directory.read"],
    ["privacy", "Privacy", "privacy.manage"],
    ["audit", "Audit log", "directory.read"],
  ];
  const INSTANCE_PAGES: [Page, string][] = [
    ["instance", "Instance"],
    ["instance-rules", "Rules"],
    ["tenants", "Tenants"],
    ["instance-roles", "Instance roles"],
    ["instance-webhooks", "Webhooks"],
    ["signing-keys", "Signing keys"],
    ["instance-credentials", "Digital credentials"],
    ["mail-queue", "Mail queue"],
  ];
  const ICONS: Record<Page, typeof Globe> = {
    settings: SettingsIcon,
    security: Shield,
    domains: Globe,
    "service-accounts": Cable,
    accounts: Users,
    groups: UsersRound,
    drives: Building2,
    roles: KeyRound,
    projects: FolderKanban,
    applications: AppWindow,
    providers: Fingerprint,
    scim: RefreshCw,
    "connected-services": Send,
    webhooks: Webhook,
    credentials: IdCard,
    privacy: ShieldUser,
    audit: ScrollText,
    instance: Server,
    "instance-rules": Shield,
    tenants: Building,
    "instance-roles": ShieldCheck,
    "instance-webhooks": Webhook,
    "signing-keys": FileKey,
    "instance-credentials": BadgeCheck,
    "mail-queue": Mails,
  };

  function route(): { page: string; id: string | undefined } {
    const [, page = "", id] = window.location.hash.replace(/^#\/?/, "").split("/");
    return { page, id: id ? decodeURIComponent(id) : undefined };
  }

  let hash = $state(route());

  const worked = () => tenant() ?? "own";
  const access = resource(worked, () => adminAccess());
  const tenants = resource(
    () => access.value?.instance,
    () => every((page) => admin.GET("/v1/instance/tenants", { params: { query: page } })),
    [] as TenantSummary[],
  );
  const accounts = resource(worked, () => every((page) => admin.GET("/v1/accounts", { params: { query: page } })).catch((): AccountDetails[] => []), []);
  const groups = resource(worked, () => every((page) => admin.GET("/v1/groups", { params: { query: page } })).catch((): GroupView[] => []), []);

  provideDirectory({
    get accounts() {
      return (accounts.value ?? []).filter((account) => !account.drive && !account.service);
    },
    get groups() {
      return groups.value ?? [];
    },
    get programs() {
      return (accounts.value ?? []).filter((account) => account.service);
    },
    get loading() {
      return accounts.loading || groups.loading;
    },
    reload() {
      void accounts.refetch();
      void groups.refetch();
      // The tenants to choose from, where one was made, renamed or deleted.
      if (access.value?.instance) void tenants.refetch();
    },
    name(kind, id) {
      if (kind === "group") return (groups.value ?? []).find((group) => group.id === id)?.name ?? id;
      // Drives and service accounts too, which the account lists leave out: they have a name but no address.
      const account = (accounts.value ?? []).find((entry) => entry.id === id);
      return account?.address || account?.display_name || id;
    },
  } satisfies Directory);

  const may = (permission: string) => access.value?.permissions.includes(permission) ?? false;
  // Pages of a service the installation does not run are not offered (KPR 0008, 4).
  const offered = (page: Page): boolean =>
    (page !== "drives" || services().files) && (page !== "mail-queue" || services().mail);
  const tenantPages = $derived(TENANT_PAGES.filter(([page, , permission]) => may(permission) && offered(page)));
  const instancePages = $derived(access.value?.instance ? INSTANCE_PAGES.filter(([page]) => offered(page)) : []);
  const page = $derived.by((): Page | undefined => {
    const wanted = hash.page as Page;
    const allowed = [...tenantPages.map(([name]) => name), ...instancePages.map(([name]) => name)];
    return allowed.includes(wanted) ? wanted : allowed[0];
  });

  let side = $state<HTMLElement>();
  // On a phone the pages are one row that scrolls: keep the open one in sight.
  $effect(() => {
    if (!page) return;
    queueMicrotask(() => side?.querySelector(".active")?.scrollIntoView({ block: "nearest", inline: "nearest" }));
  });
</script>

<svelte:window onhashchange={() => (hash = route())} />

<div class="two admin-shell">
  <nav class="side" bind:this={side} aria-label={t("Administration")}>
    {#if (tenants.value ?? []).length > 1}
      <label class="tenant-pick">
        <span class="muted small">{t("Tenant")}</span>
        <select value={tenant() ?? ""} onchange={(event) => setTenant(event.currentTarget.value || undefined)}>
          <option value="">{t("My tenant")}</option>
          {#each tenants.value ?? [] as entry (entry.id)}
            <option value={entry.id}>{entry.name}</option>
          {/each}
        </select>
      </label>
    {/if}
    {#if tenantPages.length > 0}
      <h3 class="muted small">{t("Tenant")}</h3>
      <ul class="boxes">
        {#each tenantPages as [name, label] (name)}
          {@const glyph = ICONS[name]}
          <li>
            <button type="button" class:active={page === name} onclick={() => go(name)}>
              <Icon icon={glyph} size={17} /><span class="label">{t(label)}</span>
            </button>
          </li>
        {/each}
      </ul>
    {/if}
    {#if instancePages.length > 0}
      <h3 class="muted small">{t("Instance")}</h3>
      <ul class="boxes">
        {#each instancePages as [name, label] (name)}
          {@const glyph = ICONS[name]}
          <li>
            <button type="button" class:active={page === name} onclick={() => go(name)}>
              <Icon icon={glyph} size={17} /><span class="label">{t(label)}</span>
            </button>
          </li>
        {/each}
      </ul>
    {/if}
  </nav>
  <main class="page admin">
    {#if !access.value}
      <p class="muted">{t("Loading")}</p>
    {:else if !page}
      <p class="muted">{t("You may not administer anything here.")}</p>
    {:else}
      {#key `${worked()}/${page}`}
        {#if page === "settings"}
          <Settings instance={access.value?.instance ?? false} />
        {:else if page === "security"}
          <Security tab={hash.id} {may} />
        {:else if page === "domains"}
          <Domains />
        {:else if page === "accounts"}
          <Accounts id={hash.id} />
        {:else if page === "service-accounts"}
          {#key hash.id}
            <ServiceAccounts id={hash.id} />
          {/key}
        {:else if page === "groups"}
          <Groups />
        {:else if page === "drives"}
          <Drives />
        {:else if page === "roles"}
          <Roles base="/v1/roles" title={t("Roles")} />
        {:else if page === "projects"}
          <Projects id={hash.id} />
        {:else if page === "applications"}
          <Applications />
        {:else if page === "providers"}
          <Providers />
        {:else if page === "scim"}
          <Scim />
        {:else if page === "connected-services"}
          <ScimTargets id={hash.id} />
        {:else if page === "webhooks"}
          <Webhooks id={hash.id} scope="tenant" />
        {:else if page === "credentials"}
          <TenantCredentials tab={hash.id} {may} />
        {:else if page === "privacy"}
          <Privacy tab={hash.id} />
        {:else if page === "audit"}
          <Audit object={hash.id} instance={access.value.instance} />
        {:else if page === "instance"}
          <Instance />
        {:else if page === "instance-rules"}
          <Head
            title={t("Rules")}
            description={t("What holds in every tenant of the instance. Tenants can only be stricter.")}
          />
          <Policies level="operator" manage />
        {:else if page === "tenants"}
          <Tenants />
        {:else if page === "instance-roles"}
          <Roles base="/v1/instance/roles" title={t("Instance roles")} instance />
        {:else if page === "instance-webhooks"}
          <Webhooks id={hash.id} scope="instance" />
        {:else if page === "signing-keys"}
          <SigningKeys />
          <SamlKeys />
        {:else if page === "instance-credentials"}
          <InstanceCredentials tab={hash.id} />
        {:else if page === "mail-queue"}
          <MailQueue />
        {/if}
      {/key}
    {/if}
  </main>
</div>
