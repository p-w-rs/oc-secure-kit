// Settings › Accounts in OpenCode Desktop: one page with a tab per oc-* account plugin (GitHub, Azure, RunPod, …).
//
// Every account plugin carries this same file as gui/accounts.ts and calls setupAccounts from its gui/init.ts. Each
// registers itself in the window's "oc-accounts" registry; the plugin with the newest copy of this file (then the
// lowest plugin id) draws the page, and talks to every registered plugin's server part over its admin RPC. The other
// plugins draw nothing. Service-specific parts are in SERVICES below; a service missing there gets a generic tab.
import ui from "@opencode/ui"

/** Bump when this file changes, so the newest copy draws the page. */
export const ACCOUNTS_KIT = 3
const REGISTRY = "oc-accounts"
const POLL_S = 3
const SIGNIN_POLL_S = 1.5

type Effect = "allow" | "ask" | "deny"
interface Registration { kit: number; plugin: string; service: string; rpcId: string; title: string; icon: string }
/** What setupAccounts needs from a plugin. */
export interface AccountsPlugin { service: string; rpcId: string; title: string; icon: IconName }

interface SignIn { status: string; error?: string; expiresAt?: number; userCode?: string; verificationUri?: string; code?: string; url?: string }
interface Account {
  id: string; label?: string; auth?: string; login?: string; error?: string; signIn?: SignIn
  secrets?: Record<string, "set" | "unset">; isDefault?: boolean
  // Each service adds its own fields (orgs, domains, subscriptions, …).
  [key: string]: any
}
interface Request { id: string; entity: string; name: string; label: string; purpose: string }
interface State {
  revision: number; fingerprint: string
  accounts?: Account[]
  agents: { id: string; name: string; mode: string }[]
  capabilities?: string[]; groups?: Record<string, string[]>
  defaults: Record<string, Effect>
  cells: Record<string, Record<string, Record<string, Effect>>>
  requests?: Request[]
  [key: string]: any
}
interface Action { text: string; run: () => Promise<unknown> | void; icon?: IconName; variant?: "ghost" | "contrast" | "danger" }

/** What a service's parts use to talk to its server part and ask the user. */
interface Helpers {
  call<T = unknown>(method: string, input?: object, success?: string): Promise<T | undefined>
  prompt(title: string, body?: string, options?: { initial?: string; placeholder?: string; secret?: boolean }): Promise<string | undefined>
  select(title: string, options: { value: string; label: string; description?: string }[], body?: string): Promise<string | undefined>
  confirm(title: string, body: string, confirmLabel?: string): Promise<boolean>
  copy(text: string): void
  open(url: string): void
  toast(title: string, description?: string, error?: boolean): void
}

interface ServiceSpec {
  /** One line at the top of its tab. */
  intro: string
  /** What Remove deletes, for the confirmation. */
  removes: string
  /** Facts after the account's name. */
  summary(account: Account): string
  /** Buttons on the account's row (Remove is added after them). */
  actions(account: Account, h: Helpers): Action[]
  /** More lines under the account (orgs, hints). */
  details?(account: Account, h: Helpers): UiNode[]
  /** Permission scopes inside the account (the whole account is always first). */
  scopes?(account: Account): { value: string; label: string }[]
  /** Capability row labels, by capability or by its last word (`jira-read` → `read`). */
  labels?: Record<string, string>
  /** Capability groups for the permissions picker, when the server part doesn't send its own. */
  groups?: Record<string, string[]>
  /** Accounts can be the default one (setDefault). */
  defaultable?: boolean
  /** Adds an account, asking what it needs (no Add account button without it). */
  add?(h: Helpers): Promise<void>
  /** Draws the whole list instead of accounts (Machines: machines and env vars). */
  body?(state: State, h: Helpers, kit: Kit): UiNode[]
  /** Settings for the whole service, above the accounts. */
  settings?(state: State, h: Helpers): UiNode[]
  /** What Enter does for an agent's request for a secret. */
  provide?(request: Request, h: Helpers): Promise<void>
  /** The line under the accounts that explains the cells. */
  footnote?: string
}

/** Drawing parts a service's own body can use. */
interface Kit {
  /** The allow/ask/deny table for one entity. */
  grid(entity: string, capabilities: string[]): UiNode
  /** A section folded until opened, remembered by key. */
  folded(key: string, title: string, build: () => UiNode[]): UiNode
}

const message = (error: unknown) => (error instanceof Error ? error.message : String(error)).replace(/^.*?Error: /, "")
const note = (text: string, color: Color = "text-weak") => ui.text(text, { size: 12, color, wrap: true })
const validId = (id: string) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id)
/** A capability's row label: its own, else its last word's (`jira-read` → `read`). */
const labelOf = (spec: ServiceSpec, capability: string) => spec.labels?.[capability] ?? spec.labels?.[capability.slice(capability.lastIndexOf("-") + 1)] ?? capability

/** The effect a cell shows: its own value, else the agent's `*` row, else the account's (for scoped rows), else the default. */
function inherited(state: State, entity: string, capability: string, agent: string): Effect {
  const chain = entity.includes("@") ? [entity, entity.slice(0, entity.indexOf("@"))] : [entity]
  for (const item of chain) {
    if (agent !== "*") { const own = state.cells[item]?.[agent]?.[capability]; if (own) return own }
    const any = state.cells[item]?.["*"]?.[capability]
    if (any) return any
  }
  return state.defaults[capability] ?? "ask"
}

/** What a cell would show if its own value were cleared. */
function fallback(state: State, entity: string, capability: string, agent: string): Effect {
  const chain = entity.includes("@") ? [entity, entity.slice(0, entity.indexOf("@"))] : [entity]
  for (const [index, item] of chain.entries()) {
    if (agent !== "*" && index > 0) { const own = state.cells[item]?.[agent]?.[capability]; if (own) return own }
    if (!(agent === "*" && index === 0)) { const any = state.cells[item]?.["*"]?.[capability]; if (any) return any }
  }
  return state.defaults[capability] ?? "ask"
}

/** Browser sign-in with a code to enter (device flow), or a page to open. */
function signInDetails(account: Account, h: Helpers, service: string, cancel = true): UiNode[] {
  const s = account.signIn
  if (!s) return []
  if (s.status === "failed") return [note(`Sign-in failed: ${s.error ?? "unknown error"}`, "status-danger")]
  if (s.status !== "waiting") return []
  const code = s.userCode ?? s.code
  const url = s.verificationUri ?? s.url
  const until = s.expiresAt ? ` The code expires at ${new Date(s.expiresAt).toLocaleTimeString()}.` : ""
  return [ui.col({ gap: 6, pad: 10, fill: "bg-weak", radius: 8 }, [
    note(code ? `Open ${url ?? service}, sign in (including your organization's single sign-on if asked) and enter:` : `Finish signing in to ${service} in your browser.`, "text-base"),
    ui.row({ gap: 8, align: "center" }, [
      ...(code ? [ui.text(code, { size: 20, weight: "bold", mono: true, tracking: 2, selectable: true }), ui.button({ text: "Copy code", size: "small", icon: "copy", variant: "ghost", onPress: () => h.copy(code) })] : []),
      ...(url ? [ui.button({ text: code ? `Copy and open ${service}` : `Open ${service}`, size: "small", variant: "contrast", icon: "square-arrow-top-right", onPress: () => { if (code) h.copy(code); h.open(url) } })] : []),
      ...(cancel ? [ui.button({ text: "Cancel", size: "small", variant: "ghost", onPress: () => void h.call("cancelSignIn", { id: account.id }) })] : []),
    ]),
    note(`Waiting for ${service}…${until}`),
  ])]
}

const GITHUB: ServiceSpec = {
  intro: "Agents use these accounts from their own shell with normal git and gh commands. You own logins and permissions.",
  removes: "Deletes its stored login, SSH key and permission settings from this plugin. Nothing changes on GitHub; revoke the app there if you want.",
  summary: a => [a.login ? `signed in as ${a.login}` : "not signed in", a.host as string, `git over ${a.transport}`,
    a.auth === "browser" ? "browser sign-in" : a.auth === "token" ? "token" : "no login", a.label].filter(Boolean).join(" · "),
  actions: (a, h) => {
    const signedIn = a.secrets?.token === "set"
    const actions: Action[] = []
    if (a.auth === "browser") actions.push({ text: signedIn ? "Sign in again" : "Sign in", variant: signedIn ? "ghost" : "contrast", run: () => h.call("signIn", { id: a.id }) })
    if (a.auth === "token") actions.push({ text: signedIn ? "Replace token" : "Enter token", icon: "lock", variant: signedIn ? "ghost" : "contrast", run: () => enterGitHubToken(a.id, h) })
    if (signedIn) {
      actions.push({ text: "Refresh orgs", icon: "refresh", run: () => h.call("refresh", { id: a.id }, "Refreshed") })
      actions.push({ text: "Sign out", run: () => h.call("signOut", { id: a.id }, `Signed out ${a.id}`) })
    }
    return actions
  },
  details: (a, h) => {
    const orgs = (a.orgs ?? []) as { login: string; sso: string; authorizeUrl?: string; role?: string }[]
    const lines: UiNode[] = [...signInDetails(a, h, "GitHub")]
    if (a.error) lines.push(note(`GitHub: ${a.error}`, "status-danger"))
    if (a.secrets?.["ssh-key"] === "unset") lines.push(note(`No SSH key yet: ask your agent to run github_ssh_keygen for ${a.id}.`, "status-warning"))
    lines.push(ui.row({ gap: 6, align: "center", wrap: true }, [
      note("Orgs:"),
      ...(orgs.length ? orgs.map(org => ui.row({ gap: 4, align: "center" }, [
        ui.badge({ text: `${org.login}${org.role ? ` · ${org.role}` : ""}`, variant: org.sso === "authorize" ? "warning" : org.sso === "ok" ? "success" : "subtle" }),
        ...(org.sso === "authorize" && org.authorizeUrl ? [ui.button({ text: "Authorize SSO", size: "small", variant: "ghost", onPress: () => h.open(org.authorizeUrl!) })] : []),
      ])) : [note(a.secrets?.token === "set" ? "none visible" : "sign in to see them")]),
    ]))
    return lines
  },
  scopes: a => [
    ...((a.orgs ?? []) as { login: string }[]).map(org => ({ value: org.login.toLowerCase(), label: `Org ${org.login}` })),
    ...((a.extraScopes ?? []) as string[]).map(owner => ({ value: owner, label: `Owner ${owner}` })),
  ],
  labels: {
    read: "read", push: "push", "push-default-branch": "push to default", "force-push": "force-push", "delete-branch": "delete branch",
    pr: "open/edit PRs", "pr-merge": "merge PRs", review: "review", issues: "issues", releases: "releases", actions: "actions", packages: "packages", gists: "gists",
    "repo-create": "create repo", "repo-delete": "delete repo", "repo-settings": "repo settings", secrets: "secrets",
    "org-admin": "org admin", "account-settings": "account settings", "api-other": "other API writes", manage: "edit account", remove: "remove account",
  },
  add: async h => {
    const id = await h.prompt("Add GitHub account", "A name for this identity, such as work or personal. You can add as many as you like.", { placeholder: "work" })
    if (!id) return
    if (!validId(id) || id === "none") { h.toast("Not a valid name", "Letters, digits, dots, dashes and underscores; up to 64.", true); return }
    const host = await h.prompt("GitHub host", "github.com, or a GitHub Enterprise Server host.", { initial: "github.com" })
    if (host === undefined) return
    const transport = await h.select("Git connects over", [
      { value: "https", label: "HTTPS with the account's login" }, { value: "ssh", label: "SSH with the plugin's own key" }, { value: "none", label: "No git (GitHub API only)" },
    ])
    if (!transport) return
    const auth = await h.select("Login for HTTPS and the API", [
      { value: "browser", label: "Browser sign-in", description: "Works with organization single sign-on" }, { value: "token", label: "A token I paste" },
      ...(transport === "https" ? [] : [{ value: "none", label: "None" }]),
    ])
    if (!auth) return
    if (await h.call("createAccount", { id, host: host.trim() || "github.com", transport, auth }, `Added ${id}`) === undefined) return
    if (auth === "browser") await h.call("signIn", { id })
    if (auth === "token") await enterGitHubToken(id, h)
  },
  settings: (state, h) => [ui.settingsRow({
    id: "github-autopick", title: "Pick account from repo",
    description: state.autoPick ? "The account is chosen from the repository owner; unclear cases ask." : "Only commands with OCG_ACCOUNT=<account> get an account's login.",
  }, ui.switch({ checked: !!state.autoPick, label: "Pick account from repo", onChange: event => void h.call("setAutoPick", { autoPick: !!event.checked }) }))],
  provide: (request, h) => enterGitHubToken(request.entity, h),
  footnote: "allow runs without asking, ask shows a prompt each time, deny runs the command without GitHub credentials. “· x” is inherited. Org rows override the whole account for that org. GitHub's own rules (roles, branch protection) still apply on top.",
}

async function enterGitHubToken(id: string, h: Helpers) {
  const token = await h.prompt(`Token for ${id}`, "A personal access token (fine-grained or classic) or any OAuth token. Stored encrypted on this OpenCode server; agents only see that it is set.", { secret: true })
  if (!token) return
  const result = await h.call<{ login?: string | null; error?: string }>("setToken", { id, token })
  if (!result) return
  if (result.error) h.toast("Token stored, but GitHub rejected it", result.error, true)
  else h.toast(`Signed in as ${result.login}`)
}

/** A tab for a service this copy of the file doesn't know yet: accounts, sign-in and permissions only. */
function generic(title: string): ServiceSpec {
  return {
    intro: `Accounts your agents can use for ${title}. You own logins and permissions.`,
    removes: `Deletes its stored login and permission settings from this plugin. Nothing changes in ${title}.`,
    summary: a => [a.login ?? a.user ?? a.name ?? a.email, a.label, a.isDefault ? "default" : undefined].filter(Boolean).join(" · "),
    actions: (a, h) => a.auth === "browser" ? [{ text: "Sign in", run: () => h.call("signIn", { id: a.id }) }] : [],
    details: (a, h) => [...signInDetails(a, h, title), ...(a.error ? [note(`${title}: ${a.error}`, "status-danger")] : [])],
    add: async h => { h.toast(`Ask your agent to add a ${title} account`, "This copy of the Accounts page does not know this service's options yet.") },
  }
}

// ---- Shared pieces for the other services -------------------------------------------------------------------------
const money = (value: number) => `$${value < 10 ? value.toFixed(2) : Math.round(value).toLocaleString("en-US")}`
const gb = (bytes: number) => `${(bytes / 1024 ** 3).toFixed(bytes >= 10 * 1024 ** 3 ? 0 : 1)} GB`
const ACCOUNT_LABELS = { manage: "edit account", remove: "remove account" }

/** Starts a browser sign-in and opens its page (a device code is shown on the page instead). */
async function startSignIn(id: string, h: Helpers, input: object = {}) {
  const started = await h.call<{ url?: string; code?: string }>("signIn", { id, ...input })
  if (started?.url && !started.code) h.open(started.url)
}
/** For a browser on another computer: paste the address the sign-in ended on. */
async function finishElsewhere(id: string, h: Helpers) {
  const url = await h.prompt("Finish sign-in from another computer", "Paste the address your browser ended on after approving (http://127.0.0.1:…/callback?code=…).", { placeholder: "http://127.0.0.1:…/callback?code=…" })
  if (url) await h.call("completeSignIn", { id, url: url.trim() }, "Signed in")
}
/** A page-based sign-in box: open, copy the link, paste the result from elsewhere, cancel. */
function pageSignIn(account: Account, h: Helpers, service: string, text: string, paste: boolean, extra: UiNode[] = []): UiNode[] {
  const s = account.signIn
  if (!s) return []
  if (s.status === "failed") return [note(`Sign-in failed: ${s.error ?? "unknown error"}`, "status-danger")]
  if (s.status !== "waiting") return []
  if (s.code) return signInDetails(account, h, service)
  return [ui.col({ gap: 6, pad: 10, fill: "bg-weak", radius: 8 }, [
    note(text, "text-base"),
    ui.row({ gap: 8, align: "center", wrap: true }, [
      ...extra,
      ...(s.url ? [ui.button({ text: `Open ${service} sign-in`, size: "small", variant: "contrast", icon: "square-arrow-top-right", onPress: () => h.open(s.url!) }),
        ui.button({ text: "Copy link", size: "small", variant: "ghost", icon: "copy", onPress: () => h.copy(s.url!) })] : []),
      ...(paste ? [ui.button({ text: "Browser on another computer…", size: "small", variant: "ghost", onPress: () => void finishElsewhere(account.id, h) })] : []),
      ui.button({ text: "Cancel", size: "small", variant: "ghost", onPress: () => void h.call("cancelSignIn", { id: account.id }) }),
    ]),
    note(`Waiting for ${service}…${s.expiresAt ? ` The link expires at ${new Date(s.expiresAt).toLocaleTimeString()}.` : ""}`),
  ])]
}
/** Asks for a secret and stores it with `method`; the server part answers with who it is or an error. */
async function enterSecret(h: Helpers, method: string, input: (value: string) => object, title: string, body: string, ok: (result: any) => string) {
  const value = await h.prompt(title, `${body} Stored encrypted on this OpenCode server; agents only see that it is set.`, { secret: true })
  if (!value) return
  const result = await h.call<any>(method, input(value.trim()))
  if (!result) return
  if (result.error) h.toast("Stored, but the check failed", result.error, true)
  else h.toast(ok(result))
}
async function askName(h: Helpers, service: string, example: string): Promise<string | undefined> {
  const id = await h.prompt(`Add ${service} account`, `A name for it, such as ${example}. You can add as many as you like.`, { placeholder: example.split(",")[0]!.trim() })
  if (!id) return undefined
  if (!validId(id)) { h.toast("Not a valid name", "Letters, digits, dots, dashes and underscores; up to 64.", true); return undefined }
  return id
}
const signedInActions = (a: Account, h: Helpers, signOut = "Sign out"): Action[] => a.signedIn || a.secrets?.["access-token"] === "set" || a.secrets?.token === "set"
  ? [{ text: "Check", icon: "refresh", run: () => h.call("refresh", { id: a.id }, "Checked") }, { text: signOut, run: () => h.call("signOut", { id: a.id }, `Signed out ${a.id}`) }]
  : []
const errorLine = (a: Account, service: string) => a.error ? [note(`${service}: ${a.error}`, "status-danger")] : []

const ATLASSIAN: ServiceSpec = {
  intro: "Jira and Confluence sites your agents can work in. You own logins and permissions.",
  removes: "Deletes its stored sign-in and permission settings from this plugin. Nothing changes in Atlassian.",
  summary: a => [String(a.site ?? "").replace(/^https?:\/\//, ""), a.who ? `signed in as ${a.who}` : "not signed in",
    a.auth === "browser" ? "browser sign-in" : a.auth === "token" ? "email + API token" : "personal access token", a.label].filter(Boolean).join(" · "),
  actions: (a, h) => {
    const signedIn = a.secrets?.["access-token"] === "set" || a.secrets?.["api-token"] === "set" || !!a.who
    return [
      a.auth === "browser"
        ? { text: signedIn ? "Sign in again" : "Sign in", variant: signedIn ? "ghost" : "contrast", run: () => startSignIn(a.id, h) }
        : { text: signedIn ? "Replace token" : "Enter token", icon: "lock", variant: signedIn ? "ghost" : "contrast", run: () => atlassianToken(a.id, h) },
      ...(signedIn ? [{ text: "Check", icon: "refresh" as IconName, run: () => h.call("refresh", { id: a.id }, "Checked") }, { text: "Sign out", run: () => h.call("signOut", { id: a.id }, `Signed out ${a.id}`) }] : []),
    ]
  },
  details: (a, h) => [
    ...pageSignIn(a, h, "Atlassian", `Sign in to Atlassian in your browser (your organization's single sign-on if asked), choose ${String(a.site ?? "").replace(/^https?:\/\//, "")} and approve.`, true),
    ...errorLine(a, "Atlassian"),
    ...(a.products || a.actions ? [note([a.products && Object.entries(a.products).map(([product, access]) => `${product}: ${access}`).join(", "), a.actions ? `${a.actions} agent actions` : undefined].filter(Boolean).join(" · "))] : []),
  ],
  labels: { read: "read", write: "create & edit", delete: "delete", admin: "admin", ...ACCOUNT_LABELS },
  groups: {
    Jira: ["jira-read", "jira-write", "jira-delete", "jira-admin"], Confluence: ["confluence-read", "confluence-write", "confluence-delete", "confluence-admin"],
    "Other actions": ["other-read", "other-write", "other-delete", "other-admin"], Account: ["manage", "remove"],
  },
  defaultable: true,
  add: async h => {
    const id = await askName(h, "Atlassian", "work")
    if (!id) return
    const site = await h.prompt("Atlassian site", "Your Atlassian Cloud site, or your Data Center URL.", { placeholder: "acme.atlassian.net" })
    if (!site) return
    const auth = await h.select("Sign in with", [
      { value: "browser", label: "Browser", description: "Atlassian Cloud; works with single sign-on" },
      { value: "token", label: "Email + API token", description: "Atlassian Cloud" },
      { value: "pat", label: "Personal access token", description: "Data Center / Server" },
    ])
    if (!auth) return
    const email = auth === "token" ? await h.prompt("Atlassian account email", "The email of the Atlassian account the API token belongs to.") : undefined
    if (auth === "token" && !email) return
    if (await h.call("createAccount", { id, site: site.trim(), auth, ...(email && { email: email.trim() }) }, `Added ${id}`) === undefined) return
    if (auth === "browser") await startSignIn(id, h)
    else await atlassianToken(id, h)
  },
  provide: (request, h) => atlassianToken(request.entity, h),
}
const atlassianToken = (id: string, h: Helpers) => enterSecret(h, "setToken", token => ({ id, token }), `Token for ${id}`,
  "Atlassian Cloud: an API token from id.atlassian.com → Security → API tokens. Data Center: a personal access token from your profile.",
  result => result.who ? `Signed in as ${result.who}` : "Token stored")

const AZURE: ServiceSpec = {
  intro: "Microsoft identities agents use with the Azure CLI (az) in their own shell. You own sign-ins and permissions.",
  removes: "Deletes its stored sign-in and permission settings from this plugin. Nothing changes in Azure.",
  summary: a => [a.signedIn ? (a.name ?? a.user ?? "signed in") + (a.name && a.user ? ` (${a.user})` : "") : "not signed in", a.tenant,
    a.auth === "serviceprincipal" ? `app ${a.clientId}` : a.auth === "device" ? "device code" : "browser sign-in", a.label].filter(Boolean).join(" · "),
  actions: (a, h) => [
    ...(a.auth === "serviceprincipal" ? [{ text: a.secretSet ? "Replace secret" : "Enter secret", icon: "lock" as IconName, variant: (a.secretSet ? "ghost" : "contrast") as Action["variant"], run: () => azureSecret(a.id, h) }] : []),
    ...(a.auth !== "serviceprincipal" || a.secretSet ? [{ text: a.signedIn ? "Sign in again" : "Sign in", variant: (a.signedIn ? "ghost" : "contrast") as Action["variant"], run: () => h.call("signIn", { id: a.id }) }] : []),
    ...signedInActions(a, h),
  ],
  details: (a, h) => {
    const subs = (a.subscriptions ?? []) as { id: string; name: string; isDefault: boolean }[]
    const running = (a.running ?? []) as { name: string; size: string; costPerHr?: number }[]
    const burn = running.reduce((sum, vm) => sum + (vm.costPerHr ?? 0), 0)
    return [
      ...pageSignIn(a, h, "Microsoft", `A Microsoft sign-in page opened in the browser on the OpenCode computer. Sign in${a.tenant ? ` to ${a.tenant}` : ""} and approve.`, false,
        [ui.button({ text: "Use a code instead", size: "small", variant: "ghost", onPress: () => void h.call("signIn", { id: a.id, device: true }) })]),
      ...errorLine(a, "Azure"),
      ...(subs.length ? [ui.row({ gap: 8, align: "center" }, [note("Default subscription for az"),
        ui.select({ w: 260, value: subs.find(sub => sub.isDefault)?.id ?? "", options: subs.map(sub => ({ value: sub.id, label: sub.name })),
          onChange: event => void h.call("updateAccount", { id: a.id, subscription: event.value }, "Default subscription set") })])] : []),
      ...(running.length ? [note(`Running VMs (${running.length}${burn ? `, about ${money(burn)}/hr at list prices` : ""}): ${running.map(vm => `${vm.name} (${vm.size}${vm.costPerHr !== undefined ? ` ~${money(vm.costPerHr)}/hr` : ""})`).join(", ")}`, "status-warning")] : []),
    ]
  },
  labels: { read: "read", write: "change", spend: "create/start (costs)", delete: "delete", admin: "roles & admin", ssh: "SSH into VMs", ...ACCOUNT_LABELS },
  groups: {
    Resources: ["resources-read", "resources-write", "resources-spend", "resources-delete", "resources-admin", "ssh"],
    "Entra ID & Microsoft 365": ["identity-read", "identity-write", "identity-spend", "identity-delete", "identity-admin"],
    "Azure DevOps": ["devops-read", "devops-write", "devops-spend", "devops-delete", "devops-admin"],
    "AI services": ["ai-read", "ai-write", "ai-spend", "ai-delete", "ai-admin"],
    "CLI & other": ["other-read", "other-write", "other-spend", "other-delete", "other-admin"], Account: ["manage", "remove"],
  },
  defaultable: true,
  settings: (state, h) => state.cli === "ready" ? [] : [ui.settingsRow({
    id: "azure-cli", title: "Azure CLI", description: state.cli === "installing" ? "Installing the plugin's Azure CLI (about 300 MB, once)…" : "The plugin's own Azure CLI is not installed yet. It installs on first use, or now.",
  }, state.cli === "installing" ? ui.loader({}) : ui.button({ text: "Install now", size: "small", variant: "contrast", onPress: () => void h.call("installCli", {}, "Azure CLI installed") }))],
  add: async h => {
    const id = await askName(h, "Azure", "work")
    if (!id) return
    const auth = await h.select("Sign in with", [
      { value: "browser", label: "Browser on this computer", description: "Single sign-on and MFA" },
      { value: "device", label: "Device code", description: "Sign in on any device" },
      { value: "serviceprincipal", label: "Service principal", description: "App id + client secret" },
    ])
    if (!auth) return
    const tenant = await h.prompt("Tenant", "The organization's domain or directory id. Optional for browser and device sign-in.", { placeholder: "contoso.com" })
    if (tenant === undefined) return
    const clientId = auth === "serviceprincipal" ? await h.prompt("App (client) id", "From the app registration.") : undefined
    if (auth === "serviceprincipal" && !clientId) return
    if (await h.call("createAccount", { id, auth, ...(tenant.trim() && { tenant: tenant.trim() }), ...(clientId && { clientId: clientId.trim() }) }, `Added ${id}`) === undefined) return
    if (auth === "serviceprincipal") await azureSecret(id, h)
    else await h.call("signIn", { id })
  },
}
async function azureSecret(id: string, h: Helpers) {
  const secret = await h.prompt(`Client secret for ${id}`, "From the app registration (Certificates & secrets). Stored encrypted on this OpenCode server; agents only see that it is set.", { secret: true })
  if (!secret) return
  if (await h.call("setSecret", { id, secret }, "Secret stored") !== undefined) await h.call("signIn", { id })
}

const AWS: ServiceSpec = {
  intro: "AWS accounts agents use with the AWS CLI (aws) in their own shell. You own sign-ins and permissions.",
  removes: "Deletes its stored sign-in, SSH key and permission settings from this plugin. Nothing changes in AWS.",
  summary: a => [a.expired ? "sign-in ran out" : a.signedIn ? a.who ?? "signed in" : "not signed in", a.awsAccount ? `AWS account ${a.awsAccount}` : undefined,
    a.auth === "sso" ? [a.roleName, String(a.startUrl ?? "").replace(/^https?:\/\//, "")].filter(Boolean).join(" at ") : a.auth === "remote" ? "browser on another device" : "browser sign-in", a.label].filter(Boolean).join(" · "),
  actions: (a, h) => [
    { text: a.signedIn || a.expired ? "Sign in again" : "Sign in", variant: a.signedIn ? "ghost" : "contrast", run: () => awsSignIn(a.id, h) },
    ...signedInActions(a, h),
  ],
  details: (a, h) => {
    const running = (a.running ?? []) as { name: string; type: string; region: string; costPerHr?: number }[]
    const burn = running.reduce((sum, item) => sum + (item.costPerHr ?? 0), 0)
    const choices = (a.choices ?? []) as { accountId: string; accountName?: string; roleName: string }[]
    const s = a.signIn as (SignIn & { paste?: boolean }) | undefined
    return [
      ...pageSignIn(a, h, "AWS", s?.paste ? "Sign in on the AWS page in any browser. AWS then shows a code: enter it here." : "Sign in on the AWS page in your browser, choose the identity agents should use and approve.", false,
        [s?.paste ? ui.button({ text: "Enter the code…", size: "small", variant: "contrast", onPress: () => void awsCode(a.id, h) })
          : ui.button({ text: "Browser on another device…", size: "small", variant: "ghost", onPress: () => void awsSignIn(a.id, h, true) })]),
      ...errorLine(a, "AWS"),
      ...(a.expired ? [note("AWS ends every sign-in after some hours. Sign in again to let agents continue.", "status-warning")] : []),
      ...(a.root && a.signedIn ? [note("This is the root user, which nothing in AWS can limit. Ask your agent to help you set up a separate admin sign-in for everyday work.", "status-warning")] : []),
      ui.row({ gap: 8, align: "center", wrap: true }, [
        note(`Default region: ${a.region}`),
        ui.button({ text: "Change", size: "small", variant: "ghost", onPress: async () => {
          const region = await h.prompt("Default region", "Used when a command names no region.", { initial: a.region })
          if (region) await h.call("updateAccount", { id: a.id, region: region.trim() }, "Saved")
        } }),
      ]),
      ...(choices.length ? [ui.row({ gap: 8, align: "center" }, [note("AWS account and permission set"),
        ui.select({ w: 320, value: a.accountId ? `${a.accountId} ${a.roleName}` : "", options: [...(a.accountId ? [] : [{ value: "", label: "Choose…" }]), ...choices.map(item => ({ value: `${item.accountId} ${item.roleName}`, label: `${item.accountName ?? item.accountId} · ${item.roleName}` }))],
          onChange: event => { const [accountId, ...role] = String(event.value ?? "").split(" "); if (accountId) void h.call("updateAccount", { id: a.id, accountId, roleName: role.join(" ") }, "Saved") } })])] : []),
      ...(running.length ? [note(`Running at the last check (${running.length}${burn ? `, about ${money(burn)}/hr at list prices` : ""}): ${running.map(item => `${item.name} (${item.type}, ${item.region}${item.costPerHr !== undefined ? `, ~${money(item.costPerHr)}/hr` : ""})`).join("; ")}`, "status-warning")] : []),
    ]
  },
  labels: { read: "read", write: "change", spend: "create/start (costs)", delete: "delete", admin: "access & account", secrets: "show passwords & keys", ssh: "SSH & run on machines", scripts: "sign in other programs", ...ACCOUNT_LABELS },
  groups: { AWS: ["read", "write", "spend", "delete", "admin", "secrets", "ssh", "scripts"], Account: ["manage", "remove"] },
  defaultable: true,
  settings: (state, h) => state.cli === "ready" ? [] : [ui.settingsRow({
    id: "aws-cli", title: "AWS CLI", description: state.cli === "installing" ? "Installing the plugin's own copy…" : "The plugin's own copy (Pixi); nothing is installed system-wide.",
  }, ui.button({ text: state.cli === "installing" ? "Installing…" : "Install", size: "small", variant: "contrast", disabled: state.cli === "installing", onPress: () => void h.call("installCli", {}, "The AWS CLI is installed") }))],
  add: async h => {
    const id = await askName(h, "AWS", "personal")
    if (!id) return
    const auth = await h.select("Sign in with", [
      { value: "browser", label: "Browser on this computer", description: "The sign-in you use for the AWS console" },
      { value: "remote", label: "Browser on another device", description: "AWS shows a code to enter here" },
      { value: "sso", label: "IAM Identity Center", description: "Your organization's access portal (…awsapps.com/start)" },
    ])
    if (!auth) return
    const startUrl = auth === "sso" ? await h.prompt("Access portal address", "From the IAM Identity Center dashboard or your administrator.", { placeholder: "https://example.awsapps.com/start" }) : undefined
    if (auth === "sso" && !startUrl) return
    const region = await h.prompt("Region", auth === "sso" ? "The region of IAM Identity Center; also the default for commands (changeable)." : "The default for commands; changeable at any time.", { initial: "us-east-1" })
    if (!region) return
    if (await h.call("createAccount", { id, auth, region: region.trim(), ...(startUrl && { startUrl: startUrl.trim() }) }, `Added ${id}`) === undefined) return
    await awsSignIn(id, h)
  },
}
async function awsSignIn(id: string, h: Helpers, remote = false) {
  const started = await h.call<{ url?: string; code?: string; paste?: boolean }>("signIn", { id, ...(remote && { remote: true }) })
  if (started?.paste) await awsCode(id, h, started.url)
  else if (started?.url && !started.code) h.open(started.url)
}
async function awsCode(id: string, h: Helpers, url?: string) {
  const code = await h.prompt("Code from AWS", `${url ? `Open this page in any browser and sign in: ${url}\n\n` : ""}AWS shows a code at the end of the sign-in; paste it here. The page's link can also be copied after you close this box.`)
  if (code) await h.call("completeSignIn", { id, url: code.trim() }, "Signed in")
}

const GOOGLE_CLIENT_ID = /^[0-9]{3,30}-[a-z0-9_]{8,64}\.apps\.googleusercontent\.com$/
const GOOGLE: ServiceSpec = {
  intro: "Google Drive, Docs, Sheets and Slides with your own OAuth client. You own sign-ins and permissions.",
  removes: "Revokes this plugin's access at Google and deletes the stored client secret, sign-in and permission settings. No files change; the key of encrypted backups is kept.",
  summary: a => [a.who || a.whoEmail ? `signed in as ${a.who ?? ""}${a.whoEmail ? ` <${a.whoEmail}>` : ""}` : a.signedIn ? "signed in" : "not signed in",
    a.preset === "read" ? "read only" : a.preset === "custom" ? "custom access" : "read and write",
    a.storage?.usage !== undefined ? `${gb(a.storage.usage)}${a.storage.limit ? ` of ${gb(a.storage.limit)}` : ""} used` : undefined, a.label].filter(Boolean).join(" · "),
  actions: (a, h) => {
    const ready = !!a.clientId && a.clientSecret === "set"
    return [
      ...(a.clientSecret !== "set" ? [{ text: "Enter client secret", icon: "lock" as IconName, variant: "contrast" as const, run: () => googleSecret(a.id, a.clientId, h) }] : []),
      ...(ready ? [{ text: a.signedIn ? "Sign in again" : "Sign in", variant: (a.signedIn ? "ghost" : "contrast") as Action["variant"], run: () => startSignIn(a.id, h) }] : []),
      ...(a.backupKey === "set" || a.backupKey === "not copied" ? [{ text: "Copy backup key", icon: "lock" as IconName, variant: (a.backupKey === "set" ? "ghost" : "contrast") as Action["variant"], run: () => googleCopyKey(a.id, h) }] : []),
      ...(a.backupKey === "unset" && a.signedIn ? [{ text: "Enter backup key", icon: "lock" as IconName, run: () => googleEnterKey(a.id, h) }] : []),
      ...signedInActions(a, h),
    ]
  },
  details: (a, h) => {
    const missing = a.signedIn && a.granted?.length ? (a.requested as string[]).filter(scope => !["openid", "email"].includes(scope) && !(a.granted as string[]).includes(scope)) : []
    return [
      ...pageSignIn(a, h, "Google", `Sign in to Google${a.email ? ` as ${a.email}` : ""} in your browser on this computer and allow access. Only the account that created the OAuth client can sign in.`, false),
      ...errorLine(a, "Google"),
      ...(missing.length ? [note(`Not granted at sign-in: ${missing.map(scope => scope.replace("https://www.googleapis.com/auth/", "")).join(", ")}. Those features fail until you sign in again and allow them.`, "status-warning")] : []),
      ...(a.backupKey === "not copied" ? [note("Save a copy of the backup key in your password manager. It exists only on this computer; if it is lost, the encrypted backups cannot be opened.", "status-warning")] : []),
      ui.row({ gap: 8, align: "center", wrap: true }, [
        note("Access"),
        ui.select({ w: 260, value: a.preset ?? "full", options: [{ value: "full", label: "Read and write: Drive, Docs, Sheets, Slides" }, { value: "read", label: "Read only" }, ...(a.preset === "custom" ? [{ value: "custom", label: "Custom" }] : [])],
          onChange: event => void h.call("updateAccount", { id: a.id, preset: event.value }, "Access changed; sign in again") }),
        ...(a.clientId ? [ui.text(`Client ID ${a.clientId}`, { size: 12, color: "text-weak", mono: true, selectable: true, truncate: true })] : []),
      ]),
    ]
  },
  labels: { read: "read", write: "change (create, edit, move, trash)", share: "share (who has access)", delete: "delete permanently", overwrite: "restore over local files", ...ACCOUNT_LABELS },
  groups: { Files: ["read", "write", "share", "delete", "overwrite"], Account: ["manage", "remove"] },
  defaultable: true,
  settings: state => {
    const links = state.links as { personalMode: string; apis: { title: string; url: string }[] } | undefined
    if (!links) return []
    return [ui.settingsRow({ id: "google-setup", title: "Setup: your own Google OAuth client (once, about 3 minutes)",
      description: `1. Open Google Cloud → Personal mode signed in as the Google account to use; application type Desktop app; copy the Client ID and secret. 2. Enable ${links.apis.map(api => api.title).join(", ")} for that project. 3. Here: Add account with the Client ID, then enter the secret and sign in.` },
    ui.row({ gap: 6 }, [ui.button({ text: "Open Personal mode", size: "small", variant: "ghost", icon: "square-arrow-top-right", onPress: () => openUrl(links.personalMode) }),
      ui.button({ text: "Open API library", size: "small", variant: "ghost", icon: "square-arrow-top-right", onPress: () => openUrl((state.links as { apiLibrary: string }).apiLibrary) })]))]
  },
  add: async h => {
    const id = await askName(h, "Google", "personal")
    if (!id) return
    const clientId = (await h.prompt("OAuth client ID", "The Client ID of your Desktop app OAuth client (see Setup above).", { placeholder: "123…-abc….apps.googleusercontent.com" }))?.trim()
    if (!clientId) return
    if (!GOOGLE_CLIENT_ID.test(clientId)) { h.toast("That is not a Desktop app client ID", "It ends in .apps.googleusercontent.com.", true); return }
    const preset = await h.select("Access", [{ value: "full", label: "Read and write", description: "Drive, Docs, Sheets, Slides" }, { value: "read", label: "Read only" }])
    if (!preset) return
    const email = await h.prompt("Google account email (optional)", "Pre-fills the sign-in.")
    if (email === undefined) return
    if (await h.call("createAccount", { id, clientId, preset, ...(email.trim() && { email: email.trim() }) }, `Added ${id}`) === undefined) return
    await googleSecret(id, clientId, h)
  },
  provide: (request, h) => googleSecret(request.entity, undefined, h),
}
let openUrl: (url: string) => void = () => {}
async function googleCopyKey(id: string, h: Helpers) {
  if (!await h.confirm("Copy the backup key", "The key goes to the clipboard. Save it in your password manager: with it and access to the Drive, anyone can read the encrypted backups, and without it nobody can.", "Copy")) return
  const shown = await h.call<{ key: string }>("copyBackupKey", { id }, "Backup key copied")
  if (shown?.key) h.copy(shown.key)
}
async function googleEnterKey(id: string, h: Helpers) {
  const secret = await h.prompt(`Backup key for ${id}`, "The key you saved when the encrypted backups were made. It is checked against the backups in this Drive, then stored encrypted; agents never see it.", { secret: true })
  if (secret) await h.call("setBackupKey", { id, secret: secret.trim() }, "Backup key stored")
}
async function googleSecret(id: string, clientId: string | undefined, h: Helpers) {
  const secret = await h.prompt(`Client secret for ${id}`, `The client secret of your Desktop app OAuth client${clientId ? ` (${clientId})` : ""}, shown when you created it (it starts with GOCSPX-). Stored encrypted on this OpenCode server; agents only see that it is set.`, { secret: true })
  if (!secret) return
  if (await h.call("setSecret", { id, secret: secret.trim() }, "Client secret stored") !== undefined) await startSignIn(id, h)
}

const HUGGINGFACE: ServiceSpec = {
  intro: "Hugging Face logins agents use with hf, git and Python in their own shell. You own logins and permissions.",
  removes: "Deletes its stored key and permission settings from this plugin. Nothing changes on Hugging Face; revoke the token or app at huggingface.co/settings if it is no longer needed.",
  summary: a => [a.signedIn ? (a.user ? `${a.user}${a.orgs?.length ? ` · orgs ${a.orgs.join(", ")}` : ""}` : "connected") : "not signed in",
    a.tokenRole ? `token ${a.tokenRole}` : undefined, a.auth === "token" ? "token" : "browser sign-in", a.label].filter(Boolean).join(" · "),
  actions: (a, h) => [
    a.auth === "token"
      ? { text: a.signedIn ? "Replace token" : "Enter token", icon: "lock", variant: a.signedIn ? "ghost" : "contrast", run: () => hfToken(a.id, h) }
      : { text: a.signedIn ? "Sign in again" : "Sign in", variant: a.signedIn ? "ghost" : "contrast", run: () => startSignIn(a.id, h) },
    ...signedInActions(a, h),
  ],
  details: (a, h) => [
    ...pageSignIn(a, h, "Hugging Face", "Open the sign-in, log in to Hugging Face, choose the organizations agents may use, and click Authorize.", true),
    ...errorLine(a, "Hugging Face"),
    ...(a.actions ? [note(`${a.actions} Hub actions (more at huggingface.co/settings/mcp)`)] : []),
  ],
  labels: { read: "read & download", write: "upload & create", delete: "delete", spend: "Jobs & paid compute", admin: "settings & access", scripts: "token for scripts", ...ACCOUNT_LABELS },
  groups: { Hub: ["read", "write", "delete", "spend", "admin", "scripts"], Account: ["manage", "remove"] },
  defaultable: true,
  add: async h => {
    const id = await askName(h, "Hugging Face", "personal, work")
    if (!id) return
    const auth = await h.select("Sign in with", [{ value: "browser", label: "Browser", description: "Sign in with Hugging Face; recommended" }, { value: "token", label: "A token I create", description: "huggingface.co/settings/tokens" }])
    if (!auth) return
    if (await h.call("createAccount", { id, auth }, `Added ${id}`) === undefined) return
    if (auth === "browser") await startSignIn(id, h)
    else await hfToken(id, h)
  },
}
const hfToken = (id: string, h: Helpers) => enterSecret(h, "setToken", token => ({ id, token }), `Token for ${id}`,
  "Create it at huggingface.co/settings/tokens (Write, or fine-grained for the repos agents need).", result => result.user ? `Signed in as ${result.user}` : "Token stored")

const M365: ServiceSpec = {
  intro: "Work or school accounts: Outlook mail and calendar, Teams, OneDrive and SharePoint. You own sign-ins and permissions.",
  removes: "Deletes its stored sign-in and permission settings from this plugin. Nothing changes in Microsoft 365.",
  summary: a => [a.who ? `signed in as ${a.who}${a.whoEmail ? ` <${a.whoEmail}>` : ""}` : a.signedIn ? "signed in" : "not signed in", a.tenant,
    a.preset === "read" ? "read only" : a.preset === "custom" ? "custom access" : "read and write", a.unread !== undefined ? `${a.unread} unread` : undefined, a.label].filter(Boolean).join(" · "),
  actions: (a, h) => [{ text: a.signedIn ? "Sign in again" : "Sign in", variant: a.signedIn ? "ghost" : "contrast", run: () => startSignIn(a.id, h) }, ...signedInActions(a, h)],
  details: (a, h) => {
    const missing = a.signedIn && a.granted?.length ? (a.requested as string[]).filter(scope => scope !== "offline_access" && !(a.granted as string[]).some(granted => granted.toLowerCase() === scope.toLowerCase())) : []
    return [
      ...pageSignIn(a, h, "Microsoft", `Sign in to Microsoft${a.email ? ` as ${a.email}` : ""} in your browser and accept. If Microsoft shows Approval required, your organization has to approve first (see below).`, false,
        [ui.button({ text: "Use a code instead", size: "small", variant: "ghost", onPress: () => void h.call("signIn", { id: a.id, device: true }) })]),
      ...errorLine(a, "Microsoft 365"),
      ...(missing.length ? [note(`Not granted by Microsoft: ${missing.join(", ")}. Those features will fail.`, "status-warning")] : []),
      ...(!a.signedIn && !a.signIn && a.adminRequest ? [ui.row({ gap: 8, align: "center" }, [
        note(`"Approval required"? Ask IT: ${a.adminRequest}`), ui.button({ text: "Copy request", size: "small", variant: "ghost", icon: "copy", onPress: () => h.copy(a.adminRequest) })])] : []),
      ui.row({ gap: 8, align: "center" }, [note("Access"), ui.select({ w: 260, value: a.preset ?? "full",
        options: [{ value: "full", label: "Read and write: mail, calendar, Teams, files" }, { value: "read", label: "Read only" }, ...(a.preset === "custom" ? [{ value: "custom", label: "Custom" }] : [])],
        onChange: event => void h.call("updateAccount", { id: a.id, preset: event.value }, "Access changed; sign in again") })]),
    ]
  },
  labels: { read: "read", write: "change (drafts, edits)", send: "send / share (others see it)", delete: "delete", admin: "admin", ...ACCOUNT_LABELS },
  groups: {
    Mail: ["mail-read", "mail-write", "mail-send", "mail-delete"], Calendar: ["calendar-read", "calendar-write", "calendar-send", "calendar-delete"],
    "Teams & chat": ["chat-read", "chat-write", "chat-send", "chat-delete", "chat-admin"], "OneDrive & SharePoint": ["files-read", "files-write", "files-send", "files-delete"],
    "People & directory": ["directory-read", "directory-admin"], Other: ["other-read", "other-write", "other-send", "other-delete", "other-admin"], Account: ["manage", "remove"],
  },
  defaultable: true,
  add: async h => {
    const id = await askName(h, "Microsoft 365", "work")
    if (!id) return
    const tenant = (await h.prompt("Organization", "Your organization's domain or directory id.", { placeholder: "contoso.com" }))?.trim()
    if (!tenant) return
    const preset = await h.select("Access", [{ value: "full", label: "Read and write", description: "Mail, calendar, Teams, files" }, { value: "read", label: "Read only" }])
    if (!preset) return
    const auth = await h.select("Sign in with", [{ value: "browser", label: "Browser on this computer" }, { value: "device", label: "Code on any device" }])
    if (!auth) return
    const email = await h.prompt("Your work email (optional)", "Pre-fills the sign-in.")
    if (email === undefined) return
    if (await h.call("createAccount", { id, tenant, auth, preset, ...(email.trim() && { email: email.trim() }) }, `Added ${id}`) === undefined) return
    await startSignIn(id, h)
  },
}

const MIGADU: ServiceSpec = {
  intro: "Migadu logins whose domains, mailboxes and aliases agents can manage. You own API keys and permissions.",
  removes: "Deletes its stored API key and permission settings from this plugin. Nothing changes in Migadu; delete the API key in the Migadu admin if it is no longer needed.",
  summary: a => [a.email, a.signedIn ? (a.domains ? `${a.domains.length} domain${a.domains.length === 1 ? "" : "s"}` : "connected") : "no API key yet", a.label].filter(Boolean).join(" · "),
  actions: (a, h) => [
    { text: a.signedIn ? "Replace key" : "Enter API key", icon: "lock", variant: a.signedIn ? "ghost" : "contrast", run: () => migaduKey(a.id, a.email, h) },
    { text: "Login email", run: async () => { const email = await h.prompt(`Migadu login for ${a.id}`, "The email you sign in to Migadu with; the API key must belong to it.", { initial: a.email ?? "" }); if (email?.trim()) await h.call("setEmail", { id: a.id, email: email.trim() }, "Saved") } },
    ...(a.signedIn ? [{ text: "Set mailbox password…", run: () => migaduPassword(a, h) }] : []),
    ...signedInActions(a, h, "Forget key"),
  ],
  details: a => [
    ...errorLine(a, "Migadu"),
    ...(a.domains?.length ? [note((a.domains as { name: string; state?: string; mailboxes?: number; aliases?: number }[]).map(domain => `${domain.name}${domain.state && domain.state !== "active" ? ` (${domain.state})` : ""}${domain.mailboxes !== undefined ? `: ${domain.mailboxes} mailboxes, ${domain.aliases ?? 0} aliases` : ""}`).join(" · "))] : []),
  ],
  labels: { read: "read", write: "change", admin: "mail flow & new domains", delete: "delete", ...ACCOUNT_LABELS },
  groups: {
    Domains: ["domains-read", "domains-write", "domains-admin"], Mailboxes: ["mailboxes-read", "mailboxes-write", "mailboxes-delete"],
    "Aliases, identities & rewrites": ["addresses-read", "addresses-write", "addresses-delete"],
    "Forwardings (copies to other addresses)": ["forwardings-read", "forwardings-write", "forwardings-delete"],
    Other: ["other-read", "other-write", "other-delete"], Account: ["manage", "remove"],
  },
  defaultable: true,
  add: async h => {
    const id = await askName(h, "Migadu", "personal")
    if (!id) return
    const email = (await h.prompt("Migadu login email", "The email you sign in to Migadu with. Next you enter an API key created while signed in with it."))?.trim()
    if (!email) return
    if (await h.call("createAccount", { id, email }, `Added ${id}`) === undefined) return
    await migaduKey(id, email, h)
  },
}
const migaduKey = (id: string, email: string | undefined, h: Helpers) => enterSecret(h, "setKey", key => ({ id, key }), `API key for ${id}`,
  `Sign in to Migadu${email ? ` as ${email}` : ""}, open My Account → API Keys, create a key (e.g. "OpenCode") and paste it here.`,
  result => result.domains != null ? `Connected: ${result.domains} domains` : "Key stored")
async function migaduPassword(a: Account, h: Helpers) {
  const domain = (a.domains as { name: string }[] | undefined)?.[0]?.name
  const address = (await h.prompt("Mailbox address", "Whose password to set. It is sent straight to Migadu; not stored here and never shown to agents.", { placeholder: `name@${domain ?? "example.com"}` }))?.trim()
  if (!address) return
  const password = await h.prompt(`New password for ${address}`, "The person using the mailbox needs it for mail apps and webmail.", { secret: true })
  if (!password) return
  await h.call("setPassword", { id: a.id, address, password }, `Password set for ${address}`)
}

const RHYTHMS: ServiceSpec = {
  intro: "Rhythms workspaces: goals, check-ins and documents agents can read and update. You own sign-ins and permissions.",
  removes: "Deletes its stored sign-in and permission settings from this plugin. Nothing changes in Rhythms.",
  summary: a => [a.who ? `signed in as ${a.who}${a.whoEmail ? ` <${a.whoEmail}>` : ""}` : a.signedIn ? "signed in" : "not signed in", a.workspace && `workspace ${a.workspace}`, a.label].filter(Boolean).join(" · "),
  actions: (a, h) => [
    { text: a.signedIn ? "Sign in again" : "Sign in", variant: a.signedIn ? "ghost" : "contrast", run: () => startSignIn(a.id, h) },
    { text: a.email ? "Email" : "Set email", run: async () => { const email = await h.prompt(`Rhythms email for ${a.id}`, "The email your Rhythms profile uses. Sign-in is pre-filled with it, and the plugin warns when someone else signs in.", { initial: a.email ?? "" }); if (email !== undefined) await h.call("setEmail", { id: a.id, email: email.trim() || null }, "Email saved") } },
    ...signedInActions(a, h),
  ],
  details: (a, h) => [
    ...pageSignIn(a, h, "Rhythms", `Sign in to Rhythms in your browser${a.email ? ` as ${a.email}` : " with the email your Rhythms profile uses"}, then click Allow access. If your organization blocks the Microsoft or Google button, use Continue with email.`, true),
    ...errorLine(a, "Rhythms"),
    ...(a.actions ? [note(`${a.actions} Rhythms actions${a.email ? ` · expects ${a.email}` : ""}`)] : []),
  ],
  labels: { read: "read", write: "create & edit", delete: "delete", admin: "share & admin", delegate: "ask the Rhythms agent", ...ACCOUNT_LABELS },
  groups: {
    "Goals & check-ins": ["goals-read", "goals-write", "goals-delete", "goals-admin"], Documents: ["documents-read", "documents-write", "documents-delete", "documents-admin"],
    "People & teams": ["people-read", "people-write", "people-delete", "people-admin"], "Views & settings": ["workspace-read", "workspace-write", "workspace-delete", "workspace-admin"],
    "Rhythms agent & other": ["delegate", "other-read", "other-write", "other-delete"], Account: ["manage", "remove"],
  },
  defaultable: true,
  add: async h => {
    const id = await askName(h, "Rhythms", "work")
    if (!id) return
    const email = await h.prompt("Email on your Rhythms profile (recommended)", "It can differ from your other tools; sign-in is pre-filled with it.")
    if (email === undefined) return
    if (await h.call("createAccount", { id, ...(email.trim() && { email: email.trim() }) }, `Added ${id}`) === undefined) return
    await startSignIn(id, h)
  },
}

const RUNPOD: ServiceSpec = {
  intro: "RunPod accounts and teams for GPU pods, serverless and storage. Pods cost money while they run. You own keys and permissions.",
  removes: "Deletes its stored key and permission settings from this plugin. Nothing changes in RunPod; delete the API key in the console if it is no longer needed.",
  summary: a => [a.team, a.signedIn ? (a.balance !== undefined ? `balance ${money(a.balance)}` : "connected") : "not signed in",
    a.pods !== undefined ? `${a.pods} pods` : undefined, a.auth === "apikey" ? "API key" : "browser sign-in", a.label].filter(Boolean).join(" · "),
  actions: (a, h) => [
    a.auth === "apikey"
      ? { text: a.signedIn ? "Replace key" : "Enter API key", icon: "lock", variant: a.signedIn ? "ghost" : "contrast", run: () => runpodKey(a.id, h) }
      : { text: a.signedIn ? "Sign in again" : "Sign in", variant: a.signedIn ? "ghost" : "contrast", run: () => startSignIn(a.id, h) },
    { text: a.team ? "Team" : "Set team", run: async () => { const team = await h.prompt(`Team for ${a.id}`, "The account or team name as shown in the RunPod console's account menu. A reminder for sign-in.", { initial: a.team ?? "" }); if (team !== undefined) await h.call("setTeam", { id: a.id, team: team.trim() || null }, "Saved") } },
    ...signedInActions(a, h),
  ],
  details: (a, h) => {
    const running = (a.running ?? []) as { name: string; gpu?: string; costPerHr?: number }[]
    return [
      ...pageSignIn(a, h, "RunPod", `1. In the RunPod console, open the account menu (top right) and select ${a.team ?? "the account or team this should use"}. 2. Open the sign-in and click Authorize; RunPod creates an API key for that account or team.`, true,
        [ui.button({ text: "Open RunPod console", size: "small", variant: "ghost", icon: "square-arrow-top-right", onPress: () => h.open("https://console.runpod.io/") })]),
      ...errorLine(a, "RunPod"),
      ...(a.signedIn && a.sshKey === "missing" ? [ui.row({ gap: 8, align: "center" }, [note("The plugin's SSH key is not in this account's RunPod SSH keys yet, so new pods won't accept it.", "status-warning"),
        ui.button({ text: "Add SSH key", size: "small", onPress: () => void h.call("registerSshKey", { id: a.id }, "SSH key added (other keys kept)") })])] : []),
      ...(running.length ? [note(`Running: ${running.map(pod => `${pod.name}${pod.gpu ? ` (${pod.gpu})` : ""}${pod.costPerHr !== undefined ? ` ${money(pod.costPerHr)}/hr` : ""}`).join(", ")}`, "status-warning")] : []),
    ]
  },
  labels: { read: "read", write: "change", spend: "create/start (costs)", delete: "delete", admin: "admin", ssh: "SSH into pods", ...ACCOUNT_LABELS },
  groups: {
    Pods: ["pods-read", "pods-write", "pods-spend", "pods-delete", "pods-admin", "ssh"], Serverless: ["serverless-read", "serverless-write", "serverless-spend", "serverless-delete", "serverless-admin"],
    Storage: ["storage-read", "storage-write", "storage-spend", "storage-delete", "storage-admin"], "Templates, keys & billing": ["account-read", "account-write", "account-spend", "account-delete", "account-admin"],
    Other: ["other-read", "other-write", "other-spend", "other-delete", "other-admin"], Account: ["manage", "remove"],
  },
  defaultable: true,
  add: async h => {
    const id = await askName(h, "RunPod", "personal, team")
    if (!id) return
    const team = await h.prompt("RunPod account or team (optional)", "As in the console's account menu; a reminder for sign-in.")
    if (team === undefined) return
    const auth = await h.select("Sign in with", [{ value: "browser", label: "Browser", description: "Sign in with RunPod; creates an API key" }, { value: "apikey", label: "An API key I create in the console" }])
    if (!auth) return
    if (await h.call("createAccount", { id, auth, ...(team.trim() && { team: team.trim() }) }, `Added ${id}`) === undefined) return
    if (auth === "browser") await startSignIn(id, h)
    else await runpodKey(id, h)
  },
}
const runpodKey = (id: string, h: Helpers) => enterSecret(h, "setKey", key => ({ id, key }), `API key for ${id}`,
  "Create it in the RunPod console (Settings → API keys) with the right account or team selected.",
  result => result.balance != null ? `Connected: balance ${money(result.balance)}` : "Key stored")

const SLOT_LABELS: Record<string, string> = { sudo: "sudo password", "ssh-password": "ssh password", "key-passphrase": "key passphrase", "ssh-key": "generated key" }
const MACHINE: ServiceSpec = {
  intro: "Machines agents reach over ssh, and env vars they can use in commands. You own secrets and permissions.",
  removes: "Deletes it with its stored secrets and permission settings.",
  summary: () => "",
  actions: () => [],
  labels: { ssh: "ssh", sudo: "sudo", x11: "X11", "agent-forward": "agent forwarding", use: "use in commands", ...ACCOUNT_LABELS },
  provide: async (request, h) => {
    const value = await h.prompt(request.label, `${request.purpose ? `${request.purpose}. ` : ""}Stored encrypted on this OpenCode server; agents only see that it is set.`, { secret: true })
    if (value) await h.call("setSecret", { entity: request.entity, name: request.name, value }, `Saved ${request.label}`)
  },
  body: (state, h, kit) => {
    const secretButtons = (entity: string, name: string, title: string, status: string) => ui.row({ gap: 4, align: "center" }, [
      ui.badge({ text: `${title}: ${status}`, variant: status === "set" ? "success" : "warning" }),
      ui.button({ text: status === "set" ? "Replace" : "Enter", size: "small", variant: "ghost", icon: "lock", onPress: async () => {
        const value = await h.prompt(`Enter ${title}`, "Stored encrypted on this OpenCode server. Agents only see that it is set.", { secret: true })
        if (value) await h.call("setSecret", { entity, name, value }, `Saved ${title}`)
      } }),
      ...(status === "set" ? [ui.button({ text: "Clear", size: "small", variant: "ghost", onPress: async () => { if (await h.confirm(`Clear ${title}?`, "The stored value is deleted.", "Clear")) await h.call("unsetSecret", { entity, name }, `Cleared ${title}`) } })] : []),
    ])
    const machines = [...(state.machines ?? [])].sort((a: any, b: any) => Number(b.local) - Number(a.local))
    const env = state.env ?? []
    return [
      machines.length ? ui.settingsList({ title: "Machines" }, machines.flatMap((m: any) => [
        ui.settingsRow({ id: `machine-${m.id}`, title: m.id, description: [m.label, m.os, m.ssh, m.forwardX11 ? "X11" : undefined, m.forwardAgent ? "agent forwarding" : undefined].filter(Boolean).join(" · ") },
          ui.switch({ checked: !!m.local, label: "This computer", onChange: event => void h.call("setLocal", { id: event.checked ? m.id : null }, event.checked ? `${m.id} is this computer` : "Saved") })),
        ui.col({ gap: 6, pl: 4, pb: 6, w: "full" }, [
          ui.row({ gap: 8, align: "center", wrap: true }, Object.entries(m.secrets as Record<string, string>).map(([slot, status]) => slot === "ssh-key"
            ? ui.badge({ text: status === "set" ? "generated key: created" : "generated key: missing (agent: machine_ssh_keygen)", variant: status === "set" ? "success" : "warning" })
            : secretButtons(m.id, slot, `${SLOT_LABELS[slot] ?? slot}`, status))),
          kit.folded(`machine:${m.id}`, "Who may do what", () => [kit.grid(m.id, state.machineCapabilities ?? [])]),
        ]),
      ])) : note("No machines yet. Ask your agent to set one up, e.g. “add my GPU box at 10.0.0.5, user me, key ~/.ssh/id_ed25519”."),
      env.length ? ui.settingsList({ title: "Env vars" }, env.flatMap((v: any) => [
        ui.settingsRow({ id: `env-${v.name}`, title: `$${v.name}`, description: v.description }, v.secret ? secretButtons(`env:${v.name}`, "value", `$${v.name}`, v.status) : note("plain value")),
        ui.col({ gap: 6, pl: 4, pb: 6, w: "full" }, [kit.folded(`env:${v.name}`, "Who may use it", () => [kit.grid(`env:${v.name}`, state.envCapabilities ?? [])])]),
      ])) : note("No env vars yet. Ask your agent to add one, e.g. “add HF_TOKEN for Hugging Face downloads”."),
    ]
  },
  footnote: "allow runs without asking, ask shows a prompt each time, deny skips the value (the command still runs). “· x” is inherited.",
}

const SERVICES: Record<string, ServiceSpec> = {
  github: GITHUB, atlassian: ATLASSIAN, aws: AWS, azure: AZURE, google: GOOGLE, huggingface: HUGGINGFACE, m365: M365,
  machine: MACHINE, migadu: MIGADU, rhythms: RHYTHMS, runpod: RUNPOD,
}

/** Registers this plugin's tab and, when it holds the newest copy of this file, draws Settings › Accounts. */
export function setupAccounts(ctx: WindowContext, plugin: AccountsPlugin): void {
  const Contracts = ctx.GetService("Contracts")
  const Server = ctx.GetService("Server")
  const Toast = ctx.GetService("Toast")
  const Dialog = ctx.GetService("Dialog")
  const System = ctx.GetService("System")
  const Workspace = ctx.GetService("Workspace")
  const App = ctx.GetService("App")
  let alive = true
  ctx.Disposing.Connect(() => { alive = false })
  openUrl = url => System.OpenExternal(url)

  Contracts.Register<Registration>(REGISTRY, { kit: ACCOUNTS_KIT, plugin: ctx.id, service: plugin.service, rpcId: plugin.rpcId, title: plugin.title, icon: plugin.icon })
  const registered = () => Contracts.List<Registration>(REGISTRY).filter(item => item && typeof item.service === "string")
  const owner = () => [...registered()].sort((a, b) => b.kit - a.kit || (a.plugin < b.plugin ? -1 : a.plugin > b.plugin ? 1 : 0))[0]?.plugin === ctx.id

  // ---- Per service: its state from the server part ------------------------------------------------------------------
  interface Tab { state?: State; error?: string; loading: boolean; at: number }
  const tabs = new Map<string, Tab>()
  const ui_ = new Map<string, { scope: string; group: string; open: boolean }>()
  const changed = ctx.CreateSignal()
  let active: string | undefined
  let showAll = false
  let lastRender = 0
  const tabOf = (service: string) => { let tab = tabs.get(service); if (!tab) { tab = { loading: false, at: 0 }; tabs.set(service, tab) } return tab }
  const services = () => {
    const seen = new Map<string, Registration>()
    for (const item of registered()) if (!seen.has(item.service)) seen.set(item.service, item)
    return [...seen.values()].sort((a, b) => a.title.localeCompare(b.title))
  }

  async function rpc<T>(reg: Registration, method: string, input: object = {}): Promise<T> {
    const res = await Server.RpcAsync(reg.rpcId, method, input)
    if (!res.ok) throw new Error(res.json?.message ?? res.json?.error?.message ?? res.error ?? `HTTP ${res.status}`)
    const json = res.json as { output?: unknown } | undefined
    return (json && typeof json === "object" && "output" in json ? json.output : json) as T
  }
  async function refresh(reg: Registration) {
    const tab = tabOf(reg.service)
    if (tab.loading) return
    tab.loading = true
    try {
      const next = await rpc<State>(reg, "state", {})
      const same = next.fingerprint && next.fingerprint === tab.state?.fingerprint
      tab.state = next; tab.error = undefined
      if (!same) changed.Fire()
    } catch (cause) { const was = tab.error; tab.error = message(cause); if (was !== tab.error) changed.Fire() }
    finally { tab.loading = false; tab.at = Date.now() }
  }
  function helpers(reg: Registration): Helpers {
    return {
      call: async <T,>(method: string, input: object = {}, success?: string) => {
        try {
          const result = await rpc<T>(reg, method, input)
          if (success) Toast.Success(success)
          return result
        } catch (cause) {
          const text = message(cause)
          if (/now revision/.test(text)) Toast.Error("Permissions changed elsewhere; reloaded")
          else Toast.Error(reg.title, text)
          return undefined
        } finally { await refresh(reg) }
      },
      prompt: async (title, body, options = {}) => (await Dialog.PromptAsync({ title, ...(body && { body }), ...options })) ?? undefined,
      select: async (title, options, body) => (await Dialog.SelectAsync({ title, options, ...(body && { body }) })) ?? undefined,
      confirm: (title, body, confirmLabel) => Dialog.ConfirmAsync({ title, body, ...(confirmLabel && { confirmLabel, destructive: true }) }),
      copy: text => { System.CopyText(text); Toast.Info("Copied") },
      open: url => System.OpenExternal(url),
      toast: (title, description, error) => error ? Toast.Error(title, description) : Toast.Success(title, description),
    }
  }

  // ---- Export and import: the server part writes and reads the encrypted file --------------------------------------
  async function exportBundle(reg: Registration, h: Helpers) {
    const passphrase = await h.prompt(`Export ${reg.title} accounts`, "Accounts, agent permissions and logins in one encrypted file, saved in your Downloads folder. Choose a passphrase of 10 or more characters; it is needed to import.", { secret: true })
    if (!passphrase) return
    if ([...passphrase].length < 10) { h.toast("Passphrase too short", "Use 10 or more characters.", true); return }
    const again = await h.prompt("Repeat the passphrase", undefined, { secret: true })
    if (again === undefined) return
    if (again !== passphrase) { h.toast("The passphrases differ", undefined, true); return }
    const result = await h.call<{ path?: string; name: string; counts: { accounts: number; secrets: number } }>("exportBundle", { passphrase, save: true })
    if (!result) return
    h.toast("Exported", `${result.counts.accounts} accounts, ${result.counts.secrets} logins/keys → ${result.path ?? result.name}`)
    if (result.path) System.Reveal(result.path)
  }
  async function importBundle(reg: Registration, h: Helpers) {
    const picked = await Workspace.PickFileAsync({ title: `Import ${reg.title} accounts`, extensions: ["ocbundle", "json"] }).catch(() => null)
    const path = picked?.[0] ?? await h.prompt(`Import ${reg.title} accounts`, "The .ocbundle file's full path on the computer OpenCode's server runs on.", { placeholder: "~/Downloads/accounts.ocbundle" })
    if (!path) return
    const passphrase = await h.prompt("Bundle passphrase", "Nothing changes until you choose how to import.", { secret: true })
    if (!passphrase) return
    const preview = await h.call<{ createdAt: string; accounts?: { status: string }[]; machines?: { status: string }[]; env?: { status: string }[]; secrets: number; permissionEntities: number }>("previewImport", { path, passphrase })
    if (!preview) return
    const items = [...(preview.accounts ?? []), ...(preview.machines ?? []), ...(preview.env ?? [])]
    const by = (status: string) => items.filter(item => item.status === status).length
    const body = `Exported ${new Date(preview.createdAt).toLocaleString()}. ${by("added")} new, ${by("changed")} changed, ${by("unchanged")} the same${by("local-only") ? `, ${by("local-only")} only here` : ""}; ${preview.secrets} logins/keys, permissions for ${preview.permissionEntities} entries.`
    const mode = await h.select(`Import ${reg.title} accounts`, [
      { value: "merge", label: "Merge", description: "Add and update; keep everything else" },
      { value: "replace", label: "Replace", description: "Make this install match the file (removes what is only here)" },
    ], body)
    if (!mode) return
    if (mode === "replace" && !(await h.confirm("Replace accounts?", "Accounts, logins and permissions that are only on this install are deleted.", "Replace"))) return
    await h.call("applyImport", { path, passphrase, mode }, "Imported")
  }

  // ---- Drawing --------------------------------------------------------------------------------------------------------
  function grid(reg: Registration, spec: ServiceSpec, state: State, entity: string, capabilities: string[], h: Helpers): UiNode {
    const agents = [
      { label: "Any agent", agent: "*" },
      ...state.agents.filter(agent => showAll || capabilities.some(capability => state.cells[entity]?.[agent.id]?.[capability])).map(agent => ({ label: agent.name, agent: agent.id })),
    ]
    const cell = (agent: string, capability: string) => {
      const own = state.cells[entity]?.[agent]?.[capability]
      const shown = inherited(state, entity, capability, agent)
      return ui.select({
        w: 120, value: own ?? "",
        options: [{ value: "", label: `· ${own ? fallback(state, entity, capability, agent) : shown}` },
          { value: "allow", label: "allow" }, { value: "ask", label: "ask" }, { value: "deny", label: "deny" }],
        onChange: event => void h.call("setCells", { expectedRevision: state.revision, changes: [{ entity, capability, effect: (event.value || null) as Effect | null, agent }] }),
      })
    }
    return ui.col({ gap: 4, w: "full" }, [
      ui.row({ gap: 8, align: "center" }, [ui.box({ w: 160 }, []), ...agents.map(item => ui.text(item.label, { size: 12, weight: "medium", w: 120, truncate: true }))]),
      ...capabilities.map(capability => ui.row({ gap: 8, align: "center" }, [
        ui.text(labelOf(spec, capability), { size: 12, w: 160, truncate: true }),
        ...agents.map(item => cell(item.agent, capability)),
      ])),
    ])
  }

  function kitFor(reg: Registration, spec: ServiceSpec, state: State, h: Helpers): Kit {
    return {
      grid: (entity, capabilities) => grid(reg, spec, state, entity, capabilities, h),
      folded: (key, title, build) => {
        const id = `${reg.service}:${key}`
        let p = ui_.get(id)
        if (!p) { p = { scope: "", group: "", open: false }; ui_.set(id, p) }
        const picks = p
        return ui.collapsible({ title, open: picks.open, size: "small", ghost: true, onToggle: event => { picks.open = !!event.open; changed.Fire() } }, picks.open ? build() : [])
      },
    }
  }

  function accountRows(reg: Registration, spec: ServiceSpec, state: State, account: Account, h: Helpers): UiNode[] {
    const key = `${reg.service}:${account.id}`
    let picks = ui_.get(key)
    if (!picks) { picks = { scope: "", group: Object.keys(state.groups ?? spec.groups ?? {})[0] ?? "", open: false }; ui_.set(key, picks) }
    const p = picks
    const remove = async () => {
      if (await h.confirm(`Remove ${account.id}?`, spec.removes, "Remove")) await h.call("removeAccount", { id: account.id }, `Removed ${account.id}`)
    }
    const buttons = [...spec.actions(account, h), { text: "", icon: "trash" as IconName, run: remove }]
    const isDefault = spec.defaultable && (state.accounts?.length ?? 0) > 1
      ? [ui.switch({ checked: !!account.isDefault, label: "Default", onChange: event => void h.call("setDefault", { id: event.checked ? account.id : null }) })] : []
    const control = ui.row({ gap: 6, align: "center" }, [...isDefault, ...buttons.map(action => action.text
      ? ui.button({ text: action.text, size: "small", variant: action.variant ?? "ghost", ...(action.icon && { icon: action.icon }), onPress: () => void action.run() })
      : ui.iconButton({ icon: action.icon!, label: `Remove ${account.id}`, size: "small", variant: "ghost", onPress: () => void action.run() }))])
    const scopes = [{ value: "", label: "Whole account" }, ...(spec.scopes?.(account) ?? [])]
    const groups = state.groups ?? spec.groups ?? {}
    const capabilities = Object.keys(groups).length ? groups[p.group] ?? Object.values(groups)[0] ?? [] : state.capabilities ?? Object.keys(state.defaults)
    const entity = p.scope ? `${account.id}@${p.scope}` : account.id
    const redraw = () => changed.Fire()
    return [
      ui.settingsRow({ id: `${reg.service}-${account.id}`, title: account.id, description: spec.summary(account) }, control),
      ui.col({ gap: 6, pl: 4, pb: 6, w: "full" }, [
        ...(spec.details?.(account, h) ?? []),
        ui.collapsible({ title: "Who may do what", open: p.open, size: "small", ghost: true, onToggle: event => { p.open = !!event.open; redraw() } }, p.open ? [
          ui.row({ gap: 8, align: "center", wrap: true }, [
            ...(scopes.length > 1 ? [ui.select({ w: 200, value: p.scope, options: scopes, onChange: event => { p.scope = event.value ?? ""; redraw() } })] : []),
            ...(Object.keys(groups).length > 1 ? [ui.select({ w: 160, value: p.group, options: Object.keys(groups).map(name => ({ value: name, label: name })), onChange: event => { p.group = event.value ?? p.group; redraw() } })] : []),
            ...(p.scope ? [note("Unset cells follow the whole account.")] : []),
          ]),
          grid(reg, spec, state, entity, capabilities, h),
        ] : []),
      ]),
    ]
  }

  function serviceBody(reg: Registration): UiNode {
    const tab = tabOf(reg.service)
    const spec = SERVICES[reg.service] ?? generic(reg.title)
    const h = helpers(reg)
    if (!tab.state) return tab.error
      ? note(`${reg.title} is not answering: ${tab.error}. Is ${reg.plugin} enabled on this server?`, "status-danger")
      : ui.loader({})
    const state = tab.state
    const accounts = state.accounts ?? []
    const requests = state.requests ?? []
    return ui.col({ gap: 12, w: "full" }, [
      ui.row({ gap: 6, align: "center", wrap: true }, [
        note(spec.intro), ui.spacer(),
        ...(spec.add ? [ui.button({ text: "Add account", size: "small", variant: "contrast", icon: "plus", onPress: () => void spec.add!(h) })] : []),
        ui.button({ text: "Import…", size: "small", variant: "ghost", icon: "download", onPress: () => void importBundle(reg, h) }),
        ui.button({ text: "Export…", size: "small", variant: "ghost", icon: "cloud-upload", onPress: () => void exportBundle(reg, h) }),
        ui.iconButton({ icon: "refresh", label: "Refresh", size: "small", variant: "ghost", onPress: () => void refresh(reg) }),
      ]),
      ...(requests.length ? [ui.settingsList({ title: "Agents are asking" }, requests.map(request => ui.settingsRow({ id: `request-${request.id}`, title: request.label, description: request.purpose || request.entity },
        ui.row({ gap: 6, align: "center" }, [
          ...(spec.provide ? [ui.button({ text: "Enter", size: "small", variant: "contrast", icon: "lock", onPress: () => void spec.provide!(request, h) })] : []),
          ui.button({ text: "Dismiss", size: "small", variant: "ghost", onPress: () => void h.call("dismissRequest", { id: request.id }) }),
        ]))))] : []),
      ui.settingsList({ title: "Settings" }, [
        ...(spec.settings?.(state, h) ?? []),
        ui.settingsRow({ id: `${reg.service}-showall`, title: "Show every agent in permissions", description: "Otherwise only agents with their own settings get a column next to Any agent." },
          ui.switch({ checked: showAll, label: "Show every agent", onChange: event => { showAll = !!event.checked; changed.Fire() } })),
      ]),
      ...(spec.body ? spec.body(state, h, kitFor(reg, spec, state, h)) : [accounts.length
        ? ui.settingsList({ title: "Accounts" }, accounts.flatMap(account => accountRows(reg, spec, state, account, h)))
        : note(`No accounts yet. Click Add account, or ask your agent, e.g. “add my work ${reg.title} account”.`)]),
      ...(spec.footnote ? [note(`Permissions: ${spec.footnote}`)] : [note("Permissions: allow runs without asking, ask shows a prompt each time, deny refuses. “· x” is inherited.")]),
    ])
  }

  let page: Contribution | undefined
  function updatePage() {
    if (owner() && !page) {
      page = ctx.AddSettingsPage({
        id: "accounts", title: "Accounts", icon: "user",
        description: "Accounts your agents can act as, and who may do what. Agents use them from their own shell and never see the secrets.",
        entries: [{ id: "accounts", title: "Accounts", description: "Sign-in and agent permissions for GitHub, AWS, Azure, Google, Atlassian, Microsoft 365, Hugging Face, RunPod, Migadu, Rhythms and machines", keywords: "accounts sign in login token permissions github aws amazon ec2 azure google atlassian jira confluence m365 microsoft huggingface runpod migadu rhythms machines ssh export import oc-github oc-aws oc-azure" }],
        render: view => {
          lastRender = Date.now()
          const list = services()
          if (!active || !list.some(item => item.service === active)) active = list[0]?.service
          const reg = list.find(item => item.service === active)
          if (reg && !tabOf(reg.service).state && !tabOf(reg.service).loading) task.defer(() => void refresh(reg))
          return view.Memo("accounts", `${changed.Version()}:${active}:${list.map(item => item.service).join(",")}:${view.dark}`, () => ui.col({ gap: 12, w: "full" }, [
            ...(list.length > 1 ? [ui.tabs({ items: list.map(item => ({ id: item.service, label: item.title, icon: item.icon as IconName })), value: active ?? "", variant: "underline",
              onChange: event => { active = event.value; const next = list.find(item => item.service === active); if (next) void refresh(next); changed.Fire() } })] : []),
            reg ? serviceBody(reg) : note("No account plugins are loaded."),
          ]))
        },
      })
    } else if (!owner() && page) { page.Withdraw(); page = undefined }
    page?.Refresh()
  }
  Contracts.RegistryChanged(REGISTRY).Connect(() => updatePage())
  task.defer(() => updatePage())

  // While the page is open, keep the open tab current (faster while a sign-in code is on screen).
  task.spawn(async () => {
    while (alive) {
      await task.wait(SIGNIN_POLL_S)
      if (!page || !active) continue
      const route = App.Route()
      if (!(route.kind === "settings" && route.settingsPage?.includes("accounts")) && Date.now() - lastRender > 10_000) continue
      const reg = services().find(item => item.service === active)
      if (!reg) continue
      const tab = tabOf(reg.service)
      const waiting = tab.state?.accounts?.some(account => account.signIn?.status === "waiting")
      if (Date.now() - tab.at >= (waiting ? SIGNIN_POLL_S : POLL_S) * 1000) await refresh(reg)
    }
  })
}
