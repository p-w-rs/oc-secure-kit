// The OpenCode TUI's view of an oc-* plugin: what its Settings page and panel are in OpenCode
// Desktop, for the terminal. One slash command (/machines, /github, …) opens a menu of the
// plugin's accounts or machines, what each can do (sign in, enter a token, permissions, …), what
// agents are waiting for, and export and import. Secrets are typed into a masked field and go
// straight to the plugin's server part, as in the desktop app; the agent only learns that they
// are set.
//
// The source of truth is oc-secure-kit/tui/admin.tsx. Each plugin carries a copy as
// plugin/tui-admin.tsx (oc-secure-kit's `pixi run sync-tui` writes them; `--check` compares), and
// describes itself in plugin/tui.tsx. Only the TUI loads these files: the desktop app and the
// server part never import them.
import { Plugin } from "@opencode/plugin/tui"
import { onCleanup, createSignal } from "solid-js"
import { spawn } from "node:child_process"
import { mkdir, readFile, writeFile } from "node:fs/promises"
import { homedir } from "node:os"
import { join, resolve } from "node:path"

// OpenTUI's elements, for the type checker (the TUI provides them at run time).
declare module "solid-js" {
  namespace JSX {
    interface IntrinsicElements {
      box: Record<string, unknown>
      text: Record<string, unknown>
    }
  }
}

type Context = Parameters<Parameters<typeof Plugin.define>[0]["setup"]>[0]
type Json = Record<string, any>
export type Effect = "allow" | "ask" | "deny"

/** A plugin's RPC contract (plugin/rpc.ts): its id and JSON Schema per method. */
export interface RpcDefinition {
  readonly id: string
  readonly methods: Readonly<Record<string, { readonly input: unknown; readonly output: unknown }>>
  readonly events: Readonly<Record<string, unknown>>
}

/** One entry of a menu. */
export interface Item {
  readonly title: string
  readonly description?: string
  readonly category?: string
  readonly disabled?: boolean
  /** Runs it; returns true to leave the menu afterwards. */
  readonly run: (admin: Admin) => unknown | Promise<unknown>
}

/** Permission rows of one entity (an account, a machine, an env var). */
export interface PermissionSpec {
  readonly entity: string
  readonly title: string
  /** Capability groups shown one at a time (GitHub: read/write, PRs, …). */
  readonly groups: Readonly<Record<string, readonly string[]>>
  readonly labels?: Readonly<Record<string, string>>
}

export interface Options<State extends Json> {
  /** The TUI plugin's id, e.g. "oc-machine.tui". */
  readonly id: string
  /** "Machines", "GitHub", …: titles and toasts. */
  readonly title: string
  /** The slash command (without the slash) and its aliases. */
  readonly slash: string
  readonly aliases?: readonly string[]
  readonly description: string
  readonly rpc: RpcDefinition
  /** The main menu for the plugin's current state. */
  readonly menu: (state: State, admin: Admin) => readonly Item[]
  /** Pending requests in the state (agents waiting for a secret): their entry, for the toast and the menu. */
  readonly requests?: (state: State, admin: Admin) => readonly (Item & { readonly id: string })[]
  /** Export and import of the plugin's encrypted bundle (exportBundle, previewImport, applyImport). */
  readonly bundle?: boolean
}

// The client rejects a failed call with a plain { type, message } object, not an Error.
const message = (error: unknown) => (error instanceof Error ? error.message
  : error && typeof error === "object" && typeof (error as { message?: unknown }).message === "string" ? (error as { message: string }).message
  : String(error)).replace(/^.*?Error: /, "")
const SECRET_FIELDS = /^(token|key|secret|password|passphrase|value)$/i

/** Opens a link in the browser of this computer. */
export function openLink(url: string) {
  try {
    const command = process.platform === "darwin" ? "open" : process.platform === "win32" ? "explorer" : "xdg-open"
    spawn(command, [url], { detached: true, stdio: "ignore" }).unref()
    return true
  } catch {
    return false
  }
}

/** What a menu entry can do: call the plugin, ask the user, show results. */
export class Admin {
  #state: Json | undefined
  constructor(readonly context: Context, readonly options: Options<any>) {}

  get state() { return this.#state }

  /** The current session, for "this session" permission rows. */
  sessionID(): string | undefined {
    const route = this.context.ui.router.current()
    return route.type === "session" ? route.sessionID : undefined
  }

  /** Calls a method of the plugin's server part. */
  async call(method: string, input: Json = {}): Promise<any> {
    const api = (this.context.client as any).rpc(this.options.rpc)
    return await api[method](input)
  }

  /** Calls and reports a failure as a toast; undefined then. */
  async try(method: string, input: Json = {}, success?: string): Promise<any> {
    try {
      const result = await this.call(method, input)
      if (success) this.toast(success, "success")
      return result ?? {}
    } catch (error) {
      this.toast(message(error), "error")
      return undefined
    }
  }

  async refresh(): Promise<Json | undefined> {
    const schema = this.options.rpc.methods.state?.input as Json | undefined
    const id = this.sessionID()
    const input = schema?.properties?.sessionID && id ? { sessionID: id } : {}
    try {
      this.#state = await this.call("state", input)
    } catch (error) {
      this.toast(`${this.options.title} did not answer: ${message(error)}`, "error")
      this.#state = undefined
    }
    return this.#state
  }

  toast(text: string, variant: "info" | "success" | "warning" | "error" = "info", duration?: number) {
    this.context.ui.toast.show({ title: this.options.title, message: text, variant, ...(duration && { duration }) })
  }

  select<T>(title: string, options: readonly { title: string; value: T; description?: string; category?: string; disabled?: boolean }[], current?: T) {
    return this.context.ui.dialog.select<T>({ title, options, ...(current !== undefined && { current }) })
  }

  prompt(title: string, opts: { description?: string; placeholder?: string; value?: string } = {}) {
    return this.context.ui.dialog.prompt({ title, ...opts })
  }

  async confirm(title: string, text: string, confirm = "Yes") {
    return (await this.context.ui.dialog.confirm({ title, message: text, label: { confirm, cancel: "Cancel" } })) === true
  }

  alert(title: string, text: string) {
    return this.context.ui.dialog.alert({ title, message: text })
  }

  /** A secret typed into a masked field (pasting works too); undefined when cancelled. */
  secret(title: string, description?: string): Promise<string | undefined> {
    const context = this.context
    return new Promise(done => {
      let settled = false
      const finish = (value: string | undefined) => {
        if (settled) return
        settled = true
        context.ui.dialog.clear()
        done(value)
      }
      const Field = () => {
        const [value, setValue] = createSignal("")
        const keys = context.renderer.keyInput
        const onKey = (key: any) => {
          key.stopPropagation?.()
          key.preventDefault?.()
          if (key.name === "return" || key.name === "enter") finish(value() || undefined)
          else if (key.name === "escape") finish(undefined)
          else if (key.name === "backspace") setValue(text => text.slice(0, -1))
          else if (key.ctrl && key.name === "u") setValue("")
          else if (!key.ctrl && !key.meta && typeof key.sequence === "string" && key.sequence.length === 1 && key.sequence >= " ") setValue(text => text + key.sequence)
        }
        const onPaste = (event: any) => {
          event.stopPropagation?.()
          event.preventDefault?.()
          const text = new TextDecoder().decode(event.bytes).replace(/[\r\n]+$/, "")
          setValue(previous => previous + text)
        }
        keys.on("keypress", onKey)
        keys.on("paste", onPaste)
        onCleanup(() => {
          keys.off("keypress", onKey)
          keys.off("paste", onPaste)
        })
        return (
          <box flexDirection="column" paddingLeft={2} paddingRight={2} paddingTop={1} paddingBottom={1} gap={1}>
            <text fg={context.theme.text.base}>{title}</text>
            {description ? <text fg={context.theme.text.base}>{description}</text> : null}
            <text fg={context.theme.text.base}>{() => (value() ? "•".repeat(Math.min(value().length, 48)) : "(type or paste it; nothing is shown)")}</text>
            <text fg={context.theme.text.base}>Enter saves · Esc cancels · Ctrl-U clears</text>
          </box>
        )
      }
      context.ui.dialog.show(() => <Field />, () => finish(undefined))
    })
  }

  /** Asks for a method's input, field by field, from its JSON Schema. */
  async form(method: string, title: string, fixed: Json = {}, labels: Record<string, string> = {}): Promise<Json | undefined> {
    const schema = this.options.rpc.methods[method]?.input as Json | undefined
    const properties: Record<string, Json> = schema?.properties ?? {}
    const required: string[] = schema?.required ?? []
    const input: Json = { ...fixed }
    for (const [name, field] of Object.entries(properties)) {
      if (name in input || name === "sessionID" || name === "expectedRevision") continue
      const label = `${title}: ${labels[name] ?? name}`
      const optional = !required.includes(name)
      const types: string[] = Array.isArray(field.type) ? field.type : field.type ? [field.type] : []
      if (Array.isArray(field.enum)) {
        const choices = field.enum.filter((value: unknown) => value !== null).map((value: unknown) => ({ title: String(value), value }))
        if (optional) choices.push({ title: "(leave as it is)", value: undefined })
        const value = await this.select<unknown>(label, choices)
        if (value === undefined && !optional) return undefined
        if (value !== undefined) input[name] = value
      } else if (types.includes("boolean")) {
        const value = await this.select<boolean | undefined>(label, [
          { title: "yes", value: true }, { title: "no", value: false }, ...(optional ? [{ title: "(leave as it is)", value: undefined }] : []),
        ])
        if (value !== undefined) input[name] = value
      } else if (types.includes("array")) {
        const text = await this.prompt(label, { description: `Several, separated by commas${optional ? " (empty: none)" : ""}` })
        if (text === undefined) return undefined
        const values = text.split(",").map(part => part.trim()).filter(Boolean)
        if (values.length) input[name] = values
        else if (!optional) return undefined
      } else {
        const secret = SECRET_FIELDS.test(name)
        const text = secret ? await this.secret(label) : await this.prompt(label, { ...(optional && { description: "Optional: empty leaves it unset" }) })
        if (text === undefined) return undefined
        if (text.trim()) input[name] = secret ? text : text.trim()
        else if (types.includes("null")) input[name] = null
        else if (!optional) {
          this.toast(`${labels[name] ?? name} is needed`, "warning")
          return undefined
        }
      }
    }
    return input
  }

  /**
   * A browser sign-in: opens the page, shows the link (and the code to type there, for device
   * sign-ins) and waits until the plugin reports the account signed in. `account(state)` finds
   * the account in a fresh state; `complete` offers pasting the address the browser ended on.
   */
  async signIn(id: string, started: Json | undefined, opts: { account: (state: Json) => Json | undefined; complete?: boolean } ) {
    if (!started) return
    const url: string | undefined = started.url ?? started.verificationUri
    const code: string | undefined = started.userCode ?? started.code
    if (url) openLink(url)
    const context = this.context
    const admin = this
    await new Promise<void>(done => {
      let settled = false
      const finish = () => {
        if (settled) return
        settled = true
        context.ui.dialog.clear()
        done()
      }
      const Waiting = () => {
        const [status, setStatus] = createSignal("waiting for you to finish in the browser…")
        const timer = setInterval(async () => {
          const state = await admin.refresh()
          const account = state && opts.account(state)
          const signIn = account?.signIn
          if (account && !signIn && (account.signedIn || account.login || account.who)) {
            admin.toast(`Signed in${account.login || account.who ? ` as ${account.login ?? account.who}` : ""}`, "success")
            finish()
          } else if (signIn?.status === "failed") {
            setStatus(`sign-in failed: ${signIn.error ?? "unknown error"}`)
          } else if (account && !signIn) {
            finish()
          }
        }, 1500)
        const keys = context.renderer.keyInput
        const onKey = async (key: any) => {
          key.stopPropagation?.()
          key.preventDefault?.()
          if (key.name === "escape") {
            await admin.try("cancelSignIn", { id })
            finish()
          } else if (key.name === "return" && url) openLink(url)
          else if (key.name === "p" && opts.complete) {
            keys.off("keypress", onKey)
            const pasted = await admin.prompt("The address the browser ended on", { description: "Copy it from the browser's address bar after signing in" })
            if (pasted) await admin.try("completeSignIn", { id, url: pasted.trim() })
            finish()
          }
        }
        keys.on("keypress", onKey)
        onCleanup(() => {
          clearInterval(timer)
          keys.off("keypress", onKey)
        })
        return (
          <box flexDirection="column" paddingLeft={2} paddingRight={2} paddingTop={1} paddingBottom={1} gap={1}>
            <text fg={context.theme.text.base}>{`${admin.options.title}: sign in to ${id}`}</text>
            {code ? <text fg={context.theme.text.base}>{`Code to enter on the page: ${code}`}</text> : null}
            {url ? <text fg={context.theme.text.base}>{url}</text> : null}
            <text fg={context.theme.text.base}>{status}</text>
            <text fg={context.theme.text.base}>{`Enter opens the page again${opts.complete ? " · p pastes the address you ended on" : ""} · Esc stops`}</text>
          </box>
        )
      }
      context.ui.dialog.show(() => <Waiting />, finish)
    })
  }

  /** The permission table of one entity: a capability, then a row (any agent, an agent, this session), then the effect. */
  async permissions(spec: PermissionSpec, inherited: (state: any, entity: string, capability: string, agent: string) => Effect) {
    const label = (capability: string) => spec.labels?.[capability] ?? capability
    const groups = Object.entries(spec.groups).filter(([, capabilities]) => capabilities.length)
    let group = groups.length === 1 ? groups[0]![0] : undefined
    for (;;) {
      if (!group) {
        group = await this.select<string>(`Permissions: ${spec.title}`, groups.map(([name, capabilities]) => ({ title: name, value: name, description: capabilities.map(label).join(", ") })))
        if (!group) return
      }
      const state = await this.refresh()
      if (!state) return
      const capabilities = spec.groups[group] ?? []
      const capability = await this.select<string>(`Permissions: ${spec.title} · ${group}`, capabilities.map(capability => ({
        title: label(capability), value: capability,
        description: `any agent: ${state.cells?.[spec.entity]?.["*"]?.[capability] ?? `${inherited(state, spec.entity, capability, "*")} (default)`}`,
      })))
      if (!capability) {
        if (groups.length === 1) return
        group = undefined
        continue
      }
      const rows: { title: string; value: string; description: string }[] = [
        { title: "Any agent", value: "agent:*", description: state.cells?.[spec.entity]?.["*"]?.[capability] ?? `inherits ${inherited(state, spec.entity, capability, "*")}` },
        ...(state.agents ?? []).map((agent: Json) => ({
          title: agent.name, value: `agent:${agent.id}`,
          description: state.cells?.[spec.entity]?.[agent.id]?.[capability] ?? `inherits ${inherited(state, spec.entity, capability, agent.id)}`,
        })),
        ...(state.session ? [{ title: "This session only", value: "session", description: state.session.cells?.[spec.entity]?.[capability] ?? "no override" }] : []),
      ]
      const row = await this.select<string>(`${spec.title} · ${label(capability)}: for whom?`, rows)
      if (!row) continue
      const effect = await this.select<Effect | "inherit">(`${spec.title} · ${label(capability)} · ${rows.find(item => item.value === row)?.title}`, [
        { title: "allow", value: "allow", description: "the agent just does it" },
        { title: "ask", value: "ask", description: "OpenCode asks you each time" },
        { title: "deny", value: "deny", description: "never" },
        { title: "inherit", value: "inherit", description: "no setting of its own" },
      ])
      if (!effect) continue
      const change = { entity: spec.entity, capability, effect: effect === "inherit" ? null : effect, ...(row === "session" ? { session: true } : { agent: row.slice("agent:".length) }) }
      const sessionID = this.sessionID()
      await this.try("setCells", { expectedRevision: state.revision ?? 0, ...(sessionID && { sessionID }), changes: [change] }, `${label(capability)}: ${effect}`)
    }
  }

  /** Writes the encrypted bundle to ~/Downloads (or the home folder). */
  async exportBundle() {
    const passphrase = await this.secret("Passphrase for the bundle", "It encrypts the bundle; you need it to import it again.")
    if (!passphrase) return
    const again = await this.secret("The same passphrase again")
    if (again !== passphrase) return this.toast("The passphrases differ: nothing exported", "warning")
    const result = await this.try("exportBundle", { passphrase })
    if (!result?.content) return
    const folder = join(homedir(), "Downloads")
    const target = join(await mkdir(folder, { recursive: true }).then(() => folder, () => homedir()), result.name ?? `${this.options.rpc.id}.ocbundle`)
    await writeFile(target, result.content, { mode: 0o600 })
    this.toast(`Exported to ${target}`, "success", 8000)
  }

  async importBundle() {
    const path = await this.prompt("Bundle to import", { description: "The .ocbundle file's path", placeholder: join(homedir(), "Downloads") })
    if (!path) return
    let content: string
    try { content = await readFile(resolve(path.replace(/^~(?=\/|$)/, homedir())), "utf8") }
    catch (error) { return this.toast(`Cannot read ${path}: ${message(error)}`, "error") }
    const passphrase = await this.secret("The bundle's passphrase")
    if (!passphrase) return
    const preview = await this.try("previewImport", { content, passphrase })
    if (!preview) return
    const entries = Object.entries(preview).filter(([key]) => !["createdAt", "plugin"].includes(key))
      .map(([key, value]) => `${key}: ${Array.isArray(value) ? value.map((item: Json) => item.id ? `${item.id} (${item.status})` : JSON.stringify(item)).join(", ") || "none" : value}`)
    const mode = await this.select<"merge" | "replace">(`Import (made ${preview.createdAt ?? "?"})`, [
      { title: "merge", value: "merge", description: "add and update; keep what is not in the bundle" },
      { title: "replace", value: "replace", description: "make it exactly the bundle" },
    ])
    if (!mode) return
    if (!await this.confirm("Import", `${entries.join("\n")}\n\nImport it (${mode})?`, "Import")) return
    await this.try("applyImport", { content, passphrase, mode }, "Imported")
  }

  /** The plugin's menu, until the user leaves it. */
  async open() {
    for (;;) {
      const state = await this.refresh()
      if (!state) return
      const items: Item[] = [
        ...(this.options.requests?.(state, this) ?? []).map(item => ({ ...item, category: "Waiting for you" })),
        ...this.options.menu(state, this),
        ...(this.options.bundle ? [
          { title: "Export…", description: "everything, encrypted with a passphrase, to ~/Downloads", category: "Move to another computer", run: () => this.exportBundle() },
          { title: "Import…", description: "a bundle exported from another computer", category: "Move to another computer", run: () => this.importBundle() },
        ] : []),
      ]
      const index = await this.select<number>(this.options.title, items.map((item, at) => ({
        title: item.title, value: at, ...(item.description && { description: item.description }),
        ...(item.category && { category: item.category }), ...(item.disabled && { disabled: true }),
      })))
      if (index === undefined) return
      const item = items[index]
      if (!item) return
      try {
        if (await item.run(this) === true) return
      } catch (error) {
        this.toast(message(error), "error")
      }
    }
  }
}

/** The TUI plugin: the slash command, a palette entry, and a toast when an agent waits for a secret. */
export function define<State extends Json>(options: Options<State>) {
  return Plugin.define({
    id: options.id,
    setup(context) {
      const admin = new Admin(context, options)
      let busy = false
      const open = async () => {
        if (busy) return
        busy = true
        try { await admin.open() } finally { busy = false }
      }
      context.keymap.layer(() => ({
        mode: "global",
        commands: [{
          id: `${options.id}.open`,
          title: options.title,
          description: options.description,
          group: "Plugins",
          palette: true,
          slash: { name: options.slash, ...(options.aliases?.length && { aliases: [...options.aliases] }) },
          run: () => { void open() },
        }],
      }))
      if (!options.requests) return
      // Agents ask for secrets they must not see: say so, once per request.
      const seen = new Set<string>()
      const watch = setInterval(async () => {
        if (busy) return
        let state: Json
        try { state = await admin.call("state", {}) } catch { return }
        for (const item of options.requests!(state as State, admin)) {
          if (seen.has(item.id)) continue
          seen.add(item.id)
          admin.toast(`${item.title}${item.description ? ` (${item.description})` : ""}: type /${options.slash} to enter it`, "warning", 12000)
        }
      }, 5000)
      return () => clearInterval(watch)
    },
  })
}

/** Menu entries every account plugin shares: sign in, the credential, refresh, sign out, default, permissions, remove. */
export function accountItems(account: Json, spec: {
  readonly signIn?: boolean
  readonly device?: boolean
  readonly complete?: boolean
  /** The credential to type in: the method, its field, and how it is called. */
  readonly credential?: { readonly method: string; readonly field: string; readonly title: string; readonly description?: string }
  readonly setDefault?: boolean
  readonly permissions?: Omit<PermissionSpec, "entity" | "title">
  readonly inherited?: (state: any, entity: string, capability: string, agent: string) => Effect
  readonly find?: (state: Json, id: string) => Json | undefined
  readonly extra?: readonly Item[]
}): Item[] {
  const id = account.id as string
  const find = spec.find ?? ((state: Json, wanted: string) => (state.accounts as Json[] | undefined)?.find(item => item.id === wanted))
  const signedIn = !!(account.signedIn ?? account.login ?? account.who)
  const items: Item[] = []
  if (spec.signIn) {
    items.push({
      title: signedIn ? "Sign in again" : "Sign in", description: "in the browser",
      run: async a => a.signIn(id, await a.try("signIn", { id }), { account: state => find(state, id), ...(spec.complete && { complete: true }) }),
    })
  }
  if (spec.device) {
    items.push({
      title: "Sign in with a code", description: "type a code on any device (microsoft.com/devicelogin)",
      run: async a => a.signIn(id, await a.try("signIn", { id, device: true }), { account: state => find(state, id) }),
    })
  }
  if (spec.credential) {
    const credential = spec.credential
    items.push({
      title: `Enter ${credential.title}`, ...(credential.description && { description: credential.description }),
      run: async a => {
        const value = await a.secret(`${credential.title} for ${id}`, credential.description)
        if (value) await a.try(credential.method, { id, [credential.field]: value }, `${credential.title} saved`)
      },
    })
  }
  items.push({ title: "Check again", description: "ask the service who this is and what it may do", run: a => a.try("refresh", { id }, "Checked") })
  if (signedIn) items.push({ title: "Sign out", description: "forget its sign-in on this computer", run: async a => { if (await a.confirm("Sign out", `Sign out of ${id}?`, "Sign out")) await a.try("signOut", { id }, "Signed out") } })
  if (spec.setDefault) {
    items.push(account.isDefault
      ? { title: "Stop being the default", run: a => a.try("setDefault", { id: null }, "No default account") }
      : { title: "Make it the default", description: "agents use it when they do not name one", run: a => a.try("setDefault", { id }, `${id} is the default`) })
  }
  if (spec.permissions && spec.inherited) {
    const permissions = spec.permissions, inherited = spec.inherited
    items.push({ title: "Permissions…", description: "what agents may do with it: allow, ask or deny", run: a => a.permissions({ entity: id, title: id, ...permissions }, inherited) })
  }
  items.push(...(spec.extra ?? []))
  items.push({
    title: "Remove…", description: "delete it with its stored sign-in (nothing changes at the service)",
    run: async a => { if (await a.confirm("Remove", `Remove ${id} and its stored sign-in?`, "Remove")) await a.try("removeAccount", { id }, `Removed ${id}`) },
  })
  return items
}

/** One line about an account: who it is, signed in or not, default, an error. */
export function accountSummary(account: Json, ...more: (string | undefined | false)[]): string {
  const who = account.login ?? account.who ?? account.user ?? account.name ?? account.email
  const signedIn = !!(account.signedIn ?? account.login ?? account.who)
  return [
    who ? `${who}` : undefined,
    account.signIn?.status === "waiting" ? "signing in…" : signedIn ? "signed in" : "not signed in",
    account.isDefault ? "default" : undefined,
    ...more,
    account.error ? `error: ${account.error}` : undefined,
  ].filter(Boolean).join(" · ")
}

/** "Add an account…": the plugin's createAccount, asked field by field. */
export function newAccountItem(labels: Record<string, string> = {}, after?: (admin: Admin, id: string) => unknown | Promise<unknown>): Item {
  return {
    title: "Add an account…", category: "Accounts", description: "a name of your choice (work, personal), then how it signs in",
    run: async admin => {
      const input = await admin.form("createAccount", "New account", {}, { id: "name (e.g. work)", ...labels })
      if (!input) return
      const created = await admin.try("createAccount", input, `Added ${input.id}`)
      if (created && after) await after(admin, input.id)
    },
  }
}

/** An account's submenu as one main-menu entry. */
export function submenu(title: string, description: string | undefined, category: string, items: () => readonly Item[]): Item {
  return {
    title, category, ...(description && { description }),
    run: async admin => {
      const list = items()
      const index = await admin.select<number>(title, list.map((item, at) => ({ title: item.title, value: at, ...(item.description && { description: item.description }), ...(item.disabled && { disabled: true }) })))
      if (index === undefined) return
      await list[index]?.run(admin)
    },
  }
}

/** Settings plugins (oc-enhance, oc-knowhow, oc-pixi): each setting of `state.settings` that `update` accepts. */
export function settingItems(admin: Admin, settings: Json, labels: Record<string, string> = {}, skip: readonly string[] = []): Item[] {
  const schema = admin.options.rpc.methods.update?.input as Json | undefined
  const fields: Record<string, Json> = schema?.properties ?? {}
  return Object.entries(fields).filter(([name]) => name in settings && !skip.includes(name)).map(([name, field]) => {
    const value = settings[name]
    const title = labels[name] ?? name
    if (typeof value === "boolean") {
      return { title: `${value ? "☑" : "☐"} ${title}`, description: value ? "on: Enter turns it off" : "off: Enter turns it on", category: "Settings",
        run: (a: Admin) => a.try("update", { [name]: !value }, `${title}: ${value ? "off" : "on"}`) }
    }
    return {
      title: `${title}: ${String(value) || "(none)"}`, category: "Settings",
      run: async (a: Admin) => {
        let next: unknown
        if (Array.isArray(field.enum)) next = await a.select<unknown>(title, field.enum.map((option: unknown) => ({ title: String(option), value: option })), value)
        else next = await a.prompt(title, { value: String(value ?? "") })
        if (next !== undefined) await a.try("update", { [name]: next }, `${title} saved`)
      },
    }
  })
}
