import type { Redactor } from "./redact.js"
import { processAlive, type RunDir } from "./rundir.js"

/** Native tools that run shell commands. */
export const SHELL_TOOLS = new Set(["shell", "bash"])
const PENDING_MS = 10 * 60_000
/** How long files of commands still running when the plugin unloads are kept. */
const DISPOSE_GRACE_MS = 30 * 60_000
/** At most this long the files of a command moved to the background are kept; its exit normally releases them sooner. */
export const BACKGROUND_MAX_MS = 24 * 60 * 60_000
const BACKGROUND_POLL_MS = 60_000
const RECENT_SHELLS = 256
const MASKED_SHELLS = 512
/** Text about a background command's output: its shell ID (`sh_` + 20 or more letters and digits) or OpenCode's shell output folder. */
const SHELL_MENTION = /\bsh_[0-9A-Za-z]{20,}\b|\/opencode\/shell\//
const SHELL_IDS = /\bsh_[0-9A-Za-z]{20,}\b/g
/**
 * A host notice that brings a background command's output to the model as a message instead of a tool result
 * (OpenCode 2.2: `<shell id="sh_…">`, 2.4: `<background-result kind="shell" id="sh_…">`).
 */
const NOTICE = /<background-result\b|\bsh_[0-9A-Za-z]{20,}\b|\/opencode\/shell\//

/** Who runs a command, and where. */
export interface ShellCaller {
  readonly sessionID: string
  readonly agent?: string
  readonly source?: { type: "tool"; messageID: string; id: string }
  /** The command's `workdir` input, if any (absolute, or relative to the session directory). */
  readonly workdir?: string
}

/** What a plugin supplies to one shell command. */
export interface Supply {
  /** Variables added to that shell's environment. */
  readonly env: Record<string, string>
  /** One-line explanations appended to the result for the agent. */
  readonly notes: string[]
  /** Secret values were supplied, so the command's output is masked. */
  readonly secrets: boolean
  readonly runDir?: RunDir
  /** Extra patterns masked in the output (e.g. tokens the command itself prints). Applied when `secrets` is set. */
  readonly mask?: readonly RegExp[]
  /** Runs after the command, before its run dir is removed (e.g. to save updated credentials). Never throws. */
  readonly onDone?: (status: "completed" | "error") => Promise<void> | void
}

interface Pending { readonly callID: string; readonly supply: Supply; readonly at: number }
interface BeforeEvent { readonly tool: string; readonly sessionID: string; readonly agent: string; readonly messageID: string; readonly id: string; input: unknown }
interface CreateEvent { readonly command: string; env: Record<string, string | undefined> }
interface AfterEvent { readonly tool: string; readonly id: string; readonly input: unknown; readonly status: "completed" | "error"; result?: unknown; error?: unknown }
interface Background { readonly finish: (status: "completed" | "error") => void; pid?: number; readonly timer: ReturnType<typeof setTimeout> }
interface SeenShell { readonly pid?: number; readonly ended?: boolean; readonly exit?: number }
/** A server event about a shell (`shell.created`, `shell.exited`, `shell.deleted`). */
export interface ShellEvent { readonly type: string; readonly data?: unknown }

const field = (input: unknown, name: string) =>
  input && typeof input === "object" && typeof (input as Record<string, unknown>)[name] === "string" ? (input as Record<string, string>)[name] : undefined

/** Appends a note to a native shell result without changing its structure. */
export function appendNote(result: unknown, note: string, plugin: string): unknown {
  if (!result || typeof result !== "object") return result
  const copy = { ...(result as Record<string, unknown>) }
  const line = `[${plugin}] ${note}`
  const join = (text: string) => `${text}${text === "" || text.endsWith("\n") ? "" : "\n"}${line}`
  if (typeof copy.content === "string") copy.content = join(copy.content)
  else if (Array.isArray(copy.content)) {
    const content = [...copy.content]
    const last = content.findLastIndex(part => part && typeof part === "object" && (part as { type?: unknown }).type === "text")
    if (last >= 0) content[last] = { ...content[last], text: join((content[last] as { text: string }).text) }
    else content.push({ type: "text", text: line })
    copy.content = content
  }
  if (copy.output && typeof copy.output === "object" && typeof (copy.output as { output?: unknown }).output === "string") {
    copy.output = { ...(copy.output as object), output: join((copy.output as { output: string }).output) }
  }
  return copy
}

const maskText = (text: string, patterns?: readonly RegExp[]) => {
  if (!patterns?.length || !text) return text
  let result = text
  for (const pattern of patterns) result = result.replace(new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`), "[REDACTED:token]")
  return result
}
/**
 * Applies `change` to every string inside plain objects and arrays. Only what changes is copied: a value with nothing
 * to change is returned as is, and other objects (binary data, class instances) are passed through untouched.
 */
function mapStrings<T>(value: T, change: (text: string) => string, depth = 0): T {
  if (typeof value === "string") return change(value) as T
  if (depth > 32 || value === null || typeof value !== "object") return value
  if (Array.isArray(value)) {
    let copy: unknown[] | undefined
    value.forEach((item, index) => { const next = mapStrings(item, change, depth + 1); if (next !== item) (copy ??= [...value])[index] = next })
    return (copy ?? value) as T
  }
  const proto = Object.getPrototypeOf(value)
  if (proto !== Object.prototype && proto !== null) return value
  let copy: Record<string, unknown> | undefined
  for (const [key, inner] of Object.entries(value as Record<string, unknown>)) {
    const next = mapStrings(inner, change, depth + 1)
    if (next !== inner) (copy ??= { ...(value as Record<string, unknown>) })[key] = next
  }
  return (copy ?? value) as T
}
const maskDeep = <T>(value: T, patterns: readonly RegExp[] | undefined): T => patterns?.length ? mapStrings(value, text => maskText(text, patterns)) : value

export const exitCode = (result: unknown): number | undefined => {
  const output = result && typeof result === "object" ? (result as { output?: unknown }).output : undefined
  const exit = output && typeof output === "object" ? (output as { exit?: unknown }).exit : undefined
  return typeof exit === "number" ? exit : undefined
}

const resultText = (result: unknown): string => {
  if (!result || typeof result !== "object") return ""
  const { content, output } = result as { content?: unknown; output?: unknown }
  const parts: string[] = []
  if (typeof content === "string") parts.push(content)
  else if (Array.isArray(content)) for (const part of content) if (part && typeof (part as { text?: unknown }).text === "string") parts.push((part as { text: string }).text)
  if (output && typeof output === "object" && typeof (output as { output?: unknown }).output === "string") parts.push((output as { output: string }).output)
  return parts.join("\n")
}

/**
 * The shell ID of a command that was moved to the background (asked for, or past its timeout), from its tool result;
 * undefined for a command that finished.
 */
export function backgroundShellID(result: unknown): string | undefined {
  if (exitCode(result) !== undefined) return undefined
  const output = result && typeof result === "object" ? (result as { output?: unknown }).output : undefined
  const id = output && typeof output === "object" ? (output as { shellID?: unknown }).shellID : undefined
  if (typeof id === "string" && id) return id
  return /moved to the background \(shell ID: ([\w-]+)\)/.exec(resultText(result))?.[1]
}

export interface ShellSupplierOptions {
  readonly plugin: string
  /** Decides what to supply; undefined leaves the command exactly as in plain OpenCode. May prompt (permission ask). */
  readonly prepare: (command: string, caller: ShellCaller) => Promise<Supply | undefined>
  readonly redactor: Redactor
  readonly warn: (message: string, error?: unknown) => void
  /** Optional note for commands the plugin did not supply to (e.g. a usage tip after a failure). Must be fast. */
  readonly annotate?: (command: string, result: unknown) => string | undefined
}

/** The plugin context's event stream (`ctx.event`). */
export interface ShellEventSource {
  subscribe(options: { types: string[]; signal: AbortSignal }): AsyncIterable<ShellEvent>
}

/**
 * Follows the server's shell events so a command moved to the background keeps its files until it exits. Register
 * the result with the plugin's other registrations (dispose stops following). Never throws; reconnects if the stream
 * ends. While it can't follow, files of background commands are kept until the 24 h cap.
 */
export function watchShells(events: ShellEventSource, supplier: ShellSupplier, warn: (message: string, error?: unknown) => void): { dispose(): void } {
  const controller = new AbortController()
  void (async () => {
    let warned = false
    while (!controller.signal.aborted) {
      try {
        for await (const event of events.subscribe({ types: ["shell.created", "shell.exited", "shell.deleted"], signal: controller.signal })) supplier.event(event)
      } catch (error) {
        if (!controller.signal.aborted && !warned) { warned = true; warn("could not follow shell events (files of background commands are kept until they end or for 24 h)", error) }
      }
      // Unref'd: a reconnect wait must never keep the host process alive.
      if (!controller.signal.aborted) await new Promise(resolve => setTimeout(resolve, 1000).unref())
    }
  })()
  return { dispose: () => controller.abort() }
}

/** The plugin context's session domain (`ctx.session`): its model-request hooks. */
export interface SessionHookHost {
  hook(name: string, callback: (event: { messages?: unknown }) => Promise<void> | void): Promise<{ dispose(): Promise<void> | void }>
}

/** Every kind of model request a session makes (agent loop, compaction summaries, transient generations, titles). */
const REQUEST_HOOKS = ["context", "compaction", "generate", "title"] as const

/**
 * Masks secrets in background command output on its way to the model: OpenCode brings it back as a message, which no
 * tool hook sees (see ShellSupplier.maskMessages). Only the outgoing request changes, not the stored history. Register
 * the result with the plugin's other registrations. Never throws: a hook the host does not offer is skipped with a
 * warning.
 */
export async function maskModelRequests(session: SessionHookHost, supplier: ShellSupplier, warn: (message: string, error?: unknown) => void): Promise<{ dispose(): Promise<void> }> {
  const registrations: { dispose(): Promise<void> | void }[] = []
  if (typeof session?.hook !== "function") {
    warn("this OpenCode has no session hooks: output of background commands reaches the model unmasked")
    return { dispose: async () => {} }
  }
  for (const kind of REQUEST_HOOKS) {
    try {
      registrations.push(await session.hook(kind, event => {
        try { if (Array.isArray(event.messages)) supplier.maskMessages(event.messages) }
        catch (error) { warn("could not mask background command output for the model", error) }
      }))
    } catch (error) { warn(`could not watch ${kind} requests: background command output is not masked there`, error) }
  }
  return { dispose: async () => { await Promise.allSettled(registrations.splice(0).map(async registration => registration.dispose())) } }
}

interface Shells {
  /** Commands moved to the background, by shell ID, until they exit. */
  readonly background: Map<string, Background>
  /** Shells seen in events before (or without) their tool result: a fast command can exit before `after` runs. */
  readonly seen: Map<string, SeenShell>
  /** Background commands this plugin supplied secrets to, with their extra mask patterns (recent ones, in memory). */
  masked: Map<string, readonly RegExp[]>
  poll?: ReturnType<typeof setInterval>
}

/**
 * One plugin's background commands in this process. Kept on globalThis, so files of a command started before a plugin
 * reload (even one that loads this module afresh, e.g. after an update) are released by the reloaded plugin when the
 * command exits. Per plugin: a command several plugins supplied is released by each of them.
 */
function shellsOf(plugin: string): Shells {
  const store = globalThis as Record<symbol, unknown>
  const shells = (store[Symbol.for(`oc-secure-kit.background-shells.v1.${plugin}`)] ??= { background: new Map(), seen: new Map() }) as Shells
  shells.masked ??= new Map()
  return shells
}

const textOf = (value: unknown): string => {
  if (typeof value === "string") return value
  try { return JSON.stringify(value) ?? "" } catch { return "" }
}

function release(shells: Shells, shellID: string, exit?: number): void {
  const entry = shells.background.get(shellID)
  if (!entry) return
  shells.background.delete(shellID)
  clearTimeout(entry.timer)
  if (!shells.background.size && shells.poll) { clearInterval(shells.poll); shells.poll = undefined }
  entry.finish(exit === 0 ? "completed" : "error")
}

function remember(shells: Shells, shellID: string, value: SeenShell): void {
  shells.seen.delete(shellID)
  shells.seen.set(shellID, value)
  for (const oldest of shells.seen.keys()) { if (shells.seen.size <= RECENT_SHELLS) break; shells.seen.delete(oldest) }
}

/**
 * Supplies values to native shell commands. `before` (tool hook: knows session and agent; the host awaits it)
 * prepares; `create` (shell hook, same command string, ~1 ms later) adds the env to that one shell; `after` masks
 * secrets and appends notes. Each step is a no-op for commands the plugin does not handle, and none blocks a command.
 * A command moved to the background keeps its files until it exits: `event` (see watchShells) learns that from the
 * server's shell events; without them a check of the shell's process and a 24 h cap release them.
 */
export class ShellSupplier {
  #pending = new Map<string, Pending[]>()
  #byCall = new Map<string, Pending>()
  readonly #shells: Shells
  constructor(private readonly options: ShellSupplierOptions) { this.#shells = shellsOf(options.plugin) }

  async before(event: BeforeEvent): Promise<void> {
    if (!SHELL_TOOLS.has(event.tool)) return
    const command = field(event.input, "command")
    if (!command) return
    let supply: Supply | undefined
    try {
      const workdir = field(event.input, "workdir")
      supply = await this.options.prepare(command, {
        sessionID: event.sessionID, agent: event.agent, source: { type: "tool", messageID: event.messageID, id: event.id },
        ...(workdir && { workdir }),
      })
    } catch (error) {
      this.options.warn("could not prepare shell values", error)
      return
    }
    if (!supply) return
    this.#expire()
    const pending: Pending = { callID: event.id, supply, at: Date.now() }
    this.#pending.set(command, [...this.#pending.get(command) ?? [], pending])
    this.#byCall.set(event.id, pending)
  }

  create(event: CreateEvent): void {
    try {
      const queue = this.#pending.get(event.command)
      const pending = queue?.shift()
      if (!queue?.length) this.#pending.delete(event.command)
      if (pending) Object.assign(event.env, pending.supply.env)
    } catch (error) { this.options.warn("could not add shell values", error) }
  }

  /**
   * Masks and annotates the result synchronously, then runs the supply's onDone (awaited) and cleans up. Register it
   * for every tool: output of a background command read back later (its output file, or a tool given its shell ID) is
   * masked too.
   */
  after(event: AfterEvent): Promise<void> | void {
    if (!SHELL_TOOLS.has(event.tool)) { this.#maskReadBack(event); return }
    let finish: Pending | undefined
    try {
      const pending = this.#byCall.get(event.id)
      this.#byCall.delete(event.id)
      const command = field(event.input, "command")
      if (pending) {
        if (command) {
          const queue = this.#pending.get(command)?.filter(item => item !== pending)
          if (queue?.length) this.#pending.set(command, queue); else this.#pending.delete(command)
        }
        finish = pending
      }
      if (event.status !== "completed") {
        if (pending?.supply.secrets && event.error instanceof Error) {
          try { event.error.message = maskText(this.options.redactor.redact(event.error.message), pending.supply.mask) } catch {}
        }
      } else {
      let result = event.result
      if (pending?.supply.secrets) result = maskDeep(this.options.redactor.redactDeep(result), pending.supply.mask)
      for (const note of pending?.supply.notes ?? []) result = appendNote(result, note, this.options.plugin)
      if (!pending && command && this.options.annotate) {
        const note = this.options.annotate(command, result)
        if (note) result = appendNote(result, note, this.options.plugin)
      }
      event.result = result
      }
    } catch (error) { this.options.warn("could not finish shell values", error) }
    this.#maskReadBack(event)
    if (!finish) return
    const shellID = event.status === "completed" ? backgroundShellID(event.result) : undefined
    if (shellID) {
      if (finish.supply.secrets) this.#recordMasked(shellID, finish.supply.mask ?? [])
      this.#keep(shellID, finish.supply)
      return
    }
    return this.#finish(finish.supply, event.status)
  }

  /**
   * Masks known secrets in host notices that bring a background command's output to the model as a message (they are
   * not tool results, so `after` never sees them), plus the extra patterns of commands this plugin supplied. Changed
   * messages are replaced by copies; stored history is never touched. Returns how many messages changed.
   */
  maskMessages(messages: unknown[]): number {
    let changed = 0
    const mask = (text: string) => NOTICE.test(text) ? maskText(this.options.redactor.redact(text), this.#masksFor(text)) : text
    for (let index = 0; index < messages.length; index++) {
      const message = messages[index] as { role?: unknown; content?: unknown } | null | undefined
      if (!message || typeof message !== "object" || message.role === "assistant") continue
      let content: unknown
      if (typeof message.content === "string") {
        const masked = mask(message.content)
        if (masked !== message.content) content = masked
      } else if (Array.isArray(message.content)) {
        const parts = message.content as unknown[]
        let copy: unknown[] | undefined
        parts.forEach((part, partIndex) => {
          if (!part || typeof part !== "object" || (part as { type?: unknown }).type !== "text") return
          const text = (part as { text?: unknown }).text
          if (typeof text !== "string") return
          const masked = mask(text)
          if (masked === text) return
          copy ??= [...parts]
          copy[partIndex] = { ...part, text: masked }
        })
        content = copy
      }
      if (content === undefined) continue
      messages[index] = Object.assign(Object.create(Object.getPrototypeOf(message) as object | null) as object, message, { content })
      changed++
    }
    return changed
  }

  /** Extra mask patterns for text about background commands: those of the shells it names, or of all recorded ones. */
  #masksFor(text: string): RegExp[] {
    const masked = this.#shells.masked
    if (!masked.size) return []
    const ids = text.match(SHELL_IDS)
    return ids ? [...new Set(ids)].flatMap(id => masked.get(id) ?? []) : [...masked.values()].flat()
  }

  /** Output of a background command read back (its output file, or a tool given its shell ID). */
  #maskReadBack(event: AfterEvent): void {
    try {
      const input = textOf(event.input)
      if (!SHELL_MENTION.test(input)) return
      const masks = this.#masksFor(input)
      // A native tool's result is replaced only where masking changed it.
      if (event.status === "completed") event.result = mapStrings(event.result, text => maskText(this.options.redactor.redact(text), masks))
      else if (event.error instanceof Error) {
        const masked = maskText(this.options.redactor.redact(event.error.message), masks)
        if (masked !== event.error.message) try { event.error.message = masked } catch {}
      }
    } catch (error) { this.options.warn("could not mask a background command's output", error) }
  }

  #recordMasked(shellID: string, patterns: readonly RegExp[]): void {
    const masked = this.#shells.masked
    masked.delete(shellID)
    masked.set(shellID, patterns)
    for (const oldest of masked.keys()) { if (masked.size <= MASKED_SHELLS) break; masked.delete(oldest) }
  }

  /** A server event about a shell: `shell.created` (its process), `shell.exited` / `shell.deleted` (it ended). */
  event(event: ShellEvent): void {
    try {
      const data = (event.data && typeof event.data === "object" ? event.data : {}) as Record<string, unknown>
      if (event.type === "shell.created") {
        const info = (data.info && typeof data.info === "object" ? data.info : {}) as { id?: unknown; pid?: unknown }
        if (typeof info.id !== "string") return
        const pid = typeof info.pid === "number" && info.pid > 0 ? info.pid : undefined
        const entry = this.#shells.background.get(info.id)
        if (entry) { if (pid) entry.pid = pid } else remember(this.#shells, info.id, { ...this.#shells.seen.get(info.id), ...(pid && { pid }) })
      } else if (event.type === "shell.exited" || event.type === "shell.deleted") {
        if (typeof data.id !== "string") return
        const exit = typeof data.exit === "number" ? data.exit : undefined
        if (this.#shells.background.has(data.id)) release(this.#shells, data.id, exit)
        else remember(this.#shells, data.id, { ...this.#shells.seen.get(data.id), ended: true, ...(exit !== undefined && { exit }) })
      }
    } catch (error) { this.options.warn("could not follow a background command", error) }
  }

  /** Runs the supply's onDone (awaited), then removes its files after the grace period. */
  #finish(supply: Supply, status: "completed" | "error"): Promise<void> | void {
    const cleanup = () => { supply.runDir?.removeLater() }
    if (!supply.onDone) { cleanup(); return }
    return (async () => {
      try { await supply.onDone!(status) } catch (error) { this.options.warn("could not save after the command", error) }
      cleanup()
    })()
  }

  #keep(shellID: string, supply: Supply): void {
    const shells = this.#shells
    const early = shells.seen.get(shellID)
    shells.seen.delete(shellID)
    const finish = (status: "completed" | "error") => { void this.#finish(supply, status) }
    if (early?.ended) { finish(early.exit === 0 ? "completed" : "error"); return }
    const timer = setTimeout(() => release(shells, shellID), BACKGROUND_MAX_MS)
    timer.unref?.()
    shells.background.set(shellID, { finish, timer, ...(early?.pid && { pid: early.pid }) })
    // Events can be missed (an older host, a reload before the next plugin subscribes): a shell whose process is gone
    // has ended. Hosts that report no pid rely on the events and the cap.
    shells.poll ??= setInterval(() => { for (const [id, entry] of shells.background) if (entry.pid && !processAlive(entry.pid)) release(shells, id) }, BACKGROUND_POLL_MS)
    shells.poll.unref?.()
  }

  #expire(): void {
    const cutoff = Date.now() - PENDING_MS
    for (const [command, queue] of this.#pending) {
      const fresh = queue.filter(item => {
        if (item.at >= cutoff) return true
        this.#byCall.delete(item.callID)
        void item.supply.runDir?.remove().catch(() => {})
        return false
      })
      if (fresh.length) this.#pending.set(command, fresh); else this.#pending.delete(command)
    }
  }

  /**
   * Called when the plugin unloads (e.g. a config change reloads plugins). Commands that already started keep running
   * and may still need their files (keys, askpass helpers), so those are removed later, not now. Commands in the
   * background keep theirs until they exit (released by whichever supplier still receives shell events).
   */
  dispose(): void {
    for (const pending of this.#byCall.values()) pending.supply.runDir?.removeLater(DISPOSE_GRACE_MS)
    this.#pending.clear()
    this.#byCall.clear()
  }
}
