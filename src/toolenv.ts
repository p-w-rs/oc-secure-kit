/**
 * A plugin's own command-line tools: a locked Pixi environment (conda-forge) that ships with the plugin as
 * `tools/pixi.toml`, `tools/pixi.lock` and `tools/commands.json`, installed once per version into `<dir>/<stamp>`,
 * plus small launchers ("shims") for the commands the agent may run. Nothing is installed system-wide, and the
 * user's own tools are never replaced: a plugin puts its shims first on PATH only for the commands it handles.
 *
 * Self-contained (Node built-ins only), so plugins without oc-secure-kit can copy this file as is.
 */
import { execFile } from "node:child_process"
import { createHash } from "node:crypto"
import { access, chmod, constants, copyFile, mkdir, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises"
import { homedir } from "node:os"
import { delimiter, join } from "node:path"

/** One command the agent may run, mapped to a program in the environment's `bin` folder. */
export interface ToolCommand {
  /** Program in the environment's `bin` folder (default: the command's name). */
  readonly program?: string
  /** Arguments put before the caller's (e.g. `["-m", "azure.cli"]` for a Python module). */
  readonly args?: readonly string[]
  /** Variables the shim sets when the caller has not set them (e.g. to turn off update notices). */
  readonly env?: Readonly<Record<string, string>>
}

export interface ToolEnvOptions {
  /** Plugin name, for messages and shim comments. */
  readonly plugin: string
  /** Folder with the bundled `pixi.toml`, `pixi.lock` and `commands.json`. */
  readonly manifestDir: string
  /** Where environments are installed, one folder per stamp (usually `<plugin data>/tools`). */
  readonly dir: string
  /** Pixi executable to use first (otherwise found on PATH and in the usual install folders). */
  readonly pixi?: string
  /** Environment used to find Pixi and passed to it (default: `process.env`). */
  readonly env?: NodeJS.ProcessEnv
  /** Limit for one `pixi install` (default 30 minutes). */
  readonly installTimeoutMs?: number
  /** Pixi locations tried last (default: Homebrew, /usr/local/bin and MacPorts). */
  readonly systemPixi?: readonly string[]
}

const SYSTEM_PIXI = ["/opt/homebrew/bin/pixi", "/usr/local/bin/pixi", "/opt/local/bin/pixi"]

export interface ToolStatus {
  readonly ready: boolean
  readonly installing: boolean
  /** Why the last install failed. */
  readonly error?: string
}

const STAMP = /^[0-9a-f]{16}$/
const LOCK_STALE_MS = 45 * 60_000
const LOCK_ORPHAN_MS = 2 * 60_000
const WAIT_MS = 45 * 60_000
/** Variables of an enclosing `pixi run` that must not leak into the install of another manifest. */
const PIXI_CONTEXT = /^(PIXI_(PROJECT|WORKSPACE|ENVIRONMENT)_.*|PIXI_IN_SHELL|PIXI_PROMPT|CONDA_PREFIX|CONDA_DEFAULT_ENV|CONDA_SHLVL|CONDA_PROMPT_MODIFIER|INIT_CWD|npm_.*)$/

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
const quote = (value: string) => `'${value.replace(/'/g, `'\\''`)}'`
const exists = (path: string, mode = constants.F_OK) => access(path, mode).then(() => true, () => false)

function alive(pid: number): boolean {
  try { process.kill(pid, 0); return true } catch (error) { return (error as NodeJS.ErrnoException).code === "EPERM" }
}

function run(file: string, args: readonly string[], options: { env: NodeJS.ProcessEnv; timeout: number }): Promise<void> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { env: options.env, timeout: options.timeout, maxBuffer: 32 * 1024 * 1024 }, (error, _stdout, stderr) => {
      if (!error) return resolve()
      const detail = String(stderr || error.message).trim().split("\n").slice(-8).join("\n")
      reject(new Error(`${file} ${args[0]} failed: ${detail}`))
    })
  })
}

export class ToolEnv {
  #stamp?: Promise<string>
  #commands?: Promise<Record<string, ToolCommand>>
  #ready = false
  #task?: Promise<string>
  #error?: string

  constructor(readonly options: ToolEnvOptions) {}

  get #env(): NodeJS.ProcessEnv { return this.options.env ?? process.env }

  /** The bundled commands (`commands.json`). */
  commands(): Promise<Record<string, ToolCommand>> {
    this.#commands ??= readFile(join(this.options.manifestDir, "commands.json"), "utf8").then(text => {
      const parsed = JSON.parse(text) as Record<string, ToolCommand>
      for (const [name, command] of Object.entries(parsed)) {
        if (!/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(name) || (command.program !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(command.program))) throw new Error(`Invalid command name in commands.json: ${name}`)
        for (const [key, value] of Object.entries(command.env ?? {})) {
          if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || !/^[A-Za-z0-9._:/@%+=,-]*$/.test(value)) throw new Error(`Invalid variable for ${name} in commands.json: ${key}`)
        }
      }
      return parsed
    })
    return this.#commands
  }

  /** Identifies one version of the tools on this platform: changes whenever the manifest, lock or commands change. */
  stamp(): Promise<string> {
    this.#stamp ??= Promise.all(["pixi.toml", "pixi.lock", "commands.json"].map(file => readFile(join(this.options.manifestDir, file)))).then(parts => {
      const hash = createHash("sha256")
      for (const part of parts) hash.update(part).update("\0")
      return hash.update(`${process.platform}-${process.arch}`).digest("hex").slice(0, 16)
    })
    return this.#stamp
  }

  /** Folder of this version (holds the manifest, the environment, `shims` and the `ready` marker). */
  async root(): Promise<string> { return join(this.options.dir, await this.stamp()) }

  async #bin(): Promise<string> { return join(await this.root(), ".pixi", "envs", "default", "bin") }

  /** Whether this version is installed completely. */
  async ready(): Promise<boolean> {
    // Another process may have removed an old version, or the user cleaned the data folder.
    if (this.#ready && await exists(join(await this.root(), "ready"))) return true
    try {
      const marker = JSON.parse(await readFile(join(await this.root(), "ready"), "utf8")) as { stamp?: string }
      this.#ready = marker.stamp === await this.stamp()
    } catch { this.#ready = false }
    return this.#ready
  }

  status(): ToolStatus { return { ready: this.#ready, installing: !!this.#task, ...(this.#error && { error: this.#error }) } }

  /** The folder to put first on PATH, or undefined while the tools are not installed (an install then starts in the background). */
  async shims(): Promise<string | undefined> {
    if (await this.ready()) return join(await this.root(), "shims")
    void this.ensure().catch(() => {})
    return undefined
  }

  /** Absolute path of a program in the environment, or undefined while the tools are not installed. */
  async bin(program: string): Promise<string | undefined> {
    return await this.ready() ? join(await this.#bin(), program) : undefined
  }

  /** Like `bin`, but waits up to `timeoutMs` for an install to finish (starting one if needed). */
  async binWhenReady(program: string, timeoutMs = 10 * 60_000): Promise<string | undefined> {
    if (!await this.ready()) {
      let timer: ReturnType<typeof setTimeout> | undefined
      const timeout = new Promise<void>(resolve => { timer = setTimeout(resolve, timeoutMs) })
      await Promise.race([this.ensure().catch(() => {}), timeout])
      clearTimeout(timer)
    }
    return this.bin(program)
  }

  /** Installs this version if needed; resolves with its folder. Safe to call from several processes at once. */
  ensure(log: (line: string) => void = () => {}): Promise<string> {
    this.#task ??= this.#ensure(log)
      .then(root => { this.#error = undefined; return root }, error => { this.#error = (error as Error).message; throw error })
      .finally(() => { this.#task = undefined })
    return this.#task
  }

  async #ensure(log: (line: string) => void): Promise<string> {
    const root = await this.root()
    if (await this.ready()) return root
    await mkdir(this.options.dir, { recursive: true, mode: 0o700 })
    const release = await this.#lock(`${root}.lock`)
    try {
      this.#ready = false
      if (await this.ready()) return root
      const pixi = await this.findPixi()
      if (!pixi) throw new Error(`${this.options.plugin} needs Pixi (https://pixi.sh) to install its own tools; install it, then try again`)
      const commands = await this.commands()
      await rm(root, { recursive: true, force: true })
      await mkdir(root, { recursive: true, mode: 0o700 })
      for (const file of ["pixi.toml", "pixi.lock"]) await copyFile(join(this.options.manifestDir, file), join(root, file))
      log(`Installing ${this.options.plugin}'s own tools (${Object.keys(commands).join(", ")}) with Pixi; this happens once per version…`)
      const env = Object.fromEntries(Object.entries(this.#env).filter(([key]) => !PIXI_CONTEXT.test(key)))
      await run(pixi, ["install", "--locked", "--manifest-path", join(root, "pixi.toml")], { env, timeout: this.options.installTimeoutMs ?? 30 * 60_000 })
      const bin = await this.#bin()
      const shims = join(root, "shims")
      await mkdir(shims, { recursive: true })
      for (const [name, command] of Object.entries(commands)) {
        const program = join(bin, command.program ?? name)
        if (!await exists(program, constants.X_OK)) throw new Error(`${this.options.plugin}'s tools have no ${command.program ?? name} after the install`)
        const lines = ["#!/bin/sh", `# ${this.options.plugin}: ${name} from the plugin's own tools (installed with Pixi into ${root}).`]
        for (const [key, value] of Object.entries(command.env ?? {})) lines.push(`export ${key}="\${${key}-${value}}"`)
        lines.push(`exec ${quote(program)}${(command.args ?? []).map(arg => ` ${quote(arg)}`).join("")} "$@"`)
        await writeFile(join(shims, name), `${lines.join("\n")}\n`, { mode: 0o755 })
        await chmod(join(shims, name), 0o755)
      }
      await writeFile(join(this.options.dir, "pixi-path"), `${pixi}\n`, { mode: 0o600 })
      const marker = join(root, `ready.${process.pid}.tmp`)
      await writeFile(marker, `${JSON.stringify({ stamp: await this.stamp(), pixi, installed: new Date().toISOString() })}\n`, { mode: 0o600 })
      await rename(marker, join(root, "ready"))
      this.#ready = true
      log(`${this.options.plugin}'s own tools are installed.`)
      return root
    } finally {
      await release()
    }
  }

  /** Pixi: the option, `$PIXI_EXE`, the one that installed these tools last, PATH, then the usual install folders. */
  async findPixi(): Promise<string | undefined> {
    const env = this.#env
    const home = env.HOME || homedir()
    const recorded = await readFile(join(this.options.dir, "pixi-path"), "utf8").then(text => text.trim(), () => undefined)
    const candidates = [
      this.options.pixi, env.PIXI_EXE, recorded,
      ...(env.PATH ?? "").split(delimiter).filter(Boolean).map(dir => join(dir, "pixi")),
      env.PIXI_HOME && join(env.PIXI_HOME, "bin", "pixi"),
      join(home, ".pixi", "bin", "pixi"), join(home, ".local", "bin", "pixi"),
      ...(this.options.systemPixi ?? SYSTEM_PIXI),
    ]
    for (const candidate of candidates) if (candidate && await exists(candidate, constants.X_OK)) return candidate
    return undefined
  }

  /** Removes other versions' folders, keeping the newest other complete one (a rollback target, or one still in use). */
  async prune(): Promise<string[]> {
    const current = await this.stamp()
    const entries = await readdir(this.options.dir, { withFileTypes: true }).catch(() => [])
    const others = await Promise.all(entries.filter(entry => entry.isDirectory() && STAMP.test(entry.name) && entry.name !== current).map(async entry => ({
      name: entry.name,
      readyAt: (await stat(join(this.options.dir, entry.name, "ready")).catch(() => undefined))?.mtimeMs,
      locked: await exists(join(this.options.dir, `${entry.name}.lock`)),
    })))
    const keep = others.filter(other => other.readyAt !== undefined).sort((a, b) => b.readyAt! - a.readyAt!)[0]?.name
    const removed: string[] = []
    for (const other of others) {
      if (other.name === keep || other.locked) continue
      await rm(join(this.options.dir, other.name), { recursive: true, force: true })
      removed.push(other.name)
    }
    // Locks left by processes that died while installing another version.
    for (const entry of entries) {
      if (!entry.isDirectory() || !entry.name.endsWith(".lock") || entry.name === `${current}.lock`) continue
      const path = join(this.options.dir, entry.name)
      const owner = await readFile(join(path, "owner.json"), "utf8").then(text => JSON.parse(text) as { pid?: number }, () => undefined)
      const age = Date.now() - ((await stat(path).catch(() => undefined))?.mtimeMs ?? 0)
      if (owner?.pid ? !alive(owner.pid) : age > LOCK_ORPHAN_MS) await rm(path, { recursive: true, force: true })
    }
    return removed
  }

  async #lock(path: string): Promise<() => Promise<void>> {
    const deadline = Date.now() + WAIT_MS
    for (;;) {
      try {
        await mkdir(path)
        await writeFile(join(path, "owner.json"), JSON.stringify({ pid: process.pid, at: Date.now() }))
        return async () => { await rm(path, { recursive: true, force: true }) }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error
      }
      const owner = await readFile(join(path, "owner.json"), "utf8").then(text => JSON.parse(text) as { pid?: number; at?: number }, () => undefined)
      const since = owner?.at ?? (await stat(path).catch(() => undefined))?.mtimeMs ?? 0
      const stale = owner?.pid ? !alive(owner.pid) || Date.now() - since > LOCK_STALE_MS : Date.now() - since > LOCK_ORPHAN_MS
      if (stale) { await rm(path, { recursive: true, force: true }); continue }
      if (Date.now() > deadline) throw new Error(`${this.options.plugin}: another process has been installing its tools for too long (${path})`)
      await sleep(500)
    }
  }
}
