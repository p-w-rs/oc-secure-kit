import { test } from "node:test"
import assert from "node:assert/strict"
import { readdir, rm, stat, utimes, writeFile } from "node:fs/promises"
import { basename } from "node:path"
import { Redactor } from "../src/redact.js"
import { RUN_DIR_GRACE_MS, RunDir } from "../src/rundir.js"
import { BACKGROUND_MAX_MS, ShellSupplier, appendNote, backgroundShellID, exitCode, maskModelRequests, watchShells } from "../src/shell.js"
import { scratch } from "./helpers.js"

const ctx = (id: string) => ({ tool: "shell", sessionID: "s", agent: "build", messageID: "m", id })

test("supplies env only to the matching shell, masks and annotates its output", async () => {
  const redactor = new Redactor(); redactor.set("tok", "secret-token-value")
  const base = await scratch()
  const supplier = new ShellSupplier({
    plugin: "oc-test", redactor, warn: () => {},
    prepare: async (command, caller) => command.includes("$TOK") ? { env: { TOK: "secret-token-value", WD: caller.workdir ?? "" }, notes: ["used TOK"], secrets: true, runDir: await RunDir.create(base) } : undefined,
    annotate: command => command.startsWith("plain") ? "tip" : undefined,
  })
  await supplier.before({ ...ctx("a"), input: { command: "echo $TOK", workdir: "sub" } })
  await supplier.before({ ...ctx("b"), input: { command: "plain" } })
  const other = { command: "plain", env: {} as Record<string, string | undefined> }
  supplier.create(other)
  const mine = { command: "echo $TOK", env: {} as Record<string, string | undefined> }
  supplier.create(mine)
  assert.deepEqual(other.env, {})
  assert.deepEqual(mine.env, { TOK: "secret-token-value", WD: "sub" })
  const done = { tool: "shell", id: "a", input: { command: "echo $TOK" }, status: "completed" as const, result: { content: [{ type: "text", text: "secret-token-value\n" }] } }
  supplier.after(done)
  assert.deepEqual(done.result, { content: [{ type: "text", text: "[REDACTED:tok]\n[oc-test] used TOK" }] })
  const plain = { tool: "shell", id: "b", input: { command: "plain" }, status: "completed" as const, result: { content: "x" } }
  supplier.after(plain)
  assert.deepEqual(plain.result, { content: "x\n[oc-test] tip" })
  assert.equal((await readdir(base)).length, 1, "run dir kept for the grace period")
  supplier.dispose()
})

test("a supply's path goes first on that command's PATH only, without duplicates", async () => {
  const supplier = new ShellSupplier({
    plugin: "oc-test", redactor: new Redactor(), warn: () => {},
    prepare: async command => command.startsWith("git") ? { env: { GIT_X: "1" }, path: ["/tools/shims"], notes: [], secrets: false } : undefined,
  })
  await supplier.before({ ...ctx("a"), input: { command: "git status" } })
  await supplier.before({ ...ctx("b"), input: { command: "ls" } })
  const mine = { command: "git status", env: { PATH: "/usr/bin:/tools/shims:/bin", HOME: "/h" } as Record<string, string | undefined> }
  const other = { command: "ls", env: { PATH: "/usr/bin:/bin" } as Record<string, string | undefined> }
  supplier.create(other)
  supplier.create(mine)
  assert.deepEqual(mine.env, { PATH: "/tools/shims:/usr/bin:/bin", HOME: "/h", GIT_X: "1" })
  assert.deepEqual(other.env, { PATH: "/usr/bin:/bin" })
  // Without a PATH in the event, the server's own PATH follows the tools.
  await supplier.before({ ...ctx("c"), input: { command: "git log" } })
  const bare = { command: "git log", env: {} as Record<string, string | undefined> }
  supplier.create(bare)
  assert.equal(bare.env.PATH, ["/tools/shims", ...(process.env.PATH ?? "").split(":").filter(dir => dir && dir !== "/tools/shims")].join(":"))
  supplier.dispose()
})

test("a failing prepare never blocks the command", async () => {
  const warnings: string[] = []
  const supplier = new ShellSupplier({ plugin: "oc-test", redactor: new Redactor(), warn: m => warnings.push(m), prepare: async () => { throw new Error("boom") } })
  await supplier.before({ ...ctx("a"), input: { command: "x" } })
  const event = { command: "x", env: {} }
  supplier.create(event)
  assert.deepEqual(event.env, {})
  assert.equal(warnings.length, 1)
})

test("RunDir writes private files and scripts", async () => {
  const run = await RunDir.create(await scratch())
  assert.equal((await stat(await run.write("a/b.txt", "x"))).mode & 0o777, 0o600)
  assert.equal((await stat(await run.write("s.sh", "#!/bin/sh\n", 0o700))).mode & 0o777, 0o700)
  assert.deepEqual(appendNote({ content: "" }, "n", "p"), { content: "[p] n" })
})

test("dispose keeps the files of a command that is still running", async () => {
  const base = await scratch()
  let run: RunDir | undefined
  const supplier = new ShellSupplier({
    plugin: "oc-test", redactor: new Redactor(), warn: () => {},
    prepare: async () => { run = await RunDir.create(base); await run.write("key", "k"); return { env: { K: run.file("key") }, notes: [], secrets: true, runDir: run } },
  })
  await supplier.before({ ...ctx("long"), input: { command: "git push" } })
  supplier.create({ command: "git push", env: {} })
  supplier.dispose()
  await new Promise(resolve => setTimeout(resolve, 50))
  assert.equal((await stat(run!.file("key"))).isFile(), true, "the running command can still read its key after a plugin reload")
})

test("RunDir.sweep keeps directories of a live process, removes stale ones of dead or unknown owners", async () => {
  const base = await scratch()
  const live = await RunDir.create(base)
  const dead = await RunDir.create(base)
  await writeFile(dead.file(".owner"), "2147483646")
  const legacy = await RunDir.create(base)
  await rm(legacy.file(".owner"))
  const fresh = await RunDir.create(base)
  await Promise.all([live, dead, legacy].map(run => utimes(run.path, new Date(Date.now() - 16 * 60_000), new Date(Date.now() - 16 * 60_000))))
  await RunDir.sweep(base, Date.now())
  const left = await readdir(base)
  assert.ok(left.includes(basename(live.path)), "live owner kept (a long command may still use it)")
  assert.ok(left.includes(basename(fresh.path)), "recent kept")
  assert.ok(!left.includes(basename(dead.path)), "dead owner removed")
  assert.ok(!left.includes(basename(legacy.path)), "no owner removed")
})

test("mask patterns and onDone: output masked synchronously, onDone awaited before cleanup", async () => {
  const base = await scratch()
  const order: string[] = []
  const supplier = new ShellSupplier({
    plugin: "oc-test", redactor: new Redactor(), warn: () => {},
    prepare: async () => ({ env: {}, notes: [], secrets: true, mask: [/eyJ[\w-]+\.[\w-]+\.[\w-]+/], runDir: await RunDir.create(base), onDone: async status => { order.push(`done:${status}`) } }),
  })
  await supplier.before({ ...ctx("a"), input: { command: "az account get-access-token" } })
  const event = { tool: "shell", id: "a", input: { command: "az account get-access-token" }, status: "completed" as const, result: { content: [{ type: "text", text: '{"accessToken": "eyJabc.eyJdef.sig-123"}' }] } }
  const pending = supplier.after(event)
  assert.deepEqual(event.result, { content: [{ type: "text", text: '{"accessToken": "[REDACTED:token]"}' }] }, "masked before any await")
  await pending
  assert.deepEqual(order, ["done:completed"])
  supplier.dispose()
})

// Result shapes as OpenCode 2.4.5 reports them (captured with a real host; before 2.4.4 fullOutputPath was outputPath).
const backgroundResult = (id: string) => ({
  output: { shellID: id, exitCode: null, fullOutputPath: `/tmp/opencode/shell/${id}.out`, pid: 4321, wallTimeSeconds: 0.003, output: `Command moved to the background (shell ID: ${id}).\nPID: 4321\nOutput is streaming to: /tmp/opencode/shell/${id}.out` },
  content: [{ type: "text", text: `Command moved to the background (shell ID: ${id}).\nPID: 4321\nOutput is streaming to: /tmp/opencode/shell/${id}.out` }, { type: "text", text: "You will be notified automatically when the command finishes." }],
})
const finishedResult = { output: { exitCode: 0, wallTimeSeconds: 0.05, output: "ok\n" }, content: [{ type: "text", text: "ok\n" }], metadata: { status: "completed", truncated: false, exit: 0 } }
const created = (id: string, pid?: number) => ({ type: "shell.created", data: { info: { id, status: "running", command: "x", ...(pid && { pid }) } } })
const exited = (id: string, exit = 0) => ({ type: "shell.exited", data: { id, exit, status: "exited" } })
/** Resolves once the path is gone (timers may be mocked, so this waits on I/O turns). */
async function gone(path: string) {
  for (let turn = 0; turn < 2000; turn++) {
    try { await stat(path) } catch { return }
    await new Promise(resolve => setImmediate(resolve))
  }
  assert.fail(`${path} was not removed`)
}

async function backgroundSupplier(order: string[] = []) {
  const base = await scratch()
  const runs: RunDir[] = []
  const supplier = new ShellSupplier({
    plugin: "oc-test", redactor: new Redactor(), warn: () => {},
    prepare: async () => {
      const run = await RunDir.create(base); runs.push(run); await run.write("ssh_config", "Host box\n")
      return { env: { CFG: run.file("ssh_config") }, notes: [], secrets: false, runDir: run, onDone: status => { order.push(status) } }
    },
  })
  const start = async (call: string, result: unknown) => {
    await supplier.before({ ...ctx(call), input: { command: `ssh -F "$CFG" box ${call}` } })
    supplier.create({ command: `ssh -F "$CFG" box ${call}`, env: {} })
    await supplier.after({ tool: "shell", id: call, input: { command: `ssh -F "$CFG" box ${call}` }, status: "completed", result })
    return runs.at(-1)!
  }
  return { supplier, start, order }
}

test("backgroundShellID and exitCode: a command moved to the background has a shell ID and no exit code yet", () => {
  assert.equal(backgroundShellID(backgroundResult("sh_1")), "sh_1")
  assert.equal(exitCode(backgroundResult("sh_1")), undefined)
  assert.equal(backgroundShellID(finishedResult), undefined)
  assert.equal(exitCode(finishedResult), 0)
  assert.equal(exitCode({ ...finishedResult, output: { ...finishedResult.output, exitCode: 255 } }), 255)
  assert.equal(backgroundShellID(undefined), undefined)
  assert.equal(exitCode(undefined), undefined)
})

test("a command moved to the background keeps its files until its shell exits; onDone runs then", async t => {
  t.mock.timers.enable({ apis: ["setTimeout", "setInterval"] })
  const { supplier, start, order } = await backgroundSupplier()
  const run = await start("bg", backgroundResult("sh_bg"))
  supplier.event(created("sh_bg"))
  t.mock.timers.tick(10 * 60_000)
  assert.ok((await stat(run.file("ssh_config"))).isFile(), "still there long after the tool call returned")
  assert.deepEqual(order, [], "onDone waits for the real end")
  supplier.event(exited("sh_bg", 0))
  assert.deepEqual(order, ["completed"])
  await new Promise(resolve => setImmediate(resolve)) // onDone is awaited before the removal is scheduled
  t.mock.timers.tick(RUN_DIR_GRACE_MS)
  await gone(run.path)
})

test("a finished command is cleaned up as before; a background one that exited before its result is too", async t => {
  t.mock.timers.enable({ apis: ["setTimeout", "setInterval"] })
  const { supplier, start, order } = await backgroundSupplier()
  const quick = await start("fg", finishedResult)
  assert.deepEqual(order, ["completed"])
  supplier.event(created("sh_fast")); supplier.event(exited("sh_fast", 3))
  const fast = await start("fast", backgroundResult("sh_fast"))
  assert.deepEqual(order, ["completed", "error"], "the early exit (code 3) is remembered")
  t.mock.timers.tick(RUN_DIR_GRACE_MS)
  for (const run of [quick, fast]) await gone(run.path)
})

test("background files survive a plugin reload and are released by the reloaded plugin's events", async t => {
  t.mock.timers.enable({ apis: ["setTimeout", "setInterval"] })
  const first = await backgroundSupplier()
  const run = await first.start("reload", backgroundResult("sh_reload"))
  first.supplier.dispose()
  t.mock.timers.tick(60 * 60_000)
  assert.ok((await stat(run.file("ssh_config"))).isFile(), "kept across the reload")
  const second = await backgroundSupplier()
  second.supplier.event(exited("sh_reload"))
  assert.deepEqual(first.order, ["completed"], "the original supply's onDone ran")
  await new Promise(resolve => setImmediate(resolve))
  t.mock.timers.tick(RUN_DIR_GRACE_MS)
  await gone(run.path)
})

test("without events: a dead process releases the files at the next check, and nothing outlives 24 h", async t => {
  t.mock.timers.enable({ apis: ["setTimeout", "setInterval"] })
  const { supplier, start, order } = await backgroundSupplier()
  await start("dead", backgroundResult("sh_dead"))
  supplier.event(created("sh_dead", 2147483646))
  await start("live", backgroundResult("sh_live"))
  supplier.event(created("sh_live", process.pid))
  await start("nopid", backgroundResult("sh_nopid"))
  t.mock.timers.tick(60_000)
  assert.deepEqual(order, ["error"], "only the shell whose process is gone (exit unknown)")
  t.mock.timers.tick(BACKGROUND_MAX_MS)
  assert.deepEqual(order, ["error", "error", "error"], "the cap releases the rest")
})

test("watchShells feeds shell events to the supplier, reconnects when the stream ends, and stops on dispose", async t => {
  const { supplier, start, order } = await backgroundSupplier()
  await start("watched", backgroundResult("sh_watched"))
  await start("later", backgroundResult("sh_later"))
  const subscriptions: string[][] = []
  const events = {
    async *subscribe(options: { types: string[]; signal: AbortSignal }) {
      subscriptions.push(options.types)
      if (subscriptions.length === 1) { yield created("sh_watched"); yield exited("sh_watched"); return }
      if (subscriptions.length === 2) throw new Error("server restarting")
      yield exited("sh_later", 1)
      await new Promise(resolve => options.signal.addEventListener("abort", resolve))
    },
  }
  const warnings: string[] = []
  t.mock.timers.enable({ apis: ["setTimeout"] })
  const watch = watchShells(events, supplier, message => warnings.push(message))
  const turns = async () => { for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve)) }
  await turns()
  assert.deepEqual(subscriptions[0], ["shell.created", "shell.exited", "shell.deleted"])
  assert.deepEqual(order, ["completed"])
  t.mock.timers.tick(1000); await turns()
  assert.equal(subscriptions.length, 2)
  assert.equal(warnings.length, 1, "an error is reported once")
  t.mock.timers.tick(1000); await turns()
  assert.deepEqual(order, ["completed", "error"], "events after reconnecting still release files")
  watch.dispose(); await turns()
  t.mock.timers.tick(5000); await turns()
  assert.equal(subscriptions.length, 3, "no reconnect after dispose")
  assert.equal(warnings.length, 1)
})

test("each plugin keeps and releases its own files for a shell it supplied, even when another plugin supplied it too", async () => {
  const base = await scratch()
  const order: string[] = []
  const make = (plugin: string) => new ShellSupplier({
    plugin, redactor: new Redactor(), warn: () => {},
    prepare: async () => ({ env: { [plugin.toUpperCase().replace(/-/g, "_")]: "1" }, notes: [], secrets: false, runDir: await RunDir.create(base), onDone: status => { order.push(`${plugin}:${status}`) } }),
  })
  const a = make("oc-share-a"), b = make("oc-share-b")
  const command = "ssh -F cfg box && git push"
  for (const supplier of [a, b]) await supplier.before({ ...ctx("shared"), input: { command } })
  const env: Record<string, string | undefined> = {}
  for (const supplier of [a, b]) supplier.create({ command, env })
  for (const supplier of [a, b]) await supplier.after({ tool: "shell", id: "shared", input: { command }, status: "completed", result: backgroundResult("sh_shared") })
  a.event(exited("sh_shared"))
  assert.deepEqual(order, ["oc-share-a:completed"], "one plugin's event releases only its own files")
  b.event(exited("sh_shared"))
  assert.deepEqual(order, ["oc-share-a:completed", "oc-share-b:completed"])
})

test("a freshly loaded copy of this module releases files kept by the previous copy (plugin update or reload)", async () => {
  const fresh = await import(`../src/shell.js?fresh=${Date.now()}`) as typeof import("../src/shell.js")
  assert.notEqual(fresh.ShellSupplier, ShellSupplier, "really a second module instance")
  const { start, order } = await backgroundSupplier()
  await start("old-copy", backgroundResult("sh_old_copy"))
  const reloaded = new fresh.ShellSupplier({ plugin: "oc-test", redactor: new Redactor(), warn: () => {}, prepare: async () => undefined })
  reloaded.event(exited("sh_old_copy"))
  assert.deepEqual(order, ["completed"])
})

// Background output comes back to the model as a message, not a tool result (formats captured from real hosts).
const SECRET_VALUE = "super-secret-value-123"
const ISSUED_TOKEN = "tok_abcdef1234567890"
async function maskingSupplier(plugin: string) {
  const redactor = new Redactor(); redactor.set("env:TOKEN", SECRET_VALUE)
  const base = await scratch()
  const supplier = new ShellSupplier({
    plugin, redactor, warn: () => {},
    prepare: async command => command.includes("$TOKEN") ? { env: { TOKEN: SECRET_VALUE }, notes: [], secrets: true, mask: [/tok_[a-z0-9]{12,}/], runDir: await RunDir.create(base) } : undefined,
  })
  const background = async (call: string, shellID: string) => {
    await supplier.before({ ...ctx(call), input: { command: "echo $TOKEN; issue-token", background: true } })
    supplier.create({ command: "echo $TOKEN; issue-token", env: {} })
    await supplier.after({ tool: "shell", id: call, input: { command: "echo $TOKEN; issue-token" }, status: "completed", result: backgroundResult(shellID) })
  }
  return { supplier, background }
}
const MINE = "sh_21fa2f66a001AQFe8Y0XVAg6PB"
const NOT_MINE = "sh_21fa339ee001jTE0449LSgUUNR"
const leaked = `${SECRET_VALUE} ${ISSUED_TOKEN}`

test("maskMessages: background output reaches the model masked; history and other text are untouched", async () => {
  const { supplier, background } = await maskingSupplier("oc-mask-a")
  await background("bg", MINE)
  const notice = { id: "m2", role: "user", content: [{ type: "text", text: `<background-result kind="shell" id="${MINE}" state="completed" command="echo $TOKEN">\n${leaked}\n</background-result>` }], metadata: { kept: true } }
  const foreign = { role: "user", content: [{ type: "text", text: `<background-result kind="shell" id="${NOT_MINE}" state="completed" command="x">\n${leaked}\n</background-result>` }] }
  const words = { role: "user", content: [{ type: "text", text: `my own note: ${leaked}` }] }
  const reply = { role: "assistant", content: [{ type: "text", text: `${MINE} ${leaked}` }] }
  const flat = { role: "user", content: `<background-result kind="shell" id="${MINE}" state="completed" command="x">${leaked}</background-result>` }
  const messages: unknown[] = [notice, foreign, words, reply, flat]
  const before = structuredClone(messages)
  assert.equal(supplier.maskMessages(messages), 3)
  const text = (message: unknown) => { const content = (message as { content: unknown }).content; return typeof content === "string" ? content : (content as { text: string }[])[0]!.text }
  for (const index of [0, 4]) assert.match(text(messages[index]), /\[REDACTED:env:TOKEN\]\s?\[REDACTED:token\]/, `notice ${index}`)
  assert.match(text(messages[1]), new RegExp(`\\[REDACTED:env:TOKEN\\] ${ISSUED_TOKEN}`), "known secrets in any notice; issued-token patterns only for shells this plugin supplied")
  assert.equal((messages[0] as { id: string; metadata: unknown }).id, "m2")
  assert.deepEqual((messages[0] as { metadata: unknown }).metadata, { kept: true })
  assert.equal(messages[2], words, "the user's own words are not a notice")
  assert.equal(messages[3], reply, "assistant turns are left alone")
  assert.deepEqual([notice, foreign, words, reply, flat], before, "the original messages (stored history) are not changed")
  assert.equal(supplier.maskMessages(messages), 0, "already masked")
})

test("output of a background command read back later (its output file, or by shell ID) is masked for any tool", async () => {
  const { supplier, background } = await maskingSupplier("oc-mask-b")
  await background("bg", MINE)
  const read = { tool: "read", id: "r1", input: { path: `/home/u/.local/share/opencode/shell/abc123/${MINE}.out` }, status: "completed" as const, result: { content: [{ type: "text", text: leaked }] } }
  supplier.after(read)
  assert.deepEqual(read.result, { content: [{ type: "text", text: "[REDACTED:env:TOKEN] [REDACTED:token]" }] })
  const tail = { tool: "shell", id: "t1", input: { command: "tail -n 20 ~/.local/share/opencode/shell/*/*.out" }, status: "completed" as const, result: { output: { exitCode: 0, wallTimeSeconds: 0.01, output: leaked }, content: [{ type: "text", text: leaked }] } }
  supplier.after(tail)
  assert.doesNotMatch(JSON.stringify(tail.result), /super-secret|tok_abc/, "the output folder without an ID: every recorded shell's patterns")
  const other = { tool: "read", id: "r2", input: { path: "/tmp/notes.txt" }, status: "completed" as const, result: { content: ISSUED_TOKEN } }
  supplier.after(other)
  assert.deepEqual(other.result, { content: ISSUED_TOKEN }, "files that are not background output are untouched")
  const failed = { tool: "read", id: "r3", input: { path: `/x/opencode/shell/y/${MINE}.out` }, status: "error" as const, error: new Error(`cannot show ${SECRET_VALUE}`) }
  supplier.after(failed)
  assert.equal(failed.error.message, "cannot show [REDACTED:env:TOKEN]")
})

test("maskModelRequests masks every kind of model request, skips a hook the host refuses, and disposes", async () => {
  const { supplier, background } = await maskingSupplier("oc-mask-c")
  await background("bg", MINE)
  const hooks = new Map<string, (event: { messages?: unknown }) => Promise<void> | void>()
  const disposed: string[] = []
  const session = {
    hook: async (name: string, callback: (event: { messages?: unknown }) => Promise<void> | void) => {
      if (name === "title") throw new Error("unknown hook title")
      hooks.set(name, callback)
      return { dispose: async () => { disposed.push(name) } }
    },
  }
  const warnings: string[] = []
  const registration = await maskModelRequests(session, supplier, message => warnings.push(message))
  assert.deepEqual([...hooks.keys()], ["context", "compaction", "generate"])
  assert.equal(warnings.length, 1)
  for (const name of hooks.keys()) {
    const event = { messages: [{ role: "user", content: [{ type: "text", text: `<background-result kind="shell" id="${MINE}">${leaked}</background-result>` }] }] }
    await hooks.get(name)!(event)
    assert.doesNotMatch(JSON.stringify(event.messages), /super-secret|tok_abc/, name)
  }
  await hooks.get("context")!({})
  await registration.dispose()
  assert.deepEqual(disposed.sort(), ["compaction", "context", "generate"])
})

test("maskModelRequests on a host without session hooks warns once and does nothing", async () => {
  const { supplier } = await maskingSupplier("oc-mask-d")
  const warnings: string[] = []
  const registration = await maskModelRequests({} as never, supplier, message => warnings.push(message))
  assert.equal(warnings.length, 1)
  await registration.dispose()
})

test("read-back masking keeps binary data, and keeps a result it has nothing to mask in unchanged", async () => {
  const { supplier, background } = await maskingSupplier("oc-mask-e")
  await background("bg", MINE)
  const bytes = new Uint8Array([1, 2, 3])
  const clean = { tool: "read", id: "r10", input: { path: `/x/opencode/shell/y/${MINE}.out` }, status: "completed" as const, result: { content: [{ type: "file", data: bytes }, { type: "text", text: "nothing secret here" }] } }
  const original = clean.result
  supplier.after(clean)
  assert.equal(clean.result, original, "nothing to mask: the very same result object")
  const mixed = { tool: "read", id: "r11", input: { path: `/x/opencode/shell/y/${MINE}.out` }, status: "completed" as const, result: { content: [{ type: "file", data: bytes }, { type: "text", text: leaked }] } }
  supplier.after(mixed)
  const [file, text] = mixed.result.content as unknown as [{ data: unknown }, { text: string }]
  assert.equal(file.data, bytes, "binary data is passed through, not rebuilt as a plain object")
  assert.equal(text.text, "[REDACTED:env:TOKEN] [REDACTED:token]")
})
