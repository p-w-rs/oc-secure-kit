import { test } from "node:test"
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { chmod, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { ToolEnv } from "../src/toolenv.js"
import { scratch } from "./helpers.js"

/** A fake pixi: `install --locked --manifest-path <dir>/pixi.toml` creates the programs listed in the manifest's comment. */
async function fakePixi(dir: string, options: { failWith?: string; delayMs?: number } = {}): Promise<{ pixi: string; calls: string }> {
  const pixi = join(dir, "fake-pixi")
  const calls = join(dir, "pixi-calls.log")
  await writeFile(pixi, `#!/bin/sh
set -e
echo "$* | PIXI_PROJECT_ROOT=\${PIXI_PROJECT_ROOT-unset} CONDA_PREFIX=\${CONDA_PREFIX-unset}" >> '${calls}'
${options.delayMs ? `sleep ${options.delayMs / 1000}` : ""}
${options.failWith ? `echo '${options.failWith}' >&2; exit 1` : ""}
[ "$1" = install ] && [ "$2" = --locked ] && [ "$3" = --manifest-path ] || { echo "unexpected: $*" >&2; exit 2; }
root=$(dirname "$4")
bin="$root/.pixi/envs/default/bin"
mkdir -p "$bin"
for program in $(sed -n 's/^# programs: //p' "$4"); do
  printf '#!/bin/sh\\necho "%s:$*:\${TOOL_FLAG-none}"\\n' "$program" > "$bin/$program"
  chmod +x "$bin/$program"
done
`)
  await chmod(pixi, 0o755)
  return { pixi, calls }
}

async function manifest(dir: string, programs: string[], commands: Record<string, unknown>): Promise<string> {
  const tools = join(dir, "tools")
  await mkdir(tools, { recursive: true })
  await writeFile(join(tools, "pixi.toml"), `[workspace]\nname = "t"\n# programs: ${programs.join(" ")}\n`)
  await writeFile(join(tools, "pixi.lock"), "version: 6\n")
  await writeFile(join(tools, "commands.json"), JSON.stringify(commands))
  return tools
}

test("installs the locked tools once, writes shims that set defaults, and finds programs by absolute path", async () => {
  const base = await scratch()
  const { pixi, calls } = await fakePixi(base)
  const tools = await manifest(base, ["git", "python"], { git: {}, hf: { program: "python", args: ["-m", "hf cli"], env: { TOOL_FLAG: "1" } } })
  const env = new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: join(base, "data"), pixi, env: { PATH: "/usr/bin:/bin", PIXI_PROJECT_ROOT: "/elsewhere", CONDA_PREFIX: "/elsewhere/env", HOME: base } })
  assert.equal(await env.ready(), false)
  assert.equal(await env.bin("git"), undefined)
  const logs: string[] = []
  const root = await env.ensure(line => logs.push(line))
  assert.match(root, /data\/[0-9a-f]{16}$/)
  assert.equal(await env.ready(), true)
  assert.ok(logs.some(line => /Installing oc-test's own tools \(git, hf\)/.test(line)), logs.join("\n"))
  // The enclosing `pixi run` context must not reach the install of another manifest.
  assert.match(await readFile(calls, "utf8"), /PIXI_PROJECT_ROOT=unset CONDA_PREFIX=unset/)
  const shims = await env.shims()
  assert.equal(shims, join(root, "shims"))
  assert.deepEqual((await readdir(shims!)).sort(), ["git", "hf"])
  assert.equal(execFileSync(join(shims!, "git"), ["status"], { encoding: "utf8", env: { PATH: "/usr/bin:/bin" } }).trim(), "git:status:none")
  // Arguments are kept as words, and a default is used only when the caller has not set the variable.
  assert.equal(execFileSync(join(shims!, "hf"), ["download", "a b"], { encoding: "utf8", env: { PATH: "/usr/bin:/bin" } }).trim(), "python:-m hf cli download a b:1")
  assert.equal(execFileSync(join(shims!, "hf"), ["x"], { encoding: "utf8", env: { PATH: "/usr/bin:/bin", TOOL_FLAG: "0" } }).trim(), "python:-m hf cli x:0")
  assert.equal(await env.bin("git"), join(root, ".pixi", "envs", "default", "bin", "git"))
  // A second call does nothing; a new instance (another process) sees the finished install.
  await env.ensure()
  assert.equal((await readFile(calls, "utf8")).trim().split("\n").length, 1)
  assert.equal(await new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: join(base, "data"), pixi }).ready(), true)
  assert.equal((await readFile(join(base, "data", "pixi-path"), "utf8")).trim(), pixi)
})

test("a changed manifest is a new version in its own folder; prune keeps the newest other complete one", async () => {
  const base = await scratch()
  const { pixi } = await fakePixi(base)
  const tools = await manifest(base, ["git"], { git: {} })
  const data = join(base, "data")
  const first = await new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: data, pixi }).ensure()
  await writeFile(join(tools, "pixi.lock"), "version: 6\n# updated\n")
  const second = await new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: data, pixi }).ensure()
  await writeFile(join(tools, "pixi.lock"), "version: 6\n# updated again\n")
  const current = new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: data, pixi })
  const third = await current.ensure()
  assert.equal(new Set([first, second, third]).size, 3)
  await mkdir(join(data, "0123456789abcdef.lock"))
  await writeFile(join(data, "0123456789abcdef.lock", "owner.json"), JSON.stringify({ pid: 999_999_999, at: Date.now() }))
  const removed = await current.prune()
  assert.deepEqual(removed, [first.split("/").pop()])
  const left = (await readdir(data)).sort()
  assert.ok(left.includes(second.split("/").pop()!) && left.includes(third.split("/").pop()!), left.join(" "))
  assert.ok(!left.includes("0123456789abcdef.lock"), "a lock of a dead process is removed")
})

test("two installs at once run pixi once; a removed version is noticed and installed again", async () => {
  const base = await scratch()
  const { pixi, calls } = await fakePixi(base, { delayMs: 400 })
  const tools = await manifest(base, ["ssh"], { ssh: {} })
  const data = join(base, "data")
  const a = new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: data, pixi })
  const b = new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: data, pixi })
  const [rootA, rootB] = await Promise.all([a.ensure(), b.ensure()])
  assert.equal(rootA, rootB)
  assert.equal((await readFile(calls, "utf8")).trim().split("\n").length, 1)
  await rm(rootA, { recursive: true, force: true })
  assert.equal(await a.ready(), false)
  assert.equal(await a.bin("ssh"), undefined)
  await a.ensure()
  assert.equal((await readFile(calls, "utf8")).trim().split("\n").length, 2)
})

test("failures: no pixi, a failed install, a program missing from the environment, bad command names", async () => {
  const base = await scratch()
  const tools = await manifest(base, ["git"], { git: {} })
  const none = new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: join(base, "a"), env: { PATH: join(base, "empty"), HOME: join(base, "home") }, systemPixi: [] })
  await assert.rejects(none.ensure(), /oc-test needs Pixi/)
  assert.match(none.status().error ?? "", /needs Pixi/)
  // While not installed, shims() answers at once and starts an install in the background.
  assert.equal(await none.shims(), undefined)

  const { pixi: failing } = await fakePixi(join(base), { failWith: "solve error: no network" })
  await assert.rejects(new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: join(base, "b"), pixi: failing }).ensure(), /solve error: no network/)

  const other = join(base, "other")
  await mkdir(other)
  const { pixi } = await fakePixi(other)
  const missing = await manifest(join(base, "m"), ["git"], { git: {}, gh: {} })
  await assert.rejects(new ToolEnv({ plugin: "oc-test", manifestDir: missing, dir: join(base, "c"), pixi }).ensure(), /have no gh after the install/)
  assert.equal(await new ToolEnv({ plugin: "oc-test", manifestDir: missing, dir: join(base, "c"), pixi }).ready(), false)

  for (const bad of [{ "../x": {} }, { git: { program: "a/b" } }, { git: { env: { "A B": "1" } } }, { git: { env: { A: "$(rm -rf ~)" } } }]) {
    const dir = await manifest(join(base, `bad-${Math.random()}`), ["git"], bad)
    await assert.rejects(new ToolEnv({ plugin: "oc-test", manifestDir: dir, dir: join(base, "d"), pixi }).ensure(), /Invalid/)
  }
})

test("findPixi: the option, then PIXI_EXE, then the recorded one, then PATH, then the usual install folders", async () => {
  const base = await scratch()
  const tools = await manifest(base, ["git"], { git: {} })
  const make = async (path: string) => { await mkdir(join(path, ".."), { recursive: true }); await writeFile(path, "#!/bin/sh\n"); await chmod(path, 0o755); return path }
  const home = join(base, "home")
  const local = await make(join(home, ".local", "bin", "pixi"))
  const onPath = await make(join(base, "path", "pixi"))
  const exe = await make(join(base, "exe", "pixi"))
  const option = await make(join(base, "option", "pixi"))
  const data = join(base, "data")
  const find = (env: NodeJS.ProcessEnv, pixi?: string) => new ToolEnv({ plugin: "oc-test", manifestDir: tools, dir: data, env, systemPixi: [], ...(pixi && { pixi }) }).findPixi()
  assert.equal(await find({ HOME: home, PATH: "/usr/bin" }), local)
  assert.equal(await find({ HOME: home, PATH: join(base, "path") }), onPath)
  await mkdir(data, { recursive: true })
  const recorded = await make(join(base, "recorded", "pixi"))
  await writeFile(join(data, "pixi-path"), `${recorded}\n`)
  assert.equal(await find({ HOME: home, PATH: join(base, "path") }), recorded)
  assert.equal(await find({ HOME: home, PATH: join(base, "path"), PIXI_EXE: exe }), exe)
  assert.equal(await find({ HOME: home, PIXI_EXE: exe }, option), option)
  assert.equal(await find({ HOME: join(base, "nobody"), PATH: join(base, "nothing"), PIXI_EXE: join(base, "gone") }, join(base, "gone2")), recorded)
})
