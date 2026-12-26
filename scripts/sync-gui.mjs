// Copies gui/accounts.ts, the Settings › Accounts page shared by the oc-* account plugins, into each plugin next to
// this folder as gui/accounts.ts.
//   node scripts/sync-gui.mjs            copy it into every plugin that has a gui/init.ts importing it
//   node scripts/sync-gui.mjs --check    exit 1 if a copy differs (CI, release checks)
//   node scripts/sync-gui.mjs oc-github  only these plugins
import { readdir, readFile, stat, writeFile } from "node:fs/promises"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..")
const parent = dirname(root)
const args = process.argv.slice(2)
const check = args.includes("--check")
const only = args.filter(arg => !arg.startsWith("--"))
const source = await readFile(join(root, "gui", "accounts.ts"), "utf8")
const header = "// GENERATED from oc-secure-kit/gui/accounts.ts by oc-secure-kit's scripts/sync-gui.mjs: edit it there.\n"
const wanted = header + source

const exists = async path => { try { await stat(path); return true } catch { return false } }
let differing = 0, written = 0
for (const name of (await readdir(parent)).sort()) {
  if (only.length && !only.includes(name)) continue
  const init = join(parent, name, "gui", "init.ts")
  if (!await exists(init) || !(await readFile(init, "utf8")).includes("./accounts")) continue
  const target = join(parent, name, "gui", "accounts.ts")
  const current = await readFile(target, "utf8").catch(() => undefined)
  if (current === wanted) continue
  if (check) {
    differing++
    console.log(`${name}: gui/accounts.ts differs from oc-secure-kit/gui/accounts.ts`)
  } else {
    await writeFile(target, wanted)
    written++
    console.log(`${name}: wrote gui/accounts.ts`)
  }
}
if (check && differing) process.exit(1)
if (!check) console.log(written ? `updated ${written} plugin(s)` : "every copy is up to date")
