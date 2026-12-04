// Copies tui/admin.tsx, the OpenCode TUI view shared by the oc-* plugins, into each plugin next to
// this folder as plugin/tui-admin.tsx.
//   node scripts/sync-tui.mjs            copy it into every plugin that has a plugin/tui.tsx
//   node scripts/sync-tui.mjs --check    exit 1 if a copy differs (CI, release checks)
//   node scripts/sync-tui.mjs oc-github  only these plugins
import { readdir, readFile, stat, writeFile } from "node:fs/promises"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..")
const parent = dirname(root)
const args = process.argv.slice(2)
const check = args.includes("--check")
const only = args.filter(arg => !arg.startsWith("--"))
const source = await readFile(join(root, "tui", "admin.tsx"), "utf8")
const header = "// GENERATED from oc-secure-kit/tui/admin.tsx by oc-secure-kit's scripts/sync-tui.mjs: edit it there.\n"
const wanted = header + source

const exists = async path => { try { await stat(path); return true } catch { return false } }
let differing = 0, written = 0
for (const name of (await readdir(parent)).sort()) {
  if (only.length && !only.includes(name)) continue
  const plugin = join(parent, name, "plugin")
  if (!await exists(join(plugin, "tui.tsx"))) continue
  const target = join(plugin, "tui-admin.tsx")
  const current = await readFile(target, "utf8").catch(() => undefined)
  if (current === wanted) continue
  if (check) {
    differing++
    console.log(`${name}: plugin/tui-admin.tsx differs from oc-secure-kit/tui/admin.tsx`)
  } else {
    await writeFile(target, wanted)
    written++
    console.log(`${name}: wrote plugin/tui-admin.tsx`)
  }
}
if (check && differing) process.exit(1)
if (!check) console.log(written ? `updated ${written} plugin(s)` : "every copy is up to date")
