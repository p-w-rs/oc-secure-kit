# oc-secure-kit

Shared building blocks for the `oc-*` OpenCode plugins. Node built-ins only;
macOS and Linux. This is a library, not a plugin: each plugin vendors a packed
tarball so it builds from its own folder.

```sh
pixi run --locked test     # typecheck + tests
pixi run --locked pack     # -> .local/pack/oc-secure-kit-<version>.tgz (+ sha256)
```

Then in a plugin: `pixi run vendor-kit ../oc-secure-kit/.local/pack/oc-secure-kit-<version>.tgz && pixi run deps-update`.

## Modules

| Module | What it provides |
|---|---|
| `vault` | `Vault`: AES-256-GCM per secret, bound to `(plugin, entity, name)` as associated data. `fileKey` (default, `vault.key`, 0600) or `memoryKey` key sources. Cross-process file lock, atomic writes, change detection. Metadata listing never returns values. |
| `policy` | `PolicyStore`: allow/ask/deny cells per entity × capability. Rows are agents (`*` = any agent) plus per-session-tree overrides. Resolution order: session → agent → `*` → capability fallback. Optimistic revisions for GUI edits. Exports agent rows only. |
| `bridge` | `PermissionBridge`: makes the table authoritative for `<plugin>.<capability>` actions through the host `permission.evaluate` hook; `check()` calls `permission.assert`, so **ask** shows OpenCode's native prompt. Configured native **deny** rules still win. Fails closed. `guardDirectories` (opt-in) denies native file tools inside private directories. `sessionRoots` maps any session to its tree root. |
| `redact` | `Redactor` + `installRedaction`: masks secrets in tool results (URL/JSON/hex encodings, base64 at any alignment). Scoped to the plugin's own tools by default; `"all"` (native tools too) is opt-in. Never throws. |
| `bundle` | `encryptBundle`/`decryptBundle`: portable export files (scrypt + AES-256-GCM, authenticated header, bounded KDF cost, version migrations). `inspectBundle` reads the header without a passphrase; `diffRecords` builds import previews. |
| `requests` | `SecretRequests`: the agent asks for a secret; the user enters it in the GUI. Stores no secret material. |
| `toolenv` | `ToolEnv`: a plugin's own command-line tools, a locked Pixi environment (conda-forge) shipped with the plugin as `tools/pixi.toml`, `tools/pixi.lock` and `tools/commands.json`, installed once per version into `<dir>/<stamp>` (cross-process lock, `ready` marker, `prune()` keeps one older version). `shims()` gives the folder of launchers for the commands the agent may run; `bin()` the absolute path of a program for the plugin's own spawns. Pixi is found through `PIXI_EXE`, the one recorded at the last install, PATH and the usual install folders. Self-contained, so plugins without the kit can copy the file. |
| `shell` | `ShellSupplier`: supplies values (env, folders put first on PATH through `Supply.path`, a per-command run dir) to the agent's native shell commands that reference them, masks their output (redactor plus extra patterns), appends notes, and runs an `onDone` hook when the command ends. A command moved to the background (asked for, or past its timeout) keeps its run dir until it exits: register `watchShells(ctx.event, supplier, warn)` with the plugin's registrations so the supplier follows the server's shell events (it reconnects; without events a 24 h cap applies), and `maskModelRequests(ctx.session, supplier, warn)` so its output, which comes back as a message, is masked on the way to the model. Register `after` for every tool (it also masks a background command's output read back later). `RunDir`: private per-command directories with a grace-period sweep. |
| `mcpauth` | Browser sign-in to remote MCP servers (protected-resource and authorization-server metadata, dynamic client registration as a public client, PKCE, loopback callback, resource indicators, refresh) and `McpClient`, a minimal Streamable-HTTP MCP client (sessions, 401 retry, expired-session renewal). |

## The OpenCode TUI view (`tui/admin.tsx`)

One Solid file that gives a plugin the same view in the OpenCode TUI as its Settings page in
OpenCode Desktop: a slash command opens a menu of its accounts or machines and what each can do
(browser sign-in with the code and link, a token, key or secret typed into a masked field,
refresh, sign out, default, the permission table, removal), what agents are waiting for (also
announced by a toast), and export and import of the encrypted bundle. Forms come from the
plugin's RPC JSON Schemas; every call goes through the plugin's existing RPC (`<plugin>.admin`), so
the server part and the desktop GUI are unchanged.

It is not part of the packed library: `pixi run sync-tui` copies it into every plugin next to
this folder that has a `plugin/tui.tsx` (as `plugin/tui-admin.tsx`, marked as generated), and
`pixi run sync-tui-check` fails when a copy differs. A plugin describes itself in
`plugin/tui.tsx` (`define`, `accountItems`, `newAccountItem`, `settingItems`) and exports it as
`./tui` in its package.json.

## Settings › Accounts in OpenCode Desktop (`gui/accounts.ts`)

One page in OpenCode Desktop 2.6 (GUI plugin contract 1.22) shared by the account plugins: a tab per
service with its accounts (or machines and env vars), sign-in, tokens and secrets typed into masked
dialogs, the default account, the allow/ask/deny table folded under "Who may do what", what agents are
waiting for, and export and import (the server writes the bundle into Downloads and reads the file you
pick). Each plugin's `gui/init.ts` calls `setupAccounts(ctx, { service, rpcId, title, icon })`; the
plugin with the newest copy draws the page, and every call goes through that plugin's RPC
(`<plugin>.admin`). What differs per service lives in `SERVICES` in the same file.

It is not part of the packed library: `pixi run sync-gui` copies it into every plugin next to this
folder whose `gui/init.ts` imports it (as `gui/accounts.ts`, marked as generated), and
`pixi run sync-gui-check` fails when a copy differs. Bump `ACCOUNTS_KIT` with every change.

All files live in the plugin's data directory (`pluginDataDir`: `$XDG_DATA_HOME/<plugin>`,
default `~/.local/share/<plugin>`), created with mode 0700/0600.

## Security limits

These are best-effort protections against accidents and casual misuse, not a
boundary against code running as the same OS user:

- The key file sits next to the vault. Anything running as you, including the
  agent's shell, can read it. `guardDirectories` is opt-in and blocks only native
  file tools, and only for paths inside the directory.
- Redaction catches known encodings only. A deliberate transformation (reversing,
  splitting, other encodings) gets through.
- Output of a command moved to the background reaches the model as a message
  from OpenCode, not as a tool result. `maskModelRequests` masks the plugin's
  known secrets there (and tokens the command printed, for commands this plugin
  process supplied) in each outgoing model request; OpenCode's stored history
  and the command's output file keep the raw text.
- "GUI only" for permission edits and export/import is enforced by not exposing
  those operations as agent tools. A same-user process could still call the
  local server directly.

`memoryKey` lets a plugin unlock the vault from a passphrase instead. The vault
file format stays the same.
