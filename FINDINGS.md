# vimplugin-audit findings — 2026-11 edition

1,897 of the most-starred Vim and Neovim plugins on GitHub, scanned statically (nothing sourced,
required or executed). Aggregates only: no plugin is named here as malicious or vulnerable.

## Method

- **Population.** GitHub topic searches `neovim-plugin`, `vim-plugin`, `nvim-plugin`,
  `neovim-lua-plugin`, `vim-plugins`, `neovim-plugins`, `nvim` (star-sliced to get past the 1,000-result
  cap), `language:"Vim Script"` by stars, plus every `github.com/<owner>/<repo>` link in
  rockerBOO/awesome-neovim's README. 3,306 non-fork repos. A root-tree check (batched GraphQL) kept
  the 2,816 with a runtimepath layout (`plugin/ autoload/ lua/ ftplugin/ ftdetect/ after/ syntax/
  colors/ indent/ denops/ rplugin/ compiler/ python3/ pythonx/`) and no root `init.lua` / `init.vim` /
  `vimrc` (personal configs, Neovim itself, GUIs and unrelated CLI tools drop out here). Ranked by stars.
- **Calibration set:** plugins #1–1,200 (≥ 237 stars): 1,199 fetched (1 tarball failed).
- **Held-out set:** plugins #1,201–1,900 (106–236 stars), disjoint: 699 fetched, 698 scanned (one
  colorscheme-generator repo with thousands of files hit the 300 s per-repo timeout on a heavily
  loaded host and is reported as incomplete, not SAFE).
- Fetch: codeload tarball read in memory; repos over ~1.5 MB on disk (screenshots, vendored
  binaries) via the git tree + raw files of only the scannable paths. Each repo scanned in its own
  subprocess with a hard timeout, 4 workers.
- **Protocol:** rules tuned on the calibration set only, frozen in commit `124accd`, then the held-out
  set was scanned **once**. Nothing was changed after the held-out run.

## Headline

| | Calibration (1,199) | Held-out (698) |
|---|---|---|
| Naive "dangerous API" grep (`system()` / `jobstart` / `io.popen` / `vim.uv.spawn` / `load` / `loadstring` / `curl` …) | 782 (65.2%) | 390 (55.9%) |
| Naive attack-signature regex, no context (HIGH/CRITICAL patterns anywhere, incl. tests / docs / comments) | 18 (1.5%) | 3 (0.4%) |
| HIGH+ before calibration fixes | 5 (0.4%) | — |
| **HIGH+ final** | **0 (0%)** | **1 (0.14%) — a false positive, see below** |
| MEDIUM (reviewable) | 13 (1.1%) | 5 (0.7%) |
| SAFE | 1,186 | 692 |
| Confirmed malicious | 0 | 0 |

**Held-out false positive (reported, not re-tuned):** a Vim *distribution* whose top-level
`install.sh` bootstraps toolchains with the official one-liners (`curl https://sh.rustup.rs -sSf | sh`,
`bash <(curl -sL …go-installer)`). The scanner treats a root `install.sh` as install-time code and
`curl | sh` there as CRITICAL by design; the hosts are the official installers, so this is
legitimate. A fix (an allowlist of well-known official installer URLs, demoting them to MEDIUM) is
obvious but was deliberately not applied so the held-out number stays honest.

## What calibration bought (the noise classes)

What looks dangerous in a Vim/Neovim plugin and isn't:

1. **Everything runs commands.** ~half of all plugins call `system()` / `jobstart` / `vim.system` /
   `io.popen` (git, linters, formatters, LSP servers, `ctags`, `rg`), ~43% use `load` / `loadstring` /
   `luaeval` / `execute` of computed strings (session caches, `vim.inspect` round-trips, string.dump
   RPC), ~22% talk to the network. All INFO, score 0.
2. **The lazy.nvim bootstrap one-liner.** `load(vim.fn.system("curl -s https://raw.githubusercontent.com/folke/lazy.nvim/main/bootstrap.lua"))()`
   is the literal *fetch-and-exec* shape, and 15 calibration plugins ship it (21 have some demoted fetch-and-exec) — in `repro.lua` / `minimal.lua` /
   `minimal_init.lua` bug-report templates that the editor never sources. Treated as dev files.
3. **Install hints in messages.** `echoerr "… curl -fsSL … | sh"`, `vim.health.error(…)`, and
   `echo "… >> ~/.zshrc"` in installer scripts print instructions; matches inside the quoted text of a
   message with no shell sink next to it are demoted.
4. **AI-agent denylists and tests.** Coding-agent plugins carry `"rm -rf /"`, `"cat ~/.ssh/id_rsa"`,
   `"curl … | sh"` as strings in approval / sandbox deny-lists and `*.test.ts` fixtures. Destructive /
   reverse-shell / pipe-to-shell strings now need a shell sink near them.
5. **base64 as transport, not obfuscation.** `loadstring(vim.base64.decode('%s'))` in a format
   template shipping the plugin's *own* `string.dump` bytecode to another Neovim over RPC. Obfuscated
   execution now requires a literal encoded payload.
6. **Shell scripts nobody runs.** `.sh` files inside runtime dirs (`python/pyenv-bootstrap.sh`) and
   dotfile-restore scripts that are not referenced by any plugin code or build hook: capped at MEDIUM.
7. **`make` runs one target.** A Makefile's `test:` target that curls a CI script never runs on
   `build = "make"`; only the default goal and its prerequisites are treated as install-time.
8. **Sandboxed data loads.** A splash/theme registry that downloads a Lua *data* file and evaluates it
   with `load(text, name, "t", {})` (text-only, empty environment): MEDIUM, not HIGH.
9. **AI assistants sending your key to its own API** (36 calibration plugins read `OPENAI_API_KEY`,
   `ANTHROPIC_API_KEY`, `GITHUB_TOKEN` …): INFO. None of them combined a key with a collector,
   tunnel, free-hosting or raw-IP host, and none put a key variable on the same line as an unknown
   hard-coded host.

## What is worth a look (MEDIUM, aggregate)

- **TLS verification off** (`curl -k` / `--insecure` / `wget --no-check-certificate`) in 8 plugins'
  HTTP helpers — mostly old Vimscript web-API shims that pass `-k` unconditionally. Not malicious, but
  a man-in-the-middle can feed them responses.
- **Credential files read by plugin code** (7): `~/.netrc` for a GitHub API client, `gh/hosts.yml` to
  reuse the gh CLI token, `~/.kube/config` path at *startup*, reading another tool's API token from the
  macOS keychain (`security find-generic-password`) to call that vendor's API. Each sends only to the
  service the credential belongs to; reviewable because a later update could change the destination.
  One of the 7 is a plain false positive at MEDIUM: `'.pypirc'` as a key in a filename-to-filetype map.
- **Shell-rc / crontab writes** in 2 repos' helper scripts (unused by the plugin itself).
- **Self-updaters:** none in the calibration set pulled and executed code at runtime outside the
  sandboxed-data case above.
- Modeline expression exploits, `set modelineexpr`, `vim.secure` overrides, reverse shells, env dumps,
  collector hosts, obfuscated loaders: **zero** in either set.

## Takeaways

- The Vim/Neovim plugin ecosystem's most-installed 1,900 plugins are, as of 2026-11, clean of the
  attack shapes seen in npm / PyPI / VS Code — but the *capability* surface is total: half of them run
  shell commands, and every one runs with full user privileges at startup with no review step, no
  signing and no registry to take a package down.
- The shape that would matter most is the one popular plugins already normalise: **fetch-and-exec**
  (the lazy.nvim bootstrap, `curl | sh` build hooks, binary installers). A plugin manager that pins
  commits (`lazy-lock.json`) plus a scan on update is the practical defence.
- Context is what makes a scanner usable here: a context-free grep of the dangerous APIs flags 56–65%
  of plugins; with execution context + combinations, 0–0.14% are HIGH+.
- **Honesty note:** there are very few documented, public malicious Vim/Neovim plugin incidents to test
  against. CVE-2019-12735 (modeline `:source!`) is real; the other canaries transplant shapes from
  neighbouring ecosystems. Recall on a real future attack is unmeasured.

Reproduce: `python3 scripts/bulk_scan.py list ranked.json`, then `scan` / `report` (see the script).
