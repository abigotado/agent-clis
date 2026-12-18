# Agent harness

Canonical, provider-neutral agent configuration for this repository. Everything
under this directory is committed; the provider-specific output is generated.

## Canonical inputs

| Path | Purpose |
| --- | --- |
| `agents.toml` + `agents/*.md` | agent registry and prompts |
| `rules/*.md` | shared working rules, routed from the root `AGENTS.md` |
| `skills/*/SKILL.md` + `skills/*/agents/openai.yaml` | cross-provider skills |
| `hooks.toml` + `hooks/*` | pre- and post-tool-use hooks |
| `permissions.toml` | explicit allow / ask / deny policy |
| `providers/*.toml` | provider adapter settings |
| `scripts/sync-rules.py` | Cursor rule mirror sync, and the `RULES` / `CLI_RULES` registries |
| `tests/` | harness unit tests |

Per-CLI rules live outside this directory, in `<cli>/rules/`, because the
provider compiler loads everything under `.agents/rules/` in every session. Each
CLI directory has its own `AGENTS.md`, which the root `AGENTS.md` points to and
which routes that CLI's rules. They are registered in the `CLI_RULES` dict of
`scripts/sync-rules.py`.

This directory is the **only** copy of these files in the repository. Nothing
here is duplicated into a committed provider directory.

## Generated outputs

`.claude/` and `.codex/` are compiled and **git-ignored**. Never edit or commit
them — the next compile prunes the edit, and hook commands render with an
absolute path, so committing them would bake one machine's checkout into the
repo. CI enforces this in `.github/workflows/ci.yaml`.

Tracked `.cursor/rules/*.mdc` files are compatibility mirrors rendered from
`rules/*.md` and `<cli>/rules/*.md` (the latter as `<cli>--<name>.mdc`). They are committed because Cursor has no compile step.

## Commands

```bash
# Provider mirrors, via the vendored compiler (needs no ~/.agents):
python3 .agents/scripts/compiler.py
python3 .agents/scripts/compiler.py --check

# Cursor mirrors, via the one script this repository does carry:
python3 .agents/scripts/sync-rules.py          # rewrite .cursor/rules/*.mdc
python3 .agents/scripts/sync-rules.py --check  # report drift, write nothing

python3 -m unittest discover -s .agents/tests -p 'test_*.py'
```

`sync-rules.py` defaults its repository root from its own location, so it takes
no arguments. Both scripts need the standard library only; set
`AGENT_HARNESS_PYTHON` when the first `python3` on PATH is not the interpreter
the hooks should use.

## Why the compiler is vendored

The provider compiler is committed at `.agents/scripts/compiler.py`, a
byte-identical copy of the global harness's compiler, with `compiler.pin` beside
it naming the harness commit and sha256 it came from. The pre-push hook and CI
run that copy, never the global harness copy, so a change to the global harness
cannot break a push or this repository's CI. Contributors need no
`~/.agents`.

`compiler.py --verify-vendored` fails when the copy no longer matches its pin.
Never edit the copy by hand; move it forward with the global harness's
`vendor.py .agents/scripts` (or `agent-projects upgrade`) and review the result
like any other commit.

`scripts/sync-rules.py` is committed for a separate reason: the compiler emits
nothing for Cursor, so there is no shared tool to fall back on. Cursor also has
no compile step, which is why `.cursor/rules/*.mdc` is the one generated
artifact the repository tracks.

Two consequences worth knowing:

- **CI verifies compilation.** It checks the pin, renders the mirrors into the
  runner's checkout and runs `--check`, besides the untracked-mirror check, the
  Cursor sync and the harness tests.
- **No `.claude/CLAUDE.md` shim.** `providers/claude.toml` sets
  `instruction_shim = false`: the repository tracks its own root `CLAUDE.md`,
  and the shim's relative `@AGENTS.md` would resolve against `.claude/`, where
  no `AGENTS.md` exists. The first compile after the change prunes an older
  shim from that checkout.
If the vendored compiler is ever out of date and a rename leaves stale generated
files behind, the output is git-ignored, so discarding and rebuilding is always
safe:

```bash
rm -rf .claude .codex
python3 .agents/scripts/compiler.py
```

## Hook paths

`hooks.toml` commands use the `{claude_hook_dir}` placeholder rather than
`{root}/.agents/hooks`. The compiler mirrors every canonical hook into the
provider's own hook directory, so referencing `.agents/hooks` directly would
leave those mirrors unreferenced. Available placeholders are `{python}`,
`{compiler}`, `{root}`, `{source}`, and `{claude_hook_dir}`.

`pre_push_guard` sets `on_failure = "block"`: Claude otherwise runs the command
when a `PreToolUse` hook crashes, times out, or cannot find its interpreter.

## Agents and permissions

Every role in `agents.toml` pins `claude_effort` to the level of the operator's
delegation table (only cli-contract-guardian has no row there; its `high` is a
judgement), and none caps its turns: a capped subagent stops without a report,
and a reviewer stopped that way records no review. A pin is a fixed level, not a
floor, and a value passed at spawn overrides it either way: the planner runs at
strong high (opus, or gpt-6.2-astra on Codex) under the plan gate; the advisor
passes `effort: xhigh` on risk; the adversarial review and the reviewer run at
strong xhigh (opus, or gpt-6.2-astra on Codex) on risk; a re-review after a fix
passes `model: sonnet` with `effort: medium`, or opus high on a contract,
authorization or recovery change.
`reviewer` and `adversarial-review` close with `Reviewed commit: <sha>` and a
verdict line, which is what the review record is keyed to.

`providers/claude.toml` sets `validation = "strict"`, so the compile refuses a
duplicate rule, a `Write(...)` deny (Claude folds Write into Edit, so such a
rule matches nothing; the `Edit(...)` denies cover it), and a Bash rule that
would mean something different in the Codex policy.

Settings ownership stays `merge` and hook paths stay absolute: those
project-scope options protect committed provider output, and this repository's
output is git-ignored. `providers/codex.toml` follows the home harness:
`sandbox = "off"` runs the Codex main thread and writable agents with the
built-in `:danger-full-access` profile, so hooks, approvals and the generated
rules, not an OS sandbox, are the protection; read-only agents keep the
generated read-only profile, and `max_depth = 1` and
`default_permissions = "agent-harness"` match the home file. `sandbox_mode =
"workspace-write"` is only the compiler's migration assertion, not the switch.
`emit_skills`, `home_seals` and `worktree_parents` apply only at global scope,
so they are not copied. `skills_root_manifest` names a skills installer's
manifest, and this repository has no such installer, so it is left unset.

Consequences of `sandbox = "off"`:

- The `Read(...)`/`Edit(...)` credential denies reach Codex only as filesystem
  entries of the generated profiles. The main thread and writable agents select
  `:danger-full-access` instead, so the denies no longer bind them; they bind
  Claude and the Codex read-only agents. For the main thread and writable agents
  only the Bash prefix rules and the hooks still apply.
- The macOS keychain becomes usable by Codex agents here (under the workspace or
  read-only sandbox every legacy keychain call fails with -50, as measured in
  the `core/` secret-store work); read-only agents still cannot use it.
- Only the Codex main thread or a writable agent can write
  `<git common dir>/agent-review` and the CLI's own state directory. Read-only
  `reviewer` and `adversarial-review` jobs, and a `codex exec` job started
  read-only from another session, still cannot, so the session that started a
  review records it.
- `max_depth = 1` follows the home file, and the Codex `orchestrator` runs as a
  depth-1 subagent, so it cannot start agents of its own. Orchestrate from the
  main thread, or raise `max_depth` here as a project deviation.

## Adding a rule

1. Write `rules/<name>.md` for a shared rule, or `<cli>/rules/<name>.md` for a
   rule specific to one CLI. It must be flat — the sync script rejects nesting.
2. Register it in the `RULES` dict (shared) or under its CLI in the `CLI_RULES`
   dict (per-CLI) in `scripts/sync-rules.py` with a description, `always_apply`,
   and `globs`. An unregistered rule, or a `rules/` directory under a top-level
   directory that is not a `CLI_RULES` key, is a hard error, not a warning.
3. Add a row to the router table in the root `AGENTS.md` (shared) or in the
   CLI's own `AGENTS.md` (per-CLI).
4. Run the compiler and the rule sync, then confirm `git status --porcelain` is
   clean.
