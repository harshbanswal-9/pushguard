# pushguard

A git pre-push hook that reviews your code with Claude before it reaches GitHub, fixes what
it confirms, and commits the fixes for you to check. It runs on your Claude Code login, so
no API key is needed. Install it once and it works in every repo, with no setup per repo.

On each push:

1. **CSync checks.** Fast local checks for problems that fail a CSync run: names and IDs
   copied from a real system, "clone"/"replica" wording, restricted words, absolute URLs,
   `alert()`, missing keyboard-shortcut entries, migration heads, an app import on a
   throwaway database, state schema and `app.config`. Claude is used only to confirm
   wording hits in context. Confirmed issues are fixed, committed and checked again.
2. **Code review.** Scanners run, then a Claude review, then a second Claude pass that
   verifies each finding. Confirmed issues are fixed. The repo's own lint/type check must
   pass before the fixes are committed.
3. **Push.** If nothing needed fixing, your push goes through. If fixes were committed,
   pushguard stops the push so you can check them, and you run `git push` again. That
   second push is not reviewed again.

CSync checks that need a particular layout (alembic migrations, `keyboards.json`, a
Dockerfile) skip themselves in repos without it, so the same install works everywhere.

Every push ends with a table:

| S.No. | Issue | Severity | Need to fix | Resolved |
|---|---|---|---|---|
| 1 | `app/users.py:5` SQL injection in get_user | critical | yes | Yes: now uses a bound parameter |

## Install (once per person)

You need git, Python 3, and Claude Code (installed and signed in).

```sh
git clone https://github.com/harshbanswal-9/pushguard.git ~/pushguard
cd ~/pushguard && ./install.sh
```

Open a new terminal and restart VS Code. Every `git push` in every repo is now reviewed.

- **How it hooks in:** `install.sh` sets one global hooks folder
  (`git config --global core.hooksPath`). Each repo's own hooks (simple-git-hooks,
  commit-msg checks and so on) still run after pushguard.
- **Repos with their own hooks folder** (husky sets `core.hooksPath` per repo) skip global
  hooks. Run `pushguard install-hook` there to see the one line to add.
- **Optional scanners:** `brew install gitleaks semgrep bandit` (skipped when missing).
- **Update:** `git pull` in `~/pushguard`. **Remove:** `./uninstall.sh`.

## Use

| Command | What it does |
|---|---|
| `git push` | Reviews only the commits GitHub doesn't have yet |
| `PUSHGUARD_SKIP=1 git push` | Skips pushguard once |
| `pushguard` | Reviews unpushed commits now, without pushing |
| `pushguard --full` | Reviews the whole branch against the default branch |
| `pushguard --fix` | Reviews and fixes without asking |
| `pushguard setup` | What it worked out for this repo: kinds of file, rules, check command, CSync, scanners, learning |
| `pushguard --csync` | Only the CSync checks: ~2 s, no Claude calls, no cost |
| `pushguard off` / `on` | Turns pushguard off or back on |
| `pushguard status` | Shows whether it is on, plus the main settings |
| `pushguard report` | Opens this branch's newest report |
| `pushguard learn --status` | How many CodeRabbit comments pushguard had, and the learned lists |
| `pushguard learn --pr 12` | Learns from a PR's CodeRabbit comments (all count as misses if pushguard never reviewed it) |
| `pushguard learn --now` | Learns from the misses waiting now instead of waiting for 5 |

## What it works out by itself

- **Default branch:** `origin/HEAD`, then `main` or `master`.
- **The check that fixes must pass,** in this order: `scripts/verify.sh`, then the
  `lint`/`typecheck` scripts in `package.json` (run with pnpm, yarn, bun or npm based on
  the lockfile), then `ruff check` on changed Python files.
- **No check found:** fixes are left uncommitted in your working tree, never committed
  unchecked. Set `fix.post_fix_command` to the repo's check to change that.
- **Repo rules:** `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `.github/copilot-instructions.md`,
  `.cursorrules` and `.coderabbit.yaml`, when the repo has them.
- **CSync checks:** on only in repos that look like CSync environments (at least two of
  `keyboards.json`, `grade.sh`, `grader/`, `app.config`, `backend/data/state_schema.json`).
  Ordinary repos never see them.
- **Checklists per kind of file:** frontend, backend, docs and seed files are recognised
  by extension and path.
- **Learned lists:** each repo gets its own, built from the CodeRabbit comments it missed
  (needs the `gh` CLI, signed in). Nothing is shared between repos.

The first push in a repo prints what it found. `pushguard setup` shows it again any time.
The installer also installs the scanners (gitleaks, semgrep, bandit) and `gh` with Homebrew
or pip when they are missing; set `PUSHGUARD_NO_SCANNERS=1` to skip that.

## How it finds Major and Minor issues

1. **Review:** Claude reads the diff and opens the code it calls and that calls it. It
   works through a general checklist (validation, business rules, transactions, errors,
   security, API contracts, performance, docs and tests) and a question list for the kind
   of file:
   - frontend: pending saves, error states, stale drafts, keyboard and focus
   - backend: check-then-write races, dates and time zones, 422/409 instead of 500,
     migrations for existing databases
   - docs: stale facts, broken links, trackers out of sync
   - seed and fixture scripts: seeded rows that break the app's own rules (two holders
     of one slot, a check that ignores the row's kind, dates out of order), lookups that
     miss a column, approvals that disagree with what they approve, re-runs and resets

   It traces each change the way the review comments it learned from were found: the
   normal path, then a second actor (a pending save, a failed request, a second request,
   a future effective date, the bulk or approval path), then the callers, other writers
   and docs outside the diff. It also looks in five ways that a line-by-line read
   misses: statements that contradict the code or older lines (contradiction), rows that
   break rules the app enforces elsewhere (invariants), a fix applied to one path but not
   to the others that do the same job (siblings), states an item can reach that the
   change does not handle (lifecycle), and new disabled or required states that leave
   the user unable to finish or undo (the user's way out). It keeps a finding only when
   it can write a concrete failure scenario (inputs, steps, wrong result), and titles it
   as the failure.
2. **Severity, as defined in its instructions:**
   - **critical:** breaks production, loses or corrupts data, or leaks secrets
   - **major:** wrong behaviour or wrong data on a normal path
   - **minor:** an edge case, a misleading doc or test, or a low-impact defect
3. **Verify:** a second, cheaper model checks every finding in parallel batches, with the
   code around each line in front of it. It walks the scenario, drops false ones, drops
   findings away from the changed lines unless this push causes them, and corrects a wrong
   severity. A finding it could not check is never auto-fixed (a critical one still asks
   "Push anyway?").

A Claude call that times out or returns no result is retried once. If one review pass
still fails, the others are kept and the summary says the review is incomplete.

Severity is Claude's judgment against those definitions, so it can vary between runs. Only
the scanners (gitleaks, semgrep, bandit) give the same answer every time.

## Doc checks (free)

Before Claude runs, plain pattern checks read the Markdown lines a push adds. No Claude
call is needed:

- a table row with a different number of cells than its header
- an id (`D-012`, `G-3`, `C4`) defined twice in one table, heading list or file
- a cited file path that is not in the commit (gitignored paths are allowed)
- an absolute local path (`/Users/...`)
- a citation that has no entry in the project's source log, or whose source text was not
  saved (set `doc_checks.citations` and `doc_checks.unsaved_pattern`)

Findings a script can settle are reported as they are. Wording hits ("confirmed" with no
source on the line, an id repeated across two tables) go to the verify pass first.

## Learning from CodeRabbit

After a push, the CodeRabbit watch waits for CodeRabbit's review of that commit. It then
compares each CodeRabbit comment with pushguard's own report for the commit (one cheap
call), and logs the comments pushguard missed. Once 5 misses are waiting
(`learn.distill_after`), one more call turns them into review questions, one list per kind
of file, in `rules/local/learned_<repo>_<area>_auto.md` (gitignored). The next review
reads them.

It learns patterns, not comments. Each entry is a kind of defect plus the way of looking
that finds it ("compare the deferred path's checks with the immediate path's"). Entries
that name anything from the comments (files, functions, fields, ids) are dropped. The
comment text is deleted from the log once it has been learned from. A miss the built-in
checklist already covers is counted, not added. Edit the learned files freely: the next
run merges with what is there.

## Reports

Each review is saved under `reports/<repo>/<branch>/` in this folder (gitignored, so it
stays on your laptop). `pushguard report` opens the newest. If the repo uses CodeRabbit and
`gh` is signed in, pushguard also notifies you when CodeRabbit reviews your push and saves
its comments as `<sha>.coderabbit.md`.

## Settings

Defaults live in `config.json`. Put your own changes in `config.local.json` (same keys,
gitignored), so `git pull` never conflicts with them.

| Key | Default | Meaning |
|---|---|---|
| `enabled_repos` | `["*"]` | Repos pushguard reviews (`"*"` means all) |
| `push.mode` | `manual` | `manual`: commit fixes, then you push. `auto`: pushguard pushes them |
| `fix.mode` | `auto` | `auto` fixes without asking, `ask` asks first, `off` never fixes |
| `fix.after_fix` | `commit` | `stop`: leave fixes uncommitted for you to check |
| `fix.post_fix_command` | `auto` | The check fixes must pass; `auto` detects it (see above) |
| `fix.commit_without_check` | `false` | `true` commits fixes even when the repo has no check |
| `fix.protected_paths` / `csync.protected_paths` | `scripts/*`, `docker/start.sh`, `.github/*`, `CODEOWNERS` | Never auto-fixed, only reported |
| `csync.repos` | `"auto"` | `"auto"`: repos that look like CSync environments; `["*"]`: every repo; or a list of repo names |
| `csync.block` | `false` | Structural CSync failures always ask "Push anyway?"; `true` makes confirmed wording hits ask too |
| `csync.import_check` / `main_status` | `true` | App import on a throwaway database (needs `uv`); main's CSync result (needs `gh`) |
| `csync.extra_patterns` / `extra_known_strings` | `[]` | Your project's own patterns and strings that failed real CSync runs |
| `default_branch` | `auto` | What a branch is compared with |
| `review_passes` | `2` | Focused passes for a normal push |
| `review.single_pass_under_lines` | `200` | Smaller pushes get one pass |
| `review.max_files_per_pass` / `max_passes` | `30` / `4` | Big pushes are split into groups of files by kind |
| `review.repo_docs` | `AGENTS.md`, `CLAUDE.md` | Repo rule files given to the review |
| `review.areas.<area>.rules_files` | `[]` | Extra question lists of your own for frontend, backend or docs files |
| `extra_rules_files` | `rules/csync_checks.md` | Extra rule files given to the review |
| `block_on` | `["critical"]` | Severities that ask "Push anyway?" when they could not be fixed |
| `block_on_secrets` | `true` | A gitleaks hit asks "Push anyway?" (secrets are never auto-fixed) |
| `fail_open` | `true` | If pushguard itself errors, the push still goes ahead |
| `claude.effort` / `verify_effort` / `fix_effort` | `high` / `medium` / `medium` | Depth of the review, the verify pass and the fix |
| `claude.model` / `verify_model` / `fix_model` | your default / `sonnet` / your default | Model for each stage |
| `claude.fallback_model` | `sonnet` | Used when the main model is overloaded |
| `claude.retries` | `1` | Retries for a failed call (not for one that hit its budget) |
| `claude.verify_batch` | `12` | Findings per verify call; batches run in parallel |
| `review.docs_effort` | same as `claude.effort` | Effort for a group of only docs files (`medium` saves ~10% on docs pushes but missed findings in testing) |
| `repo_overrides.<repo>` | none | Settings for one repo, merged over the rest (lists replace) |
| `claude.max_budget_usd` | `3` | Cost cap for each Claude call |
| `scanners.*` | `true` | Run gitleaks, semgrep, bandit when installed |
| `coderabbit_watch.enabled` | `true` | Notify when CodeRabbit reviews the pushed commit |
| `learn.enabled` / `auto_distill` | `true` / `true` | Log CodeRabbit comments pushguard missed; learn from them automatically |
| `learn.distill_after` | `5` | Misses to collect before learning |
| `learn.model` / `distill_model` | `sonnet` / your default | Model that matches comments / that writes the patterns |
| `learn.max_entries_per_area` | `40` | Cap on each learned list |
| `doc_checks.enabled` | `true` | The free Markdown checks |
| `doc_checks.citations` | `[]` | `{"pattern": regex with one group, "index_files": [globs]}`: citations that must appear in a source log |
| `doc_checks.unsaved_pattern` | none | A regex matching a source-log row whose text was not saved |
| `review.seed_globs` | `*seed*`, `*fixture*`, ... | Files that get the seed-data questions |

## Cost and accuracy

Measured on one private project's past pull requests (2026-12-03), at list price. On a
Claude subscription it counts against your plan's usage instead.

| Push | Cost | Time |
|---|---|---|
| 1 file, 26 lines | $0.64 | ~1 min |
| 4 files, 97 lines | $0.80 | ~1.5 min |
| 15 files, 186 lines | $3.71 | ~4 min |
| Whole PR, 550 to 2,500 lines | $3.50 to $8.60 | 3 to 5.5 min |
| Same commits pushed again | $0 | instant |

Fixing adds one more Claude call when something needs fixing. The CSync checks cost nothing
unless a wording hit needs Claude to read it. Most of the cost is Claude
reading files to confirm bugs, so small, frequent pushes are cheapest.

Accuracy was measured against CodeRabbit's first-round comments on 6 PRs that were not
used for tuning:
- **With project-specific question lists:** about 59% of CodeRabbit's Majors.
- **With only the general lists:** 44 to 47%.

Re-measured 2026-12-08 on two more PRs (one backend and docs, 35 files; one docs only,
11 files), old prompt against the current one, at the commit CodeRabbit first reviewed:

| | Old | Current |
|---|---|---|
| CodeRabbit Majors caught | 0 of 2 | 2 of 2 |
| All CodeRabbit comments matched | about 4.5 of 25 | about 7.5 of 25 |
| Cost for both PRs | $7.78 | $5.33 |

Most of what it still misses are research-doc nits (save the source text, keep a question
open, unique ids). Two PRs is a small sample: treat these numbers as a direction.

Re-measured 2026-12-09 on 6 more PRs (4 from one repo, 2 from another; 11 CodeRabbit
review rounds, 46 comments), reviewing exactly the commits CodeRabbit reviewed. The
learned lists used for this test were learned only from 5 other PRs, so nothing in the
test was seen while learning:

| | Before (doc checks, learning, seed list and methods off) | Now |
|---|---|---|
| CodeRabbit Majors caught | 7 of 17 | 9 of 17 |
| All CodeRabbit comments matched | 15 of 46 | 18 of 46 |
| Cost for the 11 rounds | $43.87 | $38.09 |

A gain, but a modest one on a small sample: two rounds got worse by one comment each, and
runs vary. The doc checks matched none of CodeRabbit's comments in this test (they did
catch an earlier PR's empty table columns and duplicate ids), but they cost nothing.

It is a strong fallback when CodeRabbit is rate limited, not a replacement. It has not been
measured on other projects.

CSync checks, replayed on 12 commits: 1 of the 4 real CSync failures flagged, and false
alarms on 5 of the 8 commits that passed (all from wording patterns). That is why wording
hits only warn by default, while structural failures always stop the push.
