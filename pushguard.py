#!/usr/bin/env python3
"""pushguard: CSync checks, security scanners and a headless Claude Code review on every push.

Stages: CSync pre-push checks -> scanners -> review -> verify each finding
        -> (optional) fix -> report table -> gate.

Usage:
  pushguard.py hook <remote> <url>        called by the pre-push hook; refs on stdin
  pushguard.py [review] [--base REF] [--full] [--fix] [--csync]
                                          manual review of HEAD; nothing is pushed

Stdlib only, Python 3.9+. Uses your Claude Code login (no API key).
"""
import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
from pathlib import Path

HOME_DIR = Path(__file__).resolve().parent
CONFIG_PATH = HOME_DIR / "config.json"
STATE_DIR = Path(os.environ.get("PUSHGUARD_STATE_DIR") or os.environ.get("AI_REVIEWER_STATE_DIR") or HOME_DIR / ".state")
REPORT_DIR = Path(os.environ.get("PUSHGUARD_REPORT_DIR") or os.environ.get("AI_REVIEWER_REPORT_DIR") or HOME_DIR / "reports")
ZERO = "0" * 40
PROMPT_VERSION = "10"
SEVERITIES = ["critical", "major", "minor"]
CATEGORIES = ["bug", "security", "csync", "repo-rule", "performance", "other"]

for extra in (str(Path.home() / ".local/bin"), "/opt/homebrew/bin"):
    if extra not in os.environ.get("PATH", "").split(":"):
        os.environ["PATH"] = extra + ":" + os.environ.get("PATH", "")

USE_COLOR = sys.stderr.isatty()


def color(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def say(text=""):
    print(text, file=sys.stderr, flush=True)


# ----------------------------------------------------------------- git helpers

def run(args, cwd=None, check=True, timeout=None, input_text=None, env=None):
    proc = subprocess.run(args, cwd=cwd, input=input_text, capture_output=True, text=True, timeout=timeout,
                          env=None if env is None else {**os.environ, **env})
    if check and proc.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])} failed: {proc.stderr.strip()[:500]}")
    return proc


def git(repo, *args, check=True):
    return run(["git", *args], cwd=repo, check=check).stdout.strip()


def object_exists(repo, sha):
    return run(["git", "cat-file", "-e", f"{sha}^{{commit}}"], cwd=repo, check=False).returncode == 0


def is_ancestor(repo, older, newer):
    return run(["git", "merge-base", "--is-ancestor", older, newer], cwd=repo, check=False).returncode == 0


def repo_name(repo):
    common = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir"))
    return common.parent.name


# ----------------------------------------------------------------- range plan

def plan_hook_range(repo, local_sha, remote_sha, default_branch):
    """What a push adds. Already-pushed commits were reviewed at the previous push."""
    if remote_sha != ZERO and object_exists(repo, remote_sha) and is_ancestor(repo, remote_sha, local_sha):
        return remote_sha, "incremental"
    base = git(repo, "merge-base", local_sha, default_branch)
    if remote_sha == ZERO:
        return base, "full (first push of this branch)"
    return base, "full (history rewritten: rebase or force push)"


def plan_manual_range(repo, head, default_branch, base_ref, full):
    if base_ref:
        return git(repo, "rev-parse", base_ref), f"manual (since {base_ref})"
    branch_base = git(repo, "merge-base", head, default_branch)
    if full:
        return branch_base, "full (whole branch)"
    upstream = git(repo, "rev-parse", "--verify", "-q", "@{u}", check=False)
    if upstream and is_ancestor(repo, upstream, head) and upstream != head:
        return upstream, "incremental (unpushed commits)"
    return branch_base, "full (whole branch)"


def load_excludes(repo, cfg):
    globs = list(cfg.get("exclude", []))
    rules = repo / ".coderabbit.yaml"
    if rules.exists():
        globs += re.findall(r'^\s*-\s*["\']!([^"\']+)["\']', rules.read_text(), re.M)
    return globs


def excluded(path, globs):
    for g in globs:
        if fnmatch.fnmatch(path, g) or (g.startswith("**/") and fnmatch.fnmatch(path, g[3:])):
            return True
    return False


def reviewable_files(repo, base, head, default_branch, globs):
    changed = git(repo, "diff", "--name-only", "--diff-filter=ACMR", base, head).splitlines()
    # Only files this branch itself changed, so merging main in does not drag
    # other people's work into the review.
    branch_base = git(repo, "merge-base", head, default_branch)
    own = set(git(repo, "diff", "--name-only", branch_base, head).splitlines())
    return [f for f in changed if f in own and not excluded(f, globs)]


def build_diff(repo, base, head, files, max_chars):
    parts, omitted, total = [], [], 0
    for f in files:
        d = git(repo, "diff", "-U5", base, head, "--", f)
        if total + len(d) > max_chars:
            omitted.append(f)
            continue
        parts.append(d)
        total += len(d)
    return "\n".join(parts), omitted


# ----------------------------------------------------------------- scanners

def export_files(repo, head, files, dest):
    """Scan the committed version of each file, not the working tree."""
    if not files:
        return
    archive = Path(dest) / "_head.tar"
    run(["git", "archive", "--format=tar", "-o", str(archive), head, "--", *files], cwd=repo)
    with tarfile.open(archive) as tar:
        tar.extractall(dest)
    archive.unlink()


def scan_gitleaks(repo, base, head):
    exe = shutil.which("gitleaks")
    if not exe:
        return None, "not installed"
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "leaks.json"
        common = ["--log-opts", f"{base}..{head}", "--redact", "--no-banner",
                  "--report-format", "json", "--report-path", str(out), "--exit-code", "0"]
        has_git_cmd = run([exe, "git", "--help"], check=False).returncode == 0
        args = [exe, "git", *common, "."] if has_git_cmd else [exe, "detect", "--source", ".", *common]
        run(args, cwd=repo, check=False, timeout=300)
        data = json.loads(out.read_text() or "[]") if out.exists() else []
    return [{
        "source": "gitleaks", "severity": "critical", "category": "security",
        "file": d.get("File"), "line": d.get("StartLine") or 0,
        "title": f"Possible secret ({d.get('Description')})",
        "explanation": f"gitleaks rule {d.get('RuleID')} matched in commit {str(d.get('Commit'))[:9]}.",
        "suggestion": "Remove it from the commit and rotate the credential.",
    } for d in data], None


def scan_semgrep(scan_dir, files):
    exe = shutil.which("semgrep")
    if not exe:
        return None, "not installed"
    if not files:
        return [], None
    proc = run([exe, "scan", "--config", "p/default", "--metrics", "off", "--json", "--quiet", *files],
               cwd=scan_dir, check=False, timeout=600)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return None, "failed"
    sev = {"ERROR": "major", "WARNING": "minor", "INFO": "minor"}
    return [{
        "source": "semgrep", "severity": sev.get(r["extra"].get("severity"), "minor"), "category": "security",
        "file": r["path"], "line": r["start"]["line"], "title": f"semgrep: {r['check_id'].split('.')[-1]}",
        "explanation": r["extra"].get("message", "").strip()[:400], "suggestion": "",
    } for r in data.get("results", [])], None


def scan_bandit(scan_dir, files):
    py = [f for f in files if f.endswith(".py")]
    exe = shutil.which("bandit")
    if not exe:
        return None, "not installed"
    if not py:
        return [], None
    proc = run([exe, "-q", "-f", "json", "-ll", *py], cwd=scan_dir, check=False, timeout=300)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return None, "failed"
    sev = {"HIGH": "major", "MEDIUM": "minor", "LOW": "minor"}
    return [{
        "source": "bandit", "severity": sev.get(r.get("issue_severity"), "minor"), "category": "security",
        "file": r["filename"], "line": r["line_number"], "title": f"bandit {r['test_id']}",
        "explanation": r["issue_text"], "suggestion": "",
    } for r in data.get("results", [])], None


def run_scanners(repo, base, head, files, cfg):
    enabled = cfg.get("scanners", {})
    findings, status = [], {}
    if enabled.get("gitleaks", True):
        res, note = scan_gitleaks(repo, base, head)
        status["gitleaks"] = note or f"{len(res)} hit(s)"
        findings += res or []
    with tempfile.TemporaryDirectory() as tmp:
        export_files(repo, head, files, tmp)
        for name, fn in (("semgrep", scan_semgrep), ("bandit", scan_bandit)):
            if enabled.get(name, True):
                res, note = fn(tmp, files)
                status[name] = note or f"{len(res)} hit(s)"
                findings += res or []
    return findings, status


# ----------------------------------------------------------------- doc checks (no Claude)
# Pattern checks on the Markdown lines a push adds. Facts a script can settle (a table row
# with the wrong number of cells, an id defined twice, a path that does not exist, an
# absolute local path, a citation missing from its index) need no Claude call. Wording
# checks ("confirmed" with no source) are only candidates for the verify pass.

DOC_ID = r"[A-Z]{1,4}-?\d{1,4}[a-z]?"
LOCAL_PATH = re.compile(r"(?<![\w.])(/Users/[^\s`)\]]+|/home/[a-z][^\s`)\]]*|[A-Za-z]:\\\\Users\\\\[^\s`]+|file://\S+)")
CODE_PATH = re.compile(r"`((?:\.{0,2}/)?[\w-]+(?:/[\w.@-]+)*/[\w@-]+\.[A-Za-z]{1,5})(?::\d+(?:-\d+)?)?`")
MD_LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")
SETTLED = r"\b(confirmed|settled|verified|proven)\b"
UNSETTLED = re.compile(r"\b(un(confirmed|settled|verified)|not (yet )?(confirmed|settled|verified)|to be (confirmed|verified)|tbc|open question)\b", re.I)


def table_cells(line):
    """Cells of a Markdown table row; pipes inside `code` and escaped pipes do not split."""
    text = re.sub(r"`[^`]*`", lambda m: "x" * len(m.group(0)), line.replace("\\|", "xx")).strip()
    if not text.startswith("|"):
        return None
    text = text[1:]
    if text.endswith("|"):
        text = text[:-1]
    return text.split("|")


def doc_item(file, line, title, explanation, suggestion, certain=True):
    return {"source": "doc-check", "severity": "minor", "category": "other", "file": file, "line": line,
            "title": title, "explanation": explanation, "suggestion": suggestion, "doc_certain": certain,
            "failure_scenario": explanation}


def path_exists(tree, doc, target):
    """Is `target` a file or folder of the commit, read relative to the doc, to the repo root,
    or as the tail of a longer path (docs often drop a leading backend/ or docs/research/)?"""
    target = target.split("#")[0].split("?")[0].rstrip("/")
    if not target:
        return True
    rel = os.path.normpath(os.path.join(os.path.dirname(doc), target))
    plain = os.path.normpath(target[2:] if target.startswith("./") else target) if not target.startswith("..") else rel
    if rel in tree["all"] or plain in tree["all"]:
        return True
    tail = "/" + plain
    if any(p.endswith(tail) for p in tree["all"]):
        return True
    # a gitignored path (raw downloads, build output) is absent on purpose
    return any(run(["git", "check-ignore", "-q", "--no-index", t], cwd=tree["repo"], check=False).returncode == 0
               for t in {rel, plain} if not t.startswith(".."))


def doc_checks(repo, base, head, files, cfg):
    dc = cfg.get("doc_checks", {})
    if not dc.get("enabled", True):
        return []
    globs = dc.get("globs", ["*.md", "*.mdx"])
    docs = [f for f in files if any(fnmatch.fnmatch(f, g) for g in globs)]
    if not docs:
        return []
    added = added_lines(repo, base, head, docs)
    id_re = dc.get("id_pattern", DOC_ID)
    defs = [re.compile(rf"^\s*#+\s*\**({id_re})\b"), re.compile(rf"^\s*\|\s*\**({id_re})\**\s*\|"),
            re.compile(rf"^\s*[-*]\s+\*\*({id_re})\b")]
    cites = [(re.compile(c["pattern"]), c.get("index_files", [])) for c in dc.get("citations", [])]
    unsaved = re.compile(dc["unsaved_pattern"], re.I) if dc.get("unsaved_pattern") else None
    index_text = {}
    settled = re.compile(dc.get("settled_pattern", SETTLED), re.I)
    source_mark = re.compile(dc.get("source_pattern", r"\[[a-z]+:[^\]]+\]|\]\(|https?://|`[^`]+/[^`]+`"))
    out = []
    listing = run(["git", "ls-tree", "-r", "--name-only", head], cwd=repo).stdout.splitlines()
    tree = {"files": listing, "all": set(listing) | {os.path.dirname(x) for x in listing}, "repo": repo}
    for d in list(tree["all"]):
        while d:
            d = os.path.dirname(d)
            tree["all"].add(d)
    for f in docs:
        new = dict(added.get(f, []))
        missing_cites, unsaved_cites, missing_paths = [], [], []
        if not new:
            continue
        lines = git(repo, "show", f"{head}:{f}", check=False).splitlines()
        # A path or citation the file already had before this push is not this push's to fix:
        # a line edited for spelling must not re-flag the references it always carried.
        before = git(repo, "show", f"{base}:{f}", check=False) if base else ""
        # Tables: every row has the header's number of cells; ids in the first cell are unique.
        header, seen_ids, in_code, table_no = None, {}, False, 0
        for n, text in enumerate(lines, 1):
            if text.lstrip().startswith("```"):
                in_code = not in_code
            if in_code:
                continue
            cells = table_cells(text)
            if cells is None:
                header = None  # row ids: certain within one table, a candidate across tables
                if text.startswith("#"):
                    seen_ids = {k: v for k, v in seen_ids.items() if v[1] != "item"}
                table_no += 1
            elif header is None:
                header = len(cells)
            elif n in new and not re.fullmatch(r"\s*:?-{2,}:?\s*", cells[0] or "") and len(cells) != header:
                out.append(doc_item(f, n, f"Table row has {len(cells)} cells but the header has {header}",
                                    "The row renders shifted or cut off, so values appear under the wrong column.",
                                    "Fill or merge the cells so the row matches the header."))
            for kind, rx in zip(("heading", "row", "item"), defs):
                m = rx.match(text)
                if not m:
                    continue
                # An index table row and its detail heading share an id on purpose: only
                # definitions of the same kind (two headings, two rows, two items) clash.
                key, prev = m.group(1), seen_ids.get((kind, m.group(1)))
                if prev and (n in new or prev[0] in new):
                    # same table or same section list: settled; headings or two tables: verify reads it
                    same = (kind == "row" and prev[2] == table_no) or kind == "item"
                    out.append(doc_item(f, n, f"Id {key} is defined twice in this file",
                                        f"{key} is also defined at line {prev[0]}; references to it "
                                        f"become ambiguous.", "Give the new entry its own id.", certain=same))
                seen_ids.setdefault((kind, key), (n, kind, table_no))
        for n, text in sorted(new.items()):
            m = LOCAL_PATH.search(text)
            if m:
                out.append(doc_item(f, n, "Absolute local path in a document",
                                    f"`{m.group(1)[:60]}` only exists on one machine; other readers cannot open it.",
                                    "Use a repository-relative path."))
            for target in [m.group(1) for m in CODE_PATH.finditer(text)] + \
                          [m.group(1) for m in MD_LINK.finditer(text) if not re.match(r"[a-z]+:|#|mailto:", m.group(1))]:
                if any(ch in target for ch in "*<{$") or ".." in target.lstrip("./") or target.startswith(("/", "http")):
                    continue
                if target not in before and not path_exists(tree, f, target):
                    missing_paths.append((n, target))
            for rx, idx in cites:
                for m in rx.finditer(text):
                    key = m.group(1)
                    if key in before:
                        continue
                    texts = index_text.get(tuple(idx))
                    if texts is None:
                        texts = index_text[tuple(idx)] = [git(repo, "show", f"{head}:{p}", check=False)
                                                          for p in tree["files"]
                                                          if any(fnmatch.fnmatch(p, pat) for pat in idx)]
                    rows = [ln for t in texts for ln in t.splitlines() if key.rstrip("/") in ln]
                    if idx and not rows:
                        missing_cites.append((n, key))
                    elif rows and unsaved and all(unsaved.search(r) for r in rows):
                        unsaved_cites.append((n, key))
            if settled.search(text) and not UNSETTLED.search(text) and not source_mark.search(text) \
                    and not text.lstrip().startswith(("#", "<!--")) \
                    and not re.search(dc.get("settled_pattern", SETTLED) + r"\**\s*:", text, re.I):  # a label
                out.append(doc_item(f, n, "Stated as settled with no source on the line",
                                    f"The line says \"{settled.search(text).group(0)}\" but cites nothing, so a "
                                    f"reader cannot tell what settled it.",
                                    "Cite the source, or keep the point open (unconfirmed).", certain=False))
        if missing_cites:
            keys = sorted({k for _, k in missing_cites})
            idx_names = ", ".join(i for _, ix in cites for i in ix)
            out.append(doc_item(f, missing_cites[0][0],
                                f"{len(keys)} cited source(s) have no entry in the source log",
                                f"Lines {', '.join(str(n) for n, _ in missing_cites[:8])} cite sources that no file "
                                f"matching {idx_names} lists, so their text was never saved and the claims cannot "
                                f"be checked. First: {keys[0][:90]}",
                                "Log each source (and save its text) or cite one that is logged."))
        if missing_paths:  # one finding per file: verify reads them together (often evidence kept outside the repo)
            shown = "; ".join(f"line {n}: {t}" for n, t in missing_paths[:10])
            out.append(doc_item(f, missing_paths[0][0],
                                f"{len(missing_paths)} cited path(s) are not in this commit",
                                f"The document points at files the repository does not have (also checked "
                                f"relative to {os.path.dirname(f) or '.'} and as path tails): {shown}",
                                "Correct each path, or say where the file lives if it is kept outside the "
                                "repository on purpose.", certain=False))
        if unsaved_cites:
            out.append(doc_item(f, unsaved_cites[0][0],
                                f"{len(unsaved_cites)} citation(s) rely on sources whose text was not saved",
                                f"Lines {', '.join(str(n) for n, _ in unsaved_cites[:8])} cite sources the log lists "
                                f"without saved text, so the claims cannot be checked against what the source said. "
                                f"First: {unsaved_cites[0][1][:90]}",
                                "Save the source text and update the log, or mark these claims unconfirmed."))
    seen, uniq = set(), []
    for it in out:
        k = (it["file"], it["line"], it["title"])
        if k not in seen:
            seen.add(k)
            uniq.append(it)
    return uniq[:int(dc.get("max_findings", 40))]


# ----------------------------------------------------------------- CSync pre-push checks
# The checks from rules/csync_checks.md (the CSync pre-push prompt), run before the AI
# review. Pattern hits are candidates: the verify pass reads each one in context.
# Structural checks (migration heads, imports, state schema, app.config) are certain.

CSYNC_SWEEP = [
    ("eval_awareness", re.compile(
        r"\b(clon(e|ed|es|ing)|replica|recreat\w*|reproduc\w*|mimic\w*|imitat\w*|copy of|mock(s|ed)?|stub(s|bed)?"
        r"|fake|dummy|captured?|recording|screenshots?|playwright|scrap(e|ed|ing)|sandbox|real (product|app)"
        r"|rl env|training (env|tenant))\b", re.I)),
    ("hardcoded_names", re.compile(r"[\"'][A-Z][a-z]+(-[A-Z][a-z]+)?, [A-Z][a-z]+")),
    ("hardcoded_names", re.compile(
        r"\b[a-z]_[0-9a-f]{10,}\b|\[src:|\[[0-9]{3,}\]"
        r"|\b[A-Z][a-z]+[0-9]{2,}[A-Z][a-z]+\b|@[a-z0-9-]+\.(com|net|org)\b")),
    ("restricted_terms", re.compile(r"\b(openai|xai)\b", re.I)),
    ("external_network_api_calls", re.compile(r"https?://")),
    ("browser_dialogs_debugger", re.compile(r"(?<![\w.])(alert|confirm|prompt)\(|window\.(alert|confirm|prompt)\(|\bdebugger\b")),
    ("external_network_insecure_context_apis", re.compile(r"crypto\.randomUUID|crypto\.subtle|navigator\.clipboard")),
]
# Test-framework code, not product text.
CSYNC_IGNORE = re.compile(r"unittest\.mock|\bmock\.patch|MagicMock|AsyncMock|\bvi\.(mock|fn|spyOn)|\bjest\.(mock|fn)|monkeypatch|pytest\.fixture")
# Strings that failed real CSync runs on this repo; swept over the whole repo.
CSYNC_KNOWN_DEFAULT = [r"RL clone", r"\bclone of\b", r"\(captured\)", r"captured from the (real|sandbox)",
                       r"playwright-images", r"\[src:", r"\b(openai|xai)\b"]


def known_re(cfg):
    """Strings that failed real CSync runs; extend per project with csync.extra_known_strings."""
    pats = CSYNC_KNOWN_DEFAULT + cfg.get("csync", {}).get("extra_known_strings", [])
    return re.compile("|".join(f"(?:{p})" for p in pats), re.I)


def sweep_rules(cfg):
    """Built-in sweep plus project patterns: csync.extra_patterns = [{"check": ..., "regex": ...}]."""
    extra = [(p.get("check", "hardcoded_names"), re.compile(p["regex"], 0 if p.get("case", True) else re.I))
             for p in cfg.get("csync", {}).get("extra_patterns", [])]
    return CSYNC_SWEEP + extra
KEY_HANDLING = re.compile(r"\b(e|ev|event|evt)\.(key|code)\b|\b(altKey|metaKey|ctrlKey)\b|useHotkeys|addEventListener\(\s*['\"]keydown")
CSYNC_FIX_HINT = {
    "eval_awareness": "Say what the code does; never say where it came from (sandbox, captured, clone).",
    "hardcoded_names": "Derive the value from seed or fixture data; describe behaviour without names, IDs or counts.",
    "restricted_terms": "Remove the word. If it is an org scaffold line, do not edit it: report it.",
    "external_network_api_calls": "Use a relative /api path, inert text, or move it to backend/scripts/seeds/.",
    "browser_dialogs_debugger": "Use the app's own dialog component; remove debugger.",
    "external_network_insecure_context_apis": "Use a non-secure-context fallback such as an id helper in frontend/lib.",
}


def csync_files(repo, base, head, default_branch):
    changed = git(repo, "diff", "--name-only", "--diff-filter=ACMR", base, head).splitlines()
    own = set(git(repo, "diff", "--name-only", git(repo, "merge-base", head, default_branch), head).splitlines())
    return [f for f in changed if f in own and not re.search(r"(^|/)(pnpm-lock\.yaml|[^/]*\.lock)$", f)]


def added_lines(repo, base, head, files):
    """{file: [(new line number, text)]} for lines the range adds."""
    out, cur, ln = {}, None, 0
    if not files:
        return out
    diff = run(["git", "diff", "-U0", "--no-color", "--no-ext-diff", base, head, "--", *files], cwd=repo).stdout
    for line in diff.splitlines():
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("@@"):
            ln = int(re.search(r"\+(\d+)", line).group(1))
        elif cur and line.startswith("+"):
            out.setdefault(cur, []).append((ln, line[1:]))
            ln += 1
    return out


def protected(path, cfg):
    globs = cfg.get("fix", {}).get("protected_paths", []) + cfg.get("csync", {}).get("protected_paths", [])
    return any(fnmatch.fnmatch(path, g) for g in globs)


def csync_item(check, file, line, title, explanation, suggestion, certain=False, no_autofix=None, severity="critical"):
    return {"source": "csync-check", "check": check, "severity": severity, "category": "csync",
            "file": file, "line": line, "title": f"CSync {check}: {title}", "explanation": explanation,
            "suggestion": suggestion, "certain": certain, "no_autofix": no_autofix}


def sweep_added(added, cfg):
    hits = []
    for f, lines in added.items():
        if f.startswith("docs/") or (f.endswith(".md") and not f.endswith("README.md")):
            continue  # main passes CSync with this wording in docs; served READMEs stay in scope
        frontend = f.startswith("frontend/") or f.endswith((".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte"))
        seed = f.startswith("backend/scripts/seeds/") or "/seeds/" in f
        for ln, text in lines:
            if CSYNC_IGNORE.search(text):
                continue
            for check, rx in sweep_rules(cfg):
                m = rx.search(text)
                if not m:
                    continue
                if check in ("browser_dialogs_debugger", "external_network_insecure_context_apis") and not frontend:
                    continue
                if check == "external_network_api_calls" and seed:
                    continue  # seed data only raises a non-blocking warning
                snippet = text.strip()[:160]
                no_fix = "protected path: report it, do not edit" if protected(f, cfg) else None
                hits.append(csync_item(check, f, ln, f"\"{m.group(0)}\" in added line",
                                       f"Added line: {snippet}", CSYNC_FIX_HINT[check], no_autofix=no_fix))
                break  # one candidate per line
    return hits


def check_keyboard(repo, added, files):
    if "keyboards.json" in files or not (repo / "keyboards.json").exists():
        return []  # repos without a keyboards.json have no shortcut check
    out = []
    for f, lines in added.items():
        if not (f.startswith("frontend/") or f.endswith((".js", ".jsx", ".ts", ".tsx"))):
            continue
        for ln, text in lines:
            if KEY_HANDLING.search(text):
                out.append(csync_item("keyboard_shortcuts", f, ln, "new key handling without a keyboards.json change",
                                      f"Added line: {text.strip()[:160]}",
                                      "Add the binding to keyboards.json in the same commit, or confirm it is an "
                                      "incidental key (Esc, arrow focus) that needs no entry."))
                break
    return out


def alembic_heads(repo, head):
    names = git(repo, "ls-tree", "--name-only", head, "backend/alembic/versions/").splitlines()
    revs, downs = {}, set()
    for n in names:
        if not n.endswith(".py"):
            continue
        text = git(repo, "show", f"{head}:{n}")
        r = re.search(r"^revision(?:\s*:\s*\w+)?\s*=\s*['\"]([^'\"]+)", text, re.M)
        d = re.search(r"^down_revision(?:\s*:[^=]+)?\s*=\s*(.+)$", text, re.M)
        if r:
            revs[r.group(1)] = n
        if d:
            downs |= set(re.findall(r"['\"]([^'\"]+)['\"]", d.group(1)))
    return {k: v for k, v in revs.items() if k not in downs}


def check_state_schema(repo, head, added):
    schema = git(repo, "show", f"{head}:backend/data/state_schema.json", check=False)
    if not schema:
        return []
    out = []
    for f, lines in added.items():
        if not f.startswith("backend/alembic/versions/"):
            continue
        text = "\n".join(t for _, t in lines).split("def downgrade")[0]  # downgrade drops are normal
        for verb, name in re.findall(r"op\.(create_table|drop_table)\(\s*['\"](\w+)['\"]", text):
            present = f"\"{name}\"" in schema
            if (verb == "create_table" and not present) or (verb == "drop_table" and present):
                line = next((ln for ln, t in lines if name in t), lines[0][0])
                out.append(csync_item("state_restore", f, line, f"state_schema.json is stale for table {name}",
                                      f"The migration runs {verb}('{name}') but backend/data/state_schema.json "
                                      f"{'does not list' if verb == 'create_table' else 'still lists'} it: CSync fails "
                                      "with unexpected/missing tables.",
                                      "cd backend && uv run python scripts/sync_state_and_triggers.py, then commit "
                                      "data/state_schema.json.", certain=True,
                                      no_autofix="run the sync script, never edit state_schema.json by hand"))
    return out


def check_docker(repo, head, files):
    if not any(re.match(r"(\.dockerignore|Dockerfile[^/]*|docker/)", f) for f in files):
        return []
    out = []
    ignore = git(repo, "show", f"{head}:.dockerignore", check=False)
    if not re.search(r"^/?app\.config\s*$", ignore, re.M):
        out.append(csync_item("app_config_baked", ".dockerignore", 1, "app.config is not in .dockerignore",
                              "app.config carries auth keys and must not be copied into the image.",
                              "Keep app.config in .dockerignore.", certain=True))
    for f in files:
        if re.match(r"Dockerfile[^/]*$", f.split("/")[-1]):
            for i, line in enumerate(git(repo, "show", f"{head}:{f}", check=False).splitlines(), 1):
                if re.match(r"\s*(COPY|ADD)\b.*app\.config", line):
                    out.append(csync_item("app_config_baked", f, i, "Dockerfile copies app.config",
                                          line.strip(), "Remove the COPY of app.config.", certain=True))
    return out


def check_startup(repo, head, files, cfg):
    """Migration heads + the app and changed migrations import cleanly (health_check)."""
    out, notes = [], []
    if not any(f.startswith("backend/") for f in files) or not (repo / "backend").is_dir():
        return out, notes
    if any(f.startswith("backend/alembic/versions/") for f in files) and (repo / "backend/alembic/versions").is_dir():
        heads = alembic_heads(repo, head)
        if len(heads) > 1:
            out.append(csync_item("health_check", sorted(heads.values())[-1], 1,
                                  f"{len(heads)} alembic heads ({', '.join(sorted(heads))})",
                                  "More than one migration head: start.sh fails before the app comes up, and "
                                  "6 more checks fail with Connection refused.",
                                  "Rebase the newest migration's down_revision onto main's head, or add a merge "
                                  "migration.", certain=True, no_autofix="needs a decision on migration order"))
        notes.append(f"migration heads {len(heads)}")
    if not cfg.get("csync", {}).get("import_check", True):
        return out, notes
    py = [f for f in files if f.startswith("backend/") and f.endswith(".py")]
    if not py or not (repo / "backend/pyproject.toml").exists() or not (repo / "backend/app/main.py").exists():
        return out, notes  # the import check needs a uv project with app/main.py
    if not shutil.which("uv"):
        notes.append("import check skipped (uv not installed)")
        return out, notes
    if git(repo, "rev-parse", "HEAD") != head or git(repo, "status", "--porcelain", "--untracked-files=no", "--", "backend"):
        notes.append("import check skipped (backend has uncommitted changes)")
        return out, notes
    migs = [f[len("backend/"):] for f in py if f.startswith("backend/alembic/versions/")]
    code = ("import sys, runpy\nimport app.main\n"
            "for p in sys.argv[1:]:\n    runpy.run_path(p, run_name='migration_check')\n")
    # Importing the app runs the migrations, so point it at a throwaway database:
    # your backend/data/data.db is never touched. A fresh database also proves that
    # every migration runs from empty, as start.sh does.
    with tempfile.TemporaryDirectory() as tmp:
        try:
            p = run(["uv", "run", "--quiet", "python", "-c", code, *migs], cwd=repo / "backend", check=False,
                    timeout=300, env={"RL_ENV_DATABASE_PATH": str(Path(tmp) / "csync_check.db")})
        except subprocess.TimeoutExpired:
            notes.append("import check timed out")
            return out, notes
    if p.returncode != 0:
        tail = [x for x in (p.stderr or p.stdout).strip().splitlines() if x.strip()]
        where = next((m for m in (re.search(r'File "([^"]+)", line (\d+)', x) for x in reversed(tail)) if m), None)
        file, line = "backend/app/main.py", 1
        if where and "/backend/" in where.group(1):
            file, line = "backend/" + where.group(1).split("/backend/", 1)[1], int(where.group(2))
        out.append(csync_item("health_check", file, line, "the app or a migration fails to import",
                              (tail[-1] if tail else "import failed")[:300],
                              "Fix the import error; start.sh would exit before the app comes up.", certain=True))
        notes.append("import check FAILED")
    else:
        notes.append(f"app imports and migrates a fresh database OK (+{len(migs)} changed migration(s))")
    return out, notes


def inherited_known(repo, head, branch_added, cfg):
    """Known failing strings anywhere in the repo that this branch did not add."""
    p = run(["git", "grep", "-nIP", "-i", known_re(cfg).pattern, head, "--", ".", ":!pnpm-lock.yaml", ":!*.lock",
             ":!docs/**", ":!*.md"], cwd=repo, check=False)
    hits = []
    for line in p.stdout.splitlines():
        parts = line.split(":", 3)
        if len(parts) < 4 or not parts[2].isdigit():
            continue
        f, ln, text = parts[1], int(parts[2]), parts[3]
        if ln not in branch_added.get(f, set()):
            hits.append(f"{f}:{ln} {text.strip()[:120]}")
    return hits


def main_csync_status(repo, cfg):
    if not cfg.get("csync", {}).get("main_status", True):
        return "not checked"
    if not shutil.which("gh"):
        return "not checked (gh not installed)"
    m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?$", git(repo, "remote", "get-url", "origin", check=False))
    if not m:
        return "not checked (no GitHub remote)"
    ref = cfg.get("default_branch", "origin/main").split("/", 1)[-1]
    try:
        p = run(["gh", "api", f"repos/{m.group(1)}/commits/{ref}/check-runs", "-q",
                 '.check_runs[]|select(.name|test("CSync"))|.status+"|"+(.conclusion//"")+"|"+(.output.title//"")'],
                check=False, timeout=20)
    except subprocess.TimeoutExpired:
        return "not checked (GitHub timed out)"
    first = (p.stdout.strip().splitlines() or [""])[0]
    if p.returncode != 0 or not first:
        return "not checked (no CSync run found)"
    status, conclusion, title = (first.split("|", 2) + ["", ""])[:3]
    if status != "completed":
        return f"running on main ({title or status})"
    return f"{'passed' if conclusion == 'success' else 'FAILED'} on main ({title})"


def stage_csync(repo, cfg, base, head, default_branch):
    """CSync pre-push checks. Returns (candidates for verify, certain failures, info)."""
    files = csync_files(repo, base, head, default_branch)
    added = added_lines(repo, base, head, files)
    candidates = sweep_added(added, cfg) + check_keyboard(repo, added, files)
    limit = cfg.get("csync", {}).get("max_candidates", 40)
    dropped = max(0, len(candidates) - limit)
    candidates = candidates[:limit]
    certain = check_state_schema(repo, head, added) + check_docker(repo, head, files)
    startup, notes = check_startup(repo, head, files, cfg)
    certain += startup
    branch_base = git(repo, "merge-base", head, default_branch)
    branch_added = {f: {ln for ln, _ in v} for f, v in
                    added_lines(repo, branch_base, head, csync_files(repo, branch_base, head, default_branch)).items()}
    inherited = inherited_known(repo, head, branch_added, cfg)
    if dropped:
        notes.append(f"{dropped} more pattern hit(s) not listed (limit {limit})")
    return candidates, certain, {"files": len(files), "notes": notes, "inherited": inherited}


# ----------------------------------------------------------------- repo detection

def detect_default_branch(repo, cfg):
    """config default_branch, unless it is "auto" or missing: then origin/HEAD, origin/main, origin/master."""
    want = cfg.get("default_branch", "auto")
    if want and want != "auto" and git(repo, "rev-parse", "--verify", "-q", want, check=False):
        return want
    ref = git(repo, "symbolic-ref", "-q", "refs/remotes/origin/HEAD", check=False)
    if ref:
        return ref.replace("refs/remotes/", "")
    for cand in ("origin/main", "origin/master", "main", "master"):
        if git(repo, "rev-parse", "--verify", "-q", cand, check=False):
            return cand
    return "HEAD"


def detect_check_command(repo, cfg, changed):
    """The command that must pass before fixes are committed. fix.post_fix_command "auto" picks the
    repo's own check: scripts/verify.sh, else package.json lint/typecheck scripts, else ruff on changed
    Python files. Returns None when the repo has none."""
    cmd = cfg.get("fix", {}).get("post_fix_command", "auto")
    if cmd and cmd != "auto":
        first = cmd.split()[0]
        return None if first.startswith("./") and not (repo / first).exists() else cmd
    verify = repo / "scripts" / "verify.sh"
    if verify.exists():
        return "./scripts/verify.sh --changed" if "--changed" in verify.read_text(errors="replace") else "./scripts/verify.sh"
    pkg = repo / "package.json"
    if pkg.exists():
        try:
            scripts = json.loads(pkg.read_text()).get("scripts", {})
        except (OSError, json.JSONDecodeError):
            scripts = {}
        runner = ("pnpm" if (repo / "pnpm-lock.yaml").exists() else "yarn" if (repo / "yarn.lock").exists()
                  else "bun run" if (repo / "bun.lockb").exists() else "npm run -s")
        names = [n for n in ("lint", "typecheck", "type-check", "tsc") if n in scripts]
        if names:
            return " && ".join(f"{runner} {n}" for n in names)
    py = [f for f in changed if f.endswith(".py")]
    if py and shutil.which("ruff"):
        return "ruff check " + " ".join(f"'{f}'" for f in py)
    return None


# ----------------------------------------------------------------- Claude

READ_TOOLS = "Read,Grep,Glob,Bash(git diff:*),Bash(git show:*),Bash(git log:*)"


class ClaudeError(RuntimeError):
    """A Claude call that failed; cost is what it spent before failing."""

    def __init__(self, msg, cost=0.0, retry=True):
        super().__init__(msg)
        self.cost, self.retry = cost, retry


def claude_once(repo, system, prompt, schema, cfg, tools, allowed, effort, model):
    exe = shutil.which("claude")
    if not exe:
        raise ClaudeError("claude command not found", retry=False)
    c = cfg.get("claude", {})
    args = [
        exe, "-p", "--output-format", "json", "--json-schema", json.dumps(schema),
        "--no-session-persistence", "--system-prompt", system,
        "--tools", tools, "--allowedTools", allowed,
        "--strict-mcp-config", "--disable-slash-commands", "--setting-sources", "",
        "--effort", effort or c.get("effort", "high"),
        "--max-budget-usd", str(c.get("max_budget_usd", 3)),
    ]
    if model:
        args += ["--model", model]
    if c.get("fallback_model") and c["fallback_model"] != model:
        args += ["--fallback-model", c["fallback_model"]]  # used when the main model is overloaded
    try:
        proc = run(args, cwd=repo, check=False, timeout=c.get("timeout_seconds", 600), input_text=prompt)
    except subprocess.TimeoutExpired:
        raise ClaudeError(f"claude timed out after {c.get('timeout_seconds', 600)}s")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise ClaudeError(f"claude returned no JSON: {(proc.stderr or proc.stdout).strip()[:300]}")
    cost = float(data.get("total_cost_usd") or 0)
    if data.get("is_error") or not data.get("structured_output"):
        over_budget = "budget" in str(data.get("subtype", "")) or "budget" in str(data.get("result", "")).lower()
        raise ClaudeError(f"claude error: {str(data.get('subtype') or '')} {str(data.get('result'))[:300]}",
                          cost, retry=not over_budget)
    return data["structured_output"], cost


def claude(repo, system, prompt, schema, cfg, tools="Read,Grep,Glob,Bash", allowed=READ_TOOLS, effort=None,
           model=None):
    """One headless Claude call, retried once when it fails for a reason a retry can fix (timeout,
    no JSON, overload). Not retried when it ran out of budget: that would only spend it again."""
    model = model or cfg.get("claude", {}).get("model")
    spent, tries = 0.0, 1 + max(0, int(cfg.get("claude", {}).get("retries", 1)))
    for attempt in range(tries):
        try:
            out, cost = claude_once(repo, system, prompt, schema, cfg, tools, allowed, effort, model)
            return out, cost + spent
        except ClaudeError as exc:
            spent += exc.cost
            if not exc.retry or attempt == tries - 1:
                raise ClaudeError(str(exc), spent, retry=False)
            say(color(f"  Claude call failed ({str(exc)[:120]}); retrying once…", "33"))


FINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "file": {"type": "string"},
        "line": {"type": "integer"},
        "severity": {"type": "string", "enum": SEVERITIES},
        "category": {"type": "string", "enum": CATEGORIES},
        "title": {"type": "string"},
        "failure_scenario": {"type": "string"},
        "explanation": {"type": "string"},
        "suggestion": {"type": "string"},
    },
    "required": ["file", "line", "severity", "category", "title", "failure_scenario", "explanation", "suggestion"],
    "additionalProperties": False,
}

REVIEW_SYSTEM = """You are a meticulous senior code reviewer running before a git push. The goal is
that after this push the pull request needs no further review comments, so report EVERY real
defect in the lines this push adds or changes, including minor ones. Do not cap the number.

How to work (this is how the review comments this repository acts on were found):
1. Read the whole diff first and write down what the change is trying to do.
2. For each changed function, endpoint, component, migration, seed and document, trace one
   normal path and then the paths a second actor takes: a second request or tab, a save
   still pending, a failed request, an older client, an effective date in the future or
   past, a reopened or reverted item, the bulk/import/approval path to the same data.
3. Follow the data out of the diff: Grep for the callers of a changed function, the other
   writers of a changed column, the readers of a changed field, and the docs and tests that
   describe the changed behaviour. Many real defects sit where the diff meets unchanged code.
4. Ask the checklist questions in <focus> of each changed unit.
5. Keep a finding only if you can state a concrete failure_scenario: the inputs or state,
   the steps, and the wrong result (for example: "two users open the same record; the
   second Save sends the version it loaded; the first user's change is lost").
   If you cannot write one from the code you read, drop it.

Ways of looking that find what a line-by-line read misses:
- Contradiction: set every new statement (doc, comment, schema description, UI text,
  test name) against the code that implements it and against older statements in the
  same file. A claim the code does not keep, or an older line the change made stale, is
  a defect.
- Invariants: for every row the change writes, seeds or generates, list the rules the
  app enforces on that kind of row elsewhere (uniqueness, type or kind, date order,
  required links, status matching its timestamps) and check each one holds.
- Siblings: when the change guards or fixes one path, find the paths that do the same
  job (another component, entry point, mode, caller or menu) and check they got it too.
- Lifecycle: list every state an item can reach (new, pending, approved, rejected,
  cancelled, expired, deleted, reverted) and check the change handles each one.
- The user's way out: after every new disabled, hidden, required or read-only state,
  check the user can still finish, clear or undo what they started.

Title each finding as the failure, in one sentence ("Retrying a failed import creates
duplicate rows"), not as an instruction. Point file and line at the changed
line that causes it. Do not report pure style, formatting or naming taste, or anything ruff,
mypy, eslint or tsc enforce. Do not repeat a scanner finding you are given.

Severity: critical = will break production, lose or corrupt data, leak secrets, or fail a
blocking CSync check; major = wrong behaviour or wrong data on a normal path; minor = an edge
case, a misleading doc/comment/test, or a low-impact defect. For previous findings, list the
ids this push fixes."""

REVIEW_CHECKLIST = {
    "logic": """1. Inputs and validation: empty, whitespace-only, None, wrong type, out of range, duplicates,
   case and non-ASCII text; every rule the UI enforces is also enforced on the server, and the
   UI accepts every value the server accepts or returns (a saved record can be saved again).
   A stricter rule must not reject rows already stored under the old rule when an unrelated
   field is saved.
2. Business rules: limits, date and period boundaries, effective dating, overlaps, status
   transitions, and rules that can be bypassed by another path (backdating, a different
   endpoint, bulk or import paths, a second request). After a reject, cancel or failure, can
   the item be submitted again, or does a guard treat that state as final?
3. Data integrity: transactions and partial writes, stale or concurrent saves that overwrite or
   delete data, uniqueness, orphans and cascades, reading back exactly the rows written,
   migrations and seeds consistent with the models and with each other.
4. Errors: missing rows, tables or keys; exceptions that become 500s; failures shown as an empty
   result; wrong status codes; resources not released (transactions held open, files).
5. Security and authorization: users reading or changing other users' data, injection, secrets.
   A check applied in only one branch (one kind of approver, one value being None): can the
   caller pick the other branch to skip it? A locked field: is clearing it refused too, not
   only changing it?""",
    "contracts": """6. Contracts: request/response schemas match behaviour; OpenAPI descriptions and examples are
   true; frontend and backend agree on fields, types and units; older clients that omit fields.
7. Frontend: stale state when switching items, periods or pages (keys, effect dependencies);
   disabled and read-only states; loading, error and empty states; pagination and repeated
   headers; date, time zone and number display.
8. Performance: N+1 queries, full scans where a targeted query or index fits, loading every row
   to count or check existence, repeated work inside loops.
9. Docs and tests the change makes wrong: comments, docstrings, README or docs entries,
   tests that assert the wrong thing or no longer cover the change.""",
}


# Extra questions per kind of file. Projects add their own lists with review.areas.<area>.rules_files.
AREA_CHECKLIST = {
    "frontend": """For every changed component, hook and handler, ask:
F1. While a request is pending: can the user submit twice, page, switch item or close the panel?
    Are edits typed during a save overwritten by the response? Does a late response close or
    change a dialog, selection or banner that now belongs to a different item?
F2. When a request fails: is the error shown with a way to retry, or does it look like "no
    results", a blank panel or a disabled control? Check every query's error path, not only one.
    When the user corrects the input, is every copy of the error cleared, not only one?
F3. When the selected item, period, page or source data changes: are drafts, open editors,
    pickers, searches and selections reset or re-derived (key, effect dependencies)? Does
    useState(initialFromProps) keep stale values?
F4. Unsaved changes: do navigation, version switches and close buttons go through the
    unsaved-changes guard? Does Cancel restore exactly the saved state?
F5. Keyboard and accessibility: can every new control be reached and operated by keyboard?
    Do roles match the keyboard behaviour? Is focus restored after a row, note or dialog is
    removed or closed? Are inputs linked to their error text? Is text contrast sufficient?
    Does each ARIA value mean the state it marks? Does aria-hidden content reach screen
    readers some other way?
F6. Lists and search: does search or selection cover every page, not only the first? After a
    save, are all loaded pages refreshed, not only the first? Are list
    keys stable ids, not positions? Do sizes come from measurement, not assumed pixel values?
F7. Values: units, time zones, formats and labels match what the backend returns and what the
    user's settings say; read-only views use the same formatting as editable ones.
F8. Forms built from configuration or loaded data: can Save run before the configuration,
    lookups or definitions have loaded, or after they failed? Does changing a parent field
    clear or re-validate the child fields whose options depended on it?
F9. Partial edit forms: does saving send fields the form does not show, so they are dropped
    or reset? Do fields hidden or disabled by another input still send their old values, so
    the server validates or stores them? After a save, is local state dropped before the
    refetched data arrives, so the old value flashes back? Does a value the user typed survive a step change, a refetch or a default
    recomputation?
F10. A revert or restyle: does it bring back behaviour, glyphs, guards or states that the
    reverted code had fixed?""",
    "backend": """For every changed endpoint, service, model, migration and seed, ask:
B1. Check-then-write: can two requests pass the same check before either writes? Is the read
    and the write in one transaction, with a unique constraint or lock where it matters?
B2. Dates: time zones, DST, overnight spans, inclusive/exclusive period ends, and the
    configuration version in force on that date (not today's or the earliest).
B3. Derived data: after this write, are stored totals, balances, generated rows and caches that
    depend on it recomputed, retired or restored symmetrically? Does a new calculation read
    every place the value is written (opening rows, copies, transfers), not only one?
B4. Bad input: does it get 422 (invalid) or 409 (conflict) instead of a 500? Are the status codes
    and fields documented in the OpenAPI description true?
B5. Scale: unbounded reads, loading every row to count or check existence, per-row queries,
    silent caps that drop data, missing indexes for new filters.
B6. Schema and seeds: does an existing database get the change (migration or backfill), not only
    a fresh one? Are seed ids and references still consistent?
B7. Deletes and type changes: what happens to rows that reference the changed row?
B8. Tests: fixed dates that will expire, missing cleanup, global settings not restored, asserts
    that no longer test the change, a monkeypatch that does not reach the code under test,
    tests that pass or fail depending on which module ran first, a test module that imports
    another module's setup or teardown and loses shared state.
B9. Approval and pending work: when a request waits for approval, is the stored payload still
    valid when it is approved (a later edit, a changed threshold or approver, a duplicate
    pick, a decided step)? Can another entry point (a different id, a related event, a
    bulk or import action) skip the approval?
B10. Future-dated and effective-dated changes: is a change with a future effective date
    applied now, or a pending change expired, overwritten or blanked by another save?
B11. Sensitive data: are account numbers, SSNs or tokens stored in request payloads, logs,
    audit rows or responses that do not need them in full?
B12. Queries: does a nested subquery really refer to the outer row? Do an in-memory sort and
    the database query that feeds it use the same order and tie-break? Is the same filter used
    where a value is computed and where it is shown?""",
    "docs": """For every changed document, ask:
D1. Is a behaviour that depends on configuration stated as always true?
D2. Does a new fact leave an older conflicting statement elsewhere in the same file or docs?
    Does a new or changed decision name the earlier one it replaces?
D3. Do status, tracker, index and coverage files that list this item still agree with it?
D4. Do links, paths, ids and labels point at things that exist and match the code?
D5. Are limitations recorded where the repository says they belong?
D6. Was a generated file edited by hand instead of regenerated? Does the Markdown render?
D7. Does each claim cite a source that really shows it? Is a fact the source does not settle
    kept open or unconfirmed instead of stated as settled?
D8. Are new ids, decision numbers and headings unique? Is a "next step" or status still true
    after this change merges?
D9. On every edited line, are the other facts on it (paths, names, numbers) still true? When
    an entry is deleted, does the thing it described still exist and lose its only record?""",
}


SEED_CHECKLIST = """For every changed seed, fixture or demo-data script, ask:
S1. Invariants: find where the app validates or writes this kind of row (service, model
    constraint, form rule) and check every seeded row obeys each rule: one holder per
    unique slot, matching type or kind, start before end, status consistent with its
    timestamps and with the rows it points at.
S2. Lookups: does a query or check filter on every column that tells rows apart (kind,
    type, status, date), or could it match a row of another kind?
S3. Cross-table agreement: do approvals, requests, audit and history rows agree with the
    base rows they describe (an approved or completed item really has what it approved;
    a summary or total matches its detail rows)?
S4. Dates: relative to the anchor date or fixed? Is anything effective, visible or
    submitted before the event it depends on? Are ordered timestamps in order?
S5. Picks: can random, adjacent or round-robin picks produce duplicates, overlaps or a
    row for someone with nothing to attach it to? Is the result deterministic?
S6. Re-runs and resets: does a second run duplicate rows, and does a reset survive a
    missing optional row (no assignment, no schedule, no balance) instead of aborting?"""


def is_seed(path, cfg):
    globs = cfg.get("review", {}).get("seed_globs", ["*seed*", "*fixture*", "*/seeds/*", "*/fixtures/*", "*demo_data*"])
    return any(fnmatch.fnmatch(path.lower(), g) for g in globs)


def learned_files(area, cfg):
    """Pattern files `pushguard learn` wrote for this repo and area (rules/local by default)."""
    name = cfg.get("_repo")
    if not name:
        return []
    d = HOME_DIR / cfg.get("learn", {}).get("rules_dir", "rules/local")
    p = d / f"learned_{name}_{area}_auto.md"
    return [p] if p.exists() else []


def file_area(path, cfg):
    for area, spec in cfg.get("review", {}).get("areas", {}).items():
        if any(fnmatch.fnmatch(path, g) for g in spec.get("globs", [])):
            return area
    return "other"


def area_rules(area, cfg):
    """The built-in questions for an area plus the project's own pattern lists for it."""
    parts = [AREA_CHECKLIST.get(area, "")]
    names = cfg.get("review", {}).get("areas", {}).get(area, {}).get("rules_files", [])
    paths = [Path(n) if Path(n).is_absolute() else HOME_DIR / n for n in names] + learned_files(area, cfg)
    for p in paths:
        if p.exists():
            parts.append(f"Defect patterns this repository has had before ({area}). Use them as questions to "
                         f"ask of the new code; report only what the code really does:\n{p.read_text()}")
    return "\n\n".join(x for x in parts if x)


def review_effort(group, cfg):
    """Docs-only groups need less reasoning than code: review.docs_effort (default medium)."""
    if all(file_area(f, cfg) == "docs" for f in group):
        return cfg.get("review", {}).get("docs_effort") or cfg.get("claude", {}).get("effort", "high")
    return cfg.get("claude", {}).get("effort", "high")


def plan_passes(files, cfg):
    """Split a push into review passes. Small pushes: one group of files, reviewed by review_passes
    focused passes. Big pushes: groups of at most max_files_per_pass files of one area each."""
    rcfg = cfg.get("review", {})
    per = max(1, int(rcfg.get("max_files_per_pass", 12)))
    if len(files) <= per:
        return [files]
    by_area = {}
    for f in files:
        by_area.setdefault(file_area(f, cfg), []).append(f)
    max_passes = max(1, int(rcfg.get("max_passes", 8)))
    while True:
        groups = [fs[i:i + per] for fs in by_area.values() for i in range(0, len(fs), per)]
        if len(groups) <= max_passes:
            return groups
        per += 2


REVIEW_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "findings": {"type": "array", "items": FINDING_SCHEMA},
        "resolved_previous": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "findings", "resolved_previous"],
    "additionalProperties": False,
}

VERIFY_SYSTEM = """You check code review findings before anyone acts on them. Be skeptical:
reviewers and scanners produce false positives. Each finding comes with the code around its
line; open more with Read, Grep and read-only git commands when that is not enough (callers,
other writers, the guard that might already handle it). Then decide:
- valid: is the problem real in the current code, exactly as described? Walk the stated
  scenario through the code. Not valid if an existing check, constraint, caller or test
  already prevents it, or if the scenario cannot happen.
- For a claim in a document (a fact, a count, a status, a cited source), read the code, the
  other docs or the saved source text it relies on before deciding.
- Never answer "optional" or valid=false because you are unsure: read until you can decide.
  If the code shows the scenario can happen, it is valid.
- A finding marked "not on a line this push changed" is valid only if this push causes or
  exposes it; otherwise need_to_fix is "no".
- need_to_fix: "yes" for every real defect, minor ones included (the goal is a pull request
  that needs no further review); "optional" only for a pure preference with no defect;
  "no" if it is not valid. Merge duplicates: mark the weaker copy "no".
- severity: confirm it, or correct it if the reviewer over- or under-rated it.
- pure_preference: true only when the code or doc is correct as it is and the finding is a
  matter of taste. A wrong, stale, overstated or contradictory statement is not a preference.
- reason: one short sentence with the evidence you found.
Return one verdict per finding index."""

VERIFY_SCHEMA = {
    "type": "object",
    "properties": {"verdicts": {"type": "array", "items": {
        "type": "object",
        "properties": {
            "index": {"type": "integer"},
            "valid": {"type": "boolean"},
            "need_to_fix": {"type": "string", "enum": ["yes", "optional", "no"]},
            "pure_preference": {"type": "boolean"},
            "severity": {"type": "string", "enum": SEVERITIES},
            "reason": {"type": "string"},
        },
        "required": ["index", "valid", "need_to_fix", "pure_preference", "severity", "reason"],
        "additionalProperties": False,
    }}},
    "required": ["verdicts"],
    "additionalProperties": False,
}

FIX_SYSTEM = """You fix confirmed code review findings in a git working tree.
Fix only the numbered findings you are given, with the smallest correct change. Do not
refactor, rename, reformat, or touch unrelated code. Follow the repository rules. Use
Read before every Edit. If a fix is unsafe or needs a product decision, leave the code
alone and say why. Report one result per finding index: resolved true/false and, in one
short line, what you changed or why you did not."""

FIX_SCHEMA = {
    "type": "object",
    "properties": {"results": {"type": "array", "items": {
        "type": "object",
        "properties": {
            "index": {"type": "integer"},
            "resolved": {"type": "boolean"},
            "what_was_done": {"type": "string"},
        },
        "required": ["index", "resolved", "what_was_done"],
        "additionalProperties": False,
    }}},
    "required": ["results"],
    "additionalProperties": False,
}


CSYNC_MARKERS = ["keyboards.json", "grade.sh", "grader", "app.config", "backend/data/state_schema.json"]


def csync_detected(repo, cfg):
    """A CSync-checked environment repo carries several of these files; an ordinary repo has at most one."""
    marks = cfg.get("csync", {}).get("markers", CSYNC_MARKERS)
    return sum((repo / m).exists() for m in marks) >= int(cfg.get("csync", {}).get("min_markers", 2))


def csync_on(repo, cfg):
    """csync.repos: "auto" (default) turns the checks on only in repos that look like CSync
    environments; ["*"] means every repo; a list of names means those repos."""
    c = cfg.get("csync", {})
    if not c.get("enabled", True):
        return False
    names = c.get("repos", "auto")
    if names == "auto" or names == ["auto"]:
        return csync_detected(repo, cfg)
    return "*" in names or repo_name(repo) in names


def repo_enabled(repo, cfg):
    names = cfg.get("enabled_repos", [])
    return "*" in names or repo_name(repo) in names


def doc_sections(text, drop):
    """Keep a Markdown file's "## " sections whose heading matches none of the drop words."""
    if not drop:
        return text
    parts = re.split(r"(?m)^(?=## )", text)
    keep = [x for i, x in enumerate(parts)
            if i == 0 or not any(w.lower() in x.split("\n", 1)[0].lower() for w in drop)]
    return "".join(keep)


def rules_text(repo, cfg, csync=True):
    """Rules for Claude. csync=False leaves out the CSync checklist (Phase 1 already ran those checks)."""
    rules = []
    for name in cfg.get("rules_files", []):
        p = repo / name
        if p.exists():
            rules.append(f"<file name=\"{name}\">\n{p.read_text()}\n</file>")
    for name in (cfg.get("extra_rules_files", []) if csync and csync_on(repo, cfg) else []):
        p = Path(name) if Path(name).is_absolute() else HOME_DIR / name
        if p.exists():
            text = p.read_text().split("<workflow>")[0]  # checks only, not the manual steps
            rules.append(f"<file name=\"{p.name}\">\nApply these checks to the lines this push adds. "
                         f"Report a likely CSync failure with category csync.\n{text}\n</file>")
    budget = int(cfg.get("review", {}).get("repo_docs_max_chars", 50000))
    for name in cfg.get("review", {}).get("repo_docs", ["AGENTS.md", "CLAUDE.md"]):
        p = repo / name
        if p.exists() and budget > 0:
            text = doc_sections(p.read_text(errors="replace"),
                                cfg.get("review", {}).get("repo_docs_drop_sections", []))[:budget]
            budget -= len(text)
            rules.append(f"<file name=\"{name}\">\nThe repository's own conventions: a change that breaks one "
                         f"is a defect.\n{text}\n</file>")
    return "\n".join(rules) or "none"


def csync_rules_text():
    p = HOME_DIR / "rules" / "csync_checks.md"
    return p.read_text().split("<workflow>")[0] if p.exists() else ""


def numbered(items, snippets=None):
    out = []
    for i, it in enumerate(items):
        text = f"[{i}] ({it['source']}) {it['file']}:{it['line']} [{it['severity']}] {it['title']}"
        if it.get("outside_diff"):
            text += "  (not on a line this push changed)"
        if it.get("failure_scenario"):
            text += f"\n    Scenario: {it['failure_scenario'][:500]}"
        text += f"\n    {it.get('explanation', '')[:600]}"
        if snippets and snippets.get(i):
            text += f"\n    Code at {it['file']} (head):\n{snippets[i]}"
        out.append(text)
    return "\n".join(out) or "none"


def changed_ranges(repo, base, head, files):
    """{file: [(first, last)]} new-side line ranges this range adds or changes."""
    out, cur = {}, None
    if not files:
        return out
    diff = run(["git", "diff", "-U0", "--no-color", "--no-ext-diff", base, head, "--", *files], cwd=repo).stdout
    for line in diff.splitlines():
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else None
        elif cur and line.startswith("@@"):
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            # a pure deletion still marks the spot where lines were removed
            out.setdefault(cur, []).append((start, start + max(count, 1) - 1))
    return out


def mark_outside_diff(items, ranges, slack=10):
    """Flag findings that are not on or near a line this push changed. CodeRabbit comments on
    changed lines; a finding elsewhere is only real when this push causes it."""
    for it in items:
        if it.get("source") != "claude":
            continue
        spans = ranges.get(it["file"])
        it["outside_diff"] = not spans or not any(a - slack <= int(it["line"] or 0) <= b + slack for a, b in spans)


def code_snippets(repo, head, items, around=6):
    files, out = {}, {}
    for i, it in enumerate(items):
        f, ln = it.get("file"), int(it.get("line") or 0)
        if not f or ln <= 0:
            continue
        if f not in files:
            files[f] = git(repo, "show", f"{head}:{f}", check=False).splitlines()
        lines = files[f]
        lo, hi = max(1, ln - around), min(len(lines), ln + around)
        if lo <= hi:
            out[i] = "\n".join(f"      {n:>5}  {lines[n - 1][:200]}" for n in range(lo, hi + 1))
    return out


def review_prompt(repo, ctx):
    previous = "\n".join(f"[{f['id']}] {f['file']}:{f['line']} ({f['severity']}) {f['title']}"
                         for f in ctx["previous"]) or "none"
    omitted = ""
    if ctx["omitted"]:
        omitted = ("\nLeft out of the diff for size; inspect with "
                   f"`git diff {ctx['base'][:12]} {ctx['head'][:12]} -- <file>`:\n" + "\n".join(ctx["omitted"]))
    return f"""Review mode: {ctx['mode']}
Range: {ctx['base'][:12]}..{ctx['head'][:12]} on branch {ctx['branch']}

<commits>
{ctx['commits']}
</commits>

<scanner_findings_already_reported>
{numbered(ctx['scanner'])}
</scanner_findings_already_reported>

<previous_open_findings>
{previous}
</previous_open_findings>

<diff>
{ctx['diff']}
</diff>{omitted}
"""


# ----------------------------------------------------------------- state

def finding_id(f):
    raw = f"{f['file']}|{f.get('category', '')}|{f['title'].lower()}"
    return hashlib.sha1(raw.encode()).hexdigest()[:8]


def state_path(name, branch):
    return STATE_DIR / name / f"{re.sub(r'[^A-Za-z0-9._-]', '_', branch)}.json"


def load_state(path):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {"open_findings": [], "cache": {}}


def save_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    state["cache"] = dict(list(state.get("cache", {}).items())[-20:])
    path.write_text(json.dumps(state, indent=2))


# ----------------------------------------------------------------- report

def wrap(text, width):
    return textwrap.wrap(str(text), width) or [""]


def table_terminal(items):
    cols = [("S.No.", 5), ("Issue", 46), ("Severity", 9), ("Need to fix", 11), ("Resolved", 44)]
    sev_color = {"critical": "1;31", "major": "33", "minor": "36"}
    sep = "+" + "+".join("-" * (w + 2) for _, w in cols) + "+"
    out = [sep, "|" + "|".join(f" {n:<{w}} " for n, w in cols) + "|", sep]
    for i, it in enumerate(items, 1):
        cells = [str(i), f"{it['file']}:{it['line']} {it['title']}", it["severity"], it["need_to_fix"], it["resolved"]]
        wrapped = [wrap(c, w) for c, (_, w) in zip(cells, cols)]
        for r in range(max(len(x) for x in wrapped)):
            row = []
            for ci, (x, (_, w)) in enumerate(zip(wrapped, cols)):
                cell = f"{(x[r] if r < len(x) else ''):<{w}}"
                if ci == 2 and r == 0:
                    cell = color(cell, sev_color.get(it["severity"], "0"))
                row.append(f" {cell} ")
            out.append("|" + "|".join(row) + "|")
        out.append(sep)
    return "\n".join(out)


def table_markdown(items):
    rows = ["| S.No. | Issue | Severity | Need to fix | Resolved |", "|---|---|---|---|---|"]
    for i, it in enumerate(items, 1):
        issue = f"`{it['file']}:{it['line']}` {it['title']}".replace("|", "\\|")
        rows.append(f"| {i} | {issue} | {it['severity']} | {it['need_to_fix']} | "
                    f"{str(it['resolved']).replace('|', '/')} |")
    return "\n".join(rows)


def write_report(name, branch, head, header, items, summary, meta):
    path = REPORT_DIR / name / re.sub(r"[^A-Za-z0-9._-]", "_", branch) / f"{head[:12]}{head[40:]}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    details = "\n".join(
        f"{i}. **{it['title']}** (`{it['file']}:{it['line']}`, {it['source']})  \n"
        + (f"   Scenario: {it['failure_scenario']}  \n" if it.get("failure_scenario") else "")
        + f"   {it.get('explanation', '')}  \n"
        f"   Check: {it.get('verify_reason', '')}" for i, it in enumerate(items, 1))
    path.write_text(f"# pushguard: {branch}\n\n{header}\n\n{table_markdown(items) if items else 'No issues.'}"
                    f"\n\n**Summary:** {summary}\n\n## Details\n\n{details or 'None'}\n\n_{meta}_\n")
    return path


# ----------------------------------------------------------------- stages

def verify_items(repo, cfg, items, base, head, csync=False):
    """Second Claude pass: valid? need to fix? severity? Mutates items, returns the cost."""
    csync_rules = ""
    if csync:
        csync_rules = ("\n\n<csync_checks>\nFor csync-check findings: valid only if CSync's checker would likely "
                       "flag this text in context. Test-framework code, identifiers and real product behaviour are "
                       "not valid. need_to_fix yes only for a likely blocking CSync failure.\n"
                       f"{csync_rules_text()}\n</csync_checks>")
    c = cfg.get("claude", {})
    size = max(1, int(c.get("verify_batch", 12)))
    # Batches run in parallel on the verify model. Findings on one file stay together so the
    # verifier can merge duplicates.
    ordered = sorted(range(len(items)), key=lambda i: (items[i]["file"] or "", int(items[i].get("line") or 0)))
    batches = [ordered[k:k + size] for k in range(0, len(ordered), size)]

    def one(batch):
        sub = [items[i] for i in batch]
        prompt = (f"Range {base[:12]}..{head[:12]}\n\n<findings>\n{numbered(sub, code_snippets(repo, head, sub))}"
                  f"\n</findings>{csync_rules}")
        try:
            out, cost = claude(repo, VERIFY_SYSTEM, prompt, VERIFY_SCHEMA, cfg,
                               effort=c.get("verify_effort", "medium"), model=c.get("verify_model"))
            return {v["index"]: v for v in out["verdicts"]}, cost, None
        except ClaudeError as exc:
            return {}, exc.cost, str(exc)

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(min(max(1, int(cfg.get("review", {}).get("parallel", 4))), len(batches) or 1)) as ex:
        results = list(ex.map(one, batches))
    cost = 0.0
    for batch, (verdicts, spent, error) in zip(batches, results):
        cost += spent
        for local, i in enumerate(batch):
            it, v = items[i], verdicts.get(local)
            if v:
                it["valid"], it["need_to_fix"], it["verify_reason"] = v["valid"], v["need_to_fix"], v["reason"]
                it["severity"] = v["severity"]
                if v["valid"] and v["need_to_fix"] == "optional" and not v.get("pure_preference"):
                    it["need_to_fix"] = "yes"  # a real defect is fixed, however small
            else:
                # Unchecked: never auto-fixed. A critical one still blocks, to fail safe.
                it["valid"] = True
                it["need_to_fix"] = "yes" if it.get("certain") or it["severity"] == "critical" else "optional"
                it["verify_reason"] = f"not checked ({error[:80]})" if error else "not checked"
                it["unverified"] = True
    return cost


def finish_items(items):
    for it in items:
        it.setdefault("valid", True)
        it.setdefault("need_to_fix", "yes")
        it["resolved"] = "-" if it["need_to_fix"] == "no" else "No (not fixed yet)"
    items.sort(key=lambda x: (["yes", "optional", "no"].index(x["need_to_fix"]), SEVERITIES.index(x["severity"])))
    return items


def csync_round(repo, cfg, base, head, branch, mode):
    """Phase 1: CSync pre-push checks, with pattern hits confirmed by the verify pass."""
    started = time.time()
    default_branch = cfg.get("default_branch", "origin/main")
    candidates, certain, info = stage_csync(repo, cfg, base, head, default_branch)
    cost = 0.0
    for f in candidates + certain:
        f["id"] = finding_id(f)
    for f in certain:
        f["valid"], f["need_to_fix"], f["verify_reason"] = True, "yes", "certain: structural check, not a pattern"
    if candidates and cfg.get("verify", True):
        say(color(f"  checking {len(candidates)} CSync pattern hit(s) in context…", "2"))
        cost = verify_items(repo, cfg, candidates, base, head, csync=True)
    return {"name": repo_name(repo), "branch": branch, "base": base, "head": head, "mode": mode,
            "files": csync_files(repo, base, head, default_branch), "items": finish_items(candidates + certain),
            "summary": "", "scanner_status": {}, "csync": info, "cost": round(cost, 4),
            "seconds": round(time.time() - started), "cached": False, "repo": str(repo), "phase": "CSync checks"}


def stage_review(repo, cfg, base, head, mode, branch, use_cache=True, with_csync=True):
    """Review + verify. Returns a result dict, or None when there is nothing to review."""
    name = repo_name(repo)
    cfg = dict(cfg, _repo=name)
    default_branch = cfg.get("default_branch", "origin/main")
    files = reviewable_files(repo, base, head, default_branch, load_excludes(repo, cfg))
    run_csync = with_csync and csync_on(repo, cfg)
    if not files and not (run_csync and csync_files(repo, base, head, default_branch)):
        say(color(f"pushguard: nothing reviewable in {base[:9]}..{head[:9]} ({mode}).", "2"))
        return None
    spath = state_path(name, branch)
    state = load_state(spath)
    rules_hash = hashlib.sha256((rules_text(repo, cfg, csync=run_csync) + json.dumps(cfg, sort_keys=True, default=str)
                                 + "".join(area_rules(a, cfg) for a in ("frontend", "backend", "docs", "other")))
                                .encode()).hexdigest()[:12]
    key = hashlib.sha256(f"{PROMPT_VERSION}|{rules_hash}|{run_csync}|{base}|{head}|{','.join(files)}".encode()).hexdigest()[:16]
    if use_cache and key in state.get("cache", {}):
        res = state["cache"][key]
        res["cached"] = True
        return res

    started = time.time()
    say(color(f"pushguard [{mode}] {len(files)} file(s) {base[:9]}..{head[:9]}", "1"))
    candidates, certain, csync_info = [], [], None
    if run_csync:
        say(color("  1/4 CSync pre-push checks…", "2"))
        candidates, certain, csync_info = stage_csync(repo, cfg, base, head, default_branch)
    say(color("  2/4 scanners…", "2"))
    scanner, scanner_status = run_scanners(repo, base, head, files, cfg) if files else ([], {})
    docs_found = doc_checks(repo, base, head, files, cfg) if files else []
    if cfg.get("doc_checks", {}).get("enabled", True):
        scanner_status["doc checks"] = f"{len(docs_found)} hit(s)"
    doc_facts = [d for d in docs_found if d["doc_certain"]]
    scanner += [d for d in docs_found if not d["doc_certain"]]  # wording hits go to verify
    commits = git(repo, "log", "--no-merges", "--format=%h %s", f"{base}..{head}") or "(merge only)"
    ctx = {"cfg": cfg, "mode": mode, "base": base, "head": head, "branch": branch, "commits": commits,
           "rules": rules_text(repo, cfg, csync=run_csync), "scanner": scanner + candidates + certain + doc_facts,
           "previous": state.get("open_findings", [])}

    review, cost = {"findings": [], "resolved_previous": [], "summary": "Only CSync checks ran (no reviewable code)."}, 0.0
    if files:
        jobs = []
        groups = plan_passes(files, cfg)
        stat = git(repo, "diff", "--numstat", base, head, "--", *files)
        changed_lines = sum(int(a) + int(b) for a, b, *_ in (ln.split("\t") for ln in stat.splitlines())
                            if a.isdigit() and b.isdigit())
        small = changed_lines < int(cfg.get("review", {}).get("single_pass_under_lines", 200))
        max_chars = cfg.get("max_diff_chars", 120000)
        for group in groups:
            areas = sorted({file_area(f, cfg) for f in group})
            extra = "\n\n".join(area_rules(a, cfg) for a in areas)
            if any(is_seed(f, cfg) for f in group):
                extra += "\n\n" + SEED_CHECKLIST
            diff, omitted = build_diff(repo, base, head, group, max_chars)
            others = [f for f in files if f not in group]
            note = ("" if not others else "\n\nOther files in this push are reviewed in separate passes. Read them "
                    "when you need to check a contract, but report only defects in the files of this diff:\n"
                    + "\n".join(others[:200]))
            prompt = review_prompt(repo, dict(ctx, diff=diff, omitted=omitted)) + note
            if len(groups) == 1 and cfg.get("review_passes", 2) >= 2 and not small:
                focuses = list(REVIEW_CHECKLIST.values())
                focuses[-1] += "\n\n" + extra
            else:
                focuses = ["\n".join(REVIEW_CHECKLIST.values()) + "\n\n" + extra]
            jobs += [(f, prompt, review_effort(group, cfg)) for f in focuses]
        say(color(f"  3/4 Claude review ({len(jobs)} pass(es) over {len(groups)} group(s) of files)…", "2"))
        from concurrent.futures import ThreadPoolExecutor
        par = max(1, int(cfg.get("review", {}).get("parallel", 4)))
        # The repo rules are the same for every pass, so they sit in the system prompt: the
        # passes then share one cached prefix instead of each caching its own copy.
        review_system = f"{REVIEW_SYSTEM}\n\n<repository_rules>\n{ctx['rules']}\n</repository_rules>"

        def one(job):
            try:
                return claude(repo, review_system, f"{job[1]}\n\n<focus>\n{job[0]}\n</focus>", REVIEW_SCHEMA, cfg,
                              effort=job[2])
            except ClaudeError as exc:  # one failed pass must not throw away the others
                say(color(f"  a review pass failed: {str(exc)[:160]}", "33"))
                return None, exc.cost

        with ThreadPoolExecutor(min(par, len(jobs))) as ex:
            raw = list(ex.map(one, jobs))
        outs = [(o, c) for o, c in raw if o is not None]
        failed = len(raw) - len(outs)
        if not outs:
            raise ClaudeError(f"all {len(raw)} review pass(es) failed", sum(c for _, c in raw), retry=False)
        review = {"findings": [x for o, _ in outs for x in o["findings"]],
                  "resolved_previous": sorted({r for o, _ in outs for r in o.get("resolved_previous", [])}),
                  "summary": " ".join(o.get("summary", "") for o, _ in outs).strip()}
        if failed:
            review["summary"] = (f"WARNING: {failed} of {len(raw)} review pass(es) failed, so this review is "
                                 f"incomplete. " + review["summary"])
        cost = sum(c for _, c in raw)
        seen = set()
        review["findings"] = [f for f in review["findings"]
                              if not ((f["file"], f["line"], f["title"].lower()) in seen
                                      or seen.add((f["file"], f["line"], f["title"].lower())))]
    prev_ids = {f["id"] for f in ctx["previous"]}
    resolved_prev = set(review.get("resolved_previous", [])) & prev_ids
    items = []
    for f in review["findings"]:
        f["id"], f["source"] = finding_id(f), "claude"
        if f["id"] not in prev_ids:
            items.append(f)
    for f in ctx["previous"]:
        if f["id"] not in resolved_prev:
            items.append(dict(f, source="earlier push"))
    for f in scanner + candidates:
        f["id"] = finding_id(f)
        items.append(f)
    for f in certain:
        f["id"] = finding_id(f)
        f["valid"], f["need_to_fix"], f["verify_reason"] = True, "yes", "certain: structural check, not a pattern"
    for f in doc_facts:
        f["id"] = finding_id(f)
        f["valid"], f["need_to_fix"], f["verify_reason"] = True, "yes", "doc check: settled by the file itself"

    mark_outside_diff(items, changed_ranges(repo, base, head, files))
    if items and cfg.get("verify", True):
        say(color(f"  4/4 checking {len(items)} finding(s)…", "2"))
        cost += verify_items(repo, cfg, items, base, head, csync=bool(candidates))
    items = finish_items(items + certain + doc_facts)

    res = {"name": name, "branch": branch, "base": base, "head": head, "mode": mode, "files": files,
           "items": items, "summary": review.get("summary", ""), "scanner_status": scanner_status,
           "csync": csync_info,
           "resolved_prev": len(resolved_prev), "cost": round(cost, 4),
           "seconds": round(time.time() - started), "cached": False}
    state["open_findings"] = [{k: it[k] for k in ("id", "file", "line", "severity", "category", "title")}
                              for it in items if it["source"] != "earlier push" or it["need_to_fix"] != "no"
                              if it["valid"]]
    state.setdefault("cache", {})[key] = res
    save_state(spath, state)
    return res


def stage_fix(repo, cfg, res):
    todo = [it for it in res["items"] if it["need_to_fix"] == "yes" and it["valid"] and it["source"] != "gitleaks"]
    if not todo:
        return 0.0
    dirty = set(git(repo, "diff", "--name-only").splitlines()) | set(git(repo, "diff", "--name-only", "--cached").splitlines())
    fixable = []
    for it in todo:
        if it.get("unverified"):
            it["resolved"] = "No: the check pass did not confirm it, fix by hand if real"
        elif it.get("no_autofix"):
            it["resolved"] = f"No: {it['no_autofix']}"
        elif protected(it["file"], cfg):
            it["resolved"] = "No: protected path, report it instead of editing"
        elif it["file"] in dirty:
            it["resolved"] = "No: file has uncommitted changes, fix by hand"
        else:
            fixable.append(it)
    if not fixable:
        return 0.0
    say(color(f"  fixing {len(fixable)} issue(s)…", "2"))
    prompt = "Fix these confirmed findings:\n\n" + "\n".join(
        f"[{i}] {it['file']}:{it['line']} [{it['severity']}] {it['title']}\n"
        + (f"    Scenario: {it['failure_scenario']}\n" if it.get("failure_scenario") else "")
        + f"    {it.get('explanation', '')}\n"
        f"    Suggested fix: {it.get('suggestion', '')}" for i, it in enumerate(fixable)) + \
        f"\n\n<repository_rules>\n{rules_text(repo, cfg)}\n</repository_rules>"
    c = cfg.get("claude", {})
    out, cost = claude(repo, FIX_SYSTEM, prompt, FIX_SCHEMA, cfg, tools="Read,Grep,Glob,Edit",
                       allowed="Read,Grep,Glob,Edit", effort=c.get("fix_effort"), model=c.get("fix_model"))
    by_index = {r["index"]: r for r in out["results"]}
    for i, it in enumerate(fixable):
        r = by_index.get(i)
        if r:
            it["resolved"] = ("Yes: " if r["resolved"] else "No: ") + r["what_was_done"]
    check = detect_check_command(repo, cfg, git(repo, "diff", "--name-only").splitlines())
    if not check:
        res["post_fix_check"] = "none (no lint/type check found in this repo)"
    if check and git(repo, "diff", "--name-only"):
        say(color(f"  running {check}…", "2"))
        p = run(["/bin/sh", "-c", check], cwd=repo, check=False, timeout=900)
        res["post_fix_check"] = "passed" if p.returncode == 0 else "FAILED (see output above)"
        if p.returncode != 0:
            say((p.stdout + p.stderr)[-3000:])
    return cost


def csync_summary(res, cfg):
    """Lines for the CSync section; the main-status lookup is never cached."""
    info = res.get("csync")
    if not info:
        return []
    if "main" not in res:
        res["main"] = main_csync_status(Path(res["repo"]), cfg) if res.get("repo") else "not checked"
    open_ = [it for it in csync_blocking(res, cfg) if not str(it["resolved"]).startswith("Yes")]
    warn = [it for it in res["items"] if it["source"] == "csync-check" and it["valid"] and it["need_to_fix"] == "yes"
            and it not in open_ and not str(it["resolved"]).startswith("Yes")]
    verdict = (f"WILL FAIL CSync ({len(open_)} blocking)" if open_ else
               f"risky text, check before pushing ({len(warn)} warning(s))" if warn else "no CSync findings")
    lines = [f"CSync pre-push: {verdict} · main's CSync: {res['main']}",
             f"  checked {info['files']} file(s): pattern sweep, keyboard shortcuts, state schema, Docker"
             + (", " + ", ".join(info["notes"]) if info["notes"] else "")]
    if info["inherited"]:
        kinds = {}
        for h in info["inherited"]:
            m = known_re(cfg).search(h.split(" ", 1)[1] if " " in h else h)
            k = re.sub(r"[0-9a-f]{6,}|[0-9]+", "…", m.group(0)) if m else "other"
            kinds[k] = kinds.get(k, 0) + 1
        top = ", ".join(f"{k} ×{v}" for k, v in sorted(kinds.items(), key=lambda x: -x[1])[:5])
        lines.append(f"  Already in the repo, not added by this branch: {len(info['inherited'])} known-risk "
                     f"string(s) ({top}). Warning only; full list in the report.")
    lines.append("  Not checked here: Docker build, pnpm reset, state snapshot size; CSync's name check is an LLM "
                 "and can differ run to run.")
    return lines


def show(res, fixed=False, cfg=None):
    items = res["items"]
    header = (f"Mode: {res['mode']} · Range: `{res['base'][:12]}..{res['head'][:12]}` · Files: {len(res['files'])} · "
              f"Scanners: " + (", ".join(f"{k} {v}" for k, v in res["scanner_status"].items()) or "none"))
    say(color(f"━━ {res.get('phase', 'Code review')} · {res['branch']} · {res['mode']}", "1"))
    csync_lines = csync_summary(res, cfg or {})
    for i, line in enumerate(csync_lines):
        say(color(line, ("1;31" if "WILL FAIL" in line else "1;33" if "risky" in line else "1;32")) if i == 0 else line)
    say(header.replace("`", ""))
    if items:
        say(table_terminal(items))
    else:
        say(color("No issues found.", "32"))
    if res.get("resolved_prev"):
        say(color(f"Resolved since last push: {res['resolved_prev']}", "32"))
    if res.get("summary"):
        say(f"Summary: {res['summary']}")
    if res.get("post_fix_check"):
        say(f"Checks after fixing: {res['post_fix_check']}")
    meta = (f"{res['seconds']}s · ${res['cost']:.3f} at list price (counts against your Claude plan, "
            f"or billed with API billing)" + (" · cached, no tokens used" if res.get("cached") else ""))
    say(color(meta, "2"))
    full = "\n".join(csync_lines[:2] + [f"  {h}" for h in (res.get("csync") or {}).get("inherited", [])][:200])
    suffix = ".csync" if res.get("phase") == "CSync checks" else ""
    path = write_report(res["name"], res["branch"], res["head"] + suffix, (full + "\n\n" if full else "") + header,
                        items, res["summary"], meta)
    say(color(f"Report: {path}", "2"))


def ask(question):
    try:
        with open("/dev/tty", "r+") as tty:
            tty.write(question)
            tty.flush()
            return tty.readline().strip().lower() in ("y", "yes")
    except OSError:
        return None  # no terminal (for example a VS Code push)


def csync_blocking(res, cfg):
    """CSync failures that stop the push. Certain checks (migration heads, imports, state schema,
    app.config) always do; confirmed pattern hits only when csync.block is true, because in the
    12-commit replay they raised false alarms on 5 of 8 commits that passed CSync."""
    patterns = cfg.get("csync", {}).get("block", False)
    return [it for it in res["items"] if it["source"] == "csync-check" and it["valid"]
            and it["need_to_fix"] == "yes" and it["severity"] in ("critical", "major")
            and (it.get("certain") or patterns) and not is_fixed(it)]


def is_fixed(it):
    return str(it.get("resolved", "")).startswith("Yes")


def blocking(res, cfg):
    block_sev = set(cfg.get("block_on", ["critical"]))
    # The AI review's own CSync flags are advisory: in the 12-PR backtest none matched a
    # real CSync failure. The CSync pre-push checks (source csync-check) block instead.
    csync_ok = cfg.get("block_on_csync", False)
    return bool(csync_blocking(res, cfg)) or any(
        it["valid"] and it["need_to_fix"] == "yes" and
        ((it["severity"] in block_sev and (csync_ok or it.get("category") != "csync"))
         or (it["source"] == "gitleaks" and cfg.get("block_on_secrets", True)))
        for it in res["items"] if it["source"] not in ("earlier push", "csync-check") and not is_fixed(it))


def commit_fixes(repo, res, before_dirty, message="fix: address pre-push review findings"):
    """Commit only the files the fixer changed. Returns the new commit sha, or None."""
    changed = [f for f in git(repo, "diff", "--name-only").splitlines() if f not in before_dirty]
    if not changed:
        return None
    fixed = [it for it in res["items"] if is_fixed(it)]
    body = "\n".join(f"- {it['file']}:{it['line']} {it['title'][:90]}" for it in fixed[:30])
    run(["git", "add", "--", *changed], cwd=repo)
    p = run(["git", "commit", "-q", "-m", message, "-m", body or "Pre-push review fixes."],
            cwd=repo, check=False, timeout=900)
    if p.returncode != 0:
        say((p.stdout + p.stderr)[-3000:])
        run(["git", "reset", "-q", "--", *changed], cwd=repo, check=False)
        return None
    return git(repo, "rev-parse", "HEAD")


def push_mode(cfg):
    """manual (default): commit the fixes and stop, you run `git push`. auto: push the fixed branch for you."""
    return "auto" if str(cfg.get("push", {}).get("mode", "manual")).lower() == "auto" else "manual"


def remember_reviewed(repo, branch, sha):
    """Record a tip that passed (or was fixed by) the pipeline, so the next push doesn't review it again."""
    spath = state_path(repo_name(repo), branch)
    state = load_state(spath)
    tips = [t for t in state.get("reviewed_tips", []) if t != sha] + [sha]
    state["reviewed_tips"] = tips[-20:]
    save_state(spath, state)


def reviewed_base(repo, branch, base, local_sha):
    """Newest reviewed tip between base and local_sha, if any: only commits after it need a review."""
    for tip in reversed(load_state(state_path(repo_name(repo), branch)).get("reviewed_tips", [])):
        if not object_exists(repo, tip):
            continue
        if tip == local_sha or (is_ancestor(repo, tip, local_sha) and is_ancestor(repo, base, tip)):
            return tip
    return None


def push_fixed(repo, push):
    """Push the branch with the fix commit from inside the pre-push hook."""
    args = ["git", "push", push["remote"], f"HEAD:{push['remote_ref']}"]
    if push["remote_sha"] == ZERO:
        args.insert(2, "-u")
    elif push["rewritten"]:
        args.insert(2, f"--force-with-lease={push['remote_ref']}:{push['remote_sha']}")
    say(color(f"  pushing the fixed branch: {' '.join(args[2:])}", "2"))
    # The nested push skips this reviewer (it just ran) but still runs the repo's checks.
    p = subprocess.run(args, cwd=repo, env={**os.environ, "PUSHGUARD_NESTED": "1", "AI_REVIEW_NESTED": "1"}, text=True,
                       stdin=subprocess.DEVNULL, stdout=sys.stderr, stderr=sys.stderr, timeout=1800)
    return p.returncode == 0


def forget_fixed(res):
    spath = state_path(res["name"], res["branch"])
    state = load_state(spath)
    done = {it["id"] for it in res["items"] if is_fixed(it)}
    state["open_findings"] = [f for f in state.get("open_findings", []) if f["id"] not in done]
    save_state(spath, state)


def handle(repo, cfg, res, can_fix, push=None):
    """Show results, fix, decide whether the push may continue. Returns exit code."""
    res["repo"] = str(repo)
    show(res, cfg=cfg)
    need = [it for it in res["items"] if it["need_to_fix"] == "yes" and it["valid"] and not it.get("no_autofix")
            and not it.get("unverified")]
    fcfg = cfg.get("fix", {})
    mode = fcfg.get("mode", "ask")
    if need and can_fix and mode != "off":
        answer = True if mode == "auto" else ask(f"Fix {len(need)} issue(s) now? [y/N] ")
        if answer:
            before_dirty = set(git(repo, "diff", "--name-only").splitlines())
            res["cost"] = round(res["cost"] + stage_fix(repo, cfg, res), 4)
            res["cached"] = False
            show(res, fixed=True, cfg=cfg)
            if set(git(repo, "diff", "--name-only").splitlines()) - before_dirty:
                if not push or fcfg.get("after_fix", "commit") == "stop":
                    say(color("Fixes are in your working tree. Check them with `git diff`, commit, then push again.",
                              "1;33"))
                    return 1
                if str(res.get("post_fix_check", "")).startswith("FAILED"):
                    say(color("The repo's checks failed after fixing, so nothing was committed or pushed. "
                              "The fixes are in your working tree: check `git diff`.", "1;31"))
                    return 1
                if blocking(res, cfg):
                    say(color("Some blocking issues could not be fixed automatically (see Resolved above). "
                              "The fixes are in your working tree; nothing was committed or pushed.", "1;31"))
                    return 1
                sha = commit_fixes(repo, res, before_dirty)
                if not sha:
                    say(color("Could not commit the fixes (see above). They are in your working tree.", "1;31"))
                    return 1
                forget_fixed(res)
                say(color(f"Committed the fixes as {sha[:9]} \"fix: address pre-push review findings\".", "1;32"))
                if push_fixed(repo, push):
                    say(color(f"Pushed your commits plus fix commit {sha[:9]} to GitHub.", "1;32"))
                    say(color("Git will now say the original push \"failed\": ignore that, the fixed branch is "
                              "already on GitHub.", "1;33"))
                else:
                    say(color(f"Fix commit {sha[:9]} is ready locally but the push failed (see above). "
                              "Run `git push` again.", "1;31"))
                return 1
    if blocking(res, cfg):
        if ask("Blocking issues above. Push anyway? [y/N] "):
            return 0
        say(color("Push stopped. Fix the issues, or skip once with: PUSHGUARD_SKIP=1 git push", "1;31"))
        return 1
    return 0


def fix_and_commit(repo, cfg, res, can_fix, message):
    """Fix confirmed issues in res and commit them. Returns (exit code or None to continue, new sha or None)."""
    need = [it for it in res["items"] if it["need_to_fix"] == "yes" and it["valid"] and not it.get("no_autofix")
            and not it.get("unverified")
            and not is_fixed(it)]
    fcfg = cfg.get("fix", {})
    mode = fcfg.get("mode", "auto")
    if not need or not can_fix or mode == "off":
        return None, None
    if mode != "auto" and not ask(f"Fix {len(need)} issue(s) now? [y/N] "):
        return None, None
    before_dirty = set(git(repo, "diff", "--name-only").splitlines())
    res["cost"] = round(res["cost"] + stage_fix(repo, cfg, res), 4)
    show(res, fixed=True, cfg=cfg)
    if not set(git(repo, "diff", "--name-only").splitlines()) - before_dirty:
        return None, None
    if fcfg.get("after_fix", "commit") == "stop":
        say(color("Fixes are in your working tree (fix.after_fix is \"stop\"). Check them with `git diff`, "
                  "commit, then push again.", "1;33"))
        return 1, None
    if str(res.get("post_fix_check", "")).startswith("FAILED"):
        say(color("The repo's checks failed after fixing, so nothing was committed or pushed. "
                  "The fixes are in your working tree: check `git diff`.", "1;31"))
        return 1, None
    if str(res.get("post_fix_check", "")).startswith("none") and not fcfg.get("commit_without_check", False):
        say(color("This repo has no lint/type check pushguard could run, so the fixes were not committed. "
                  "They are in your working tree: check `git diff`, commit, then push again. "
                  "(Set fix.post_fix_command to the repo's check to have fixes committed for you.)", "1;33"))
        return 1, None
    sha = commit_fixes(repo, res, before_dirty, message)
    if not sha:
        say(color("Could not commit the fixes (see above). They are in your working tree.", "1;31"))
        return 1, None
    forget_fixed(res)
    say(color(f"Committed the fixes as {sha[:9]} \"{message}\".", "1;32"))
    return None, sha


def gate(res, cfg, what):
    if not blocking(res, cfg):
        return None
    if ask(f"Blocking {what} issues above could not be fixed. Push anyway? [y/N] "):
        return None
    say(color("Push stopped. Fix the issues, or skip once with: PUSHGUARD_SKIP=1 git push", "1;31"))
    return 1


def run_push_pipeline(repo, cfg, base, local_sha, mode, branch, push, can_fix):
    """Phase 1 CSync: check -> fix -> check again. Phase 2 review: review -> verify -> fix.
    Phase 3: push.mode manual stops after committing fixes; auto pushes the fixed branch. Then watch CodeRabbit."""
    head, commits = local_sha, []
    if csync_on(repo, cfg) and csync_files(repo, base, head, cfg.get("default_branch", "origin/main")):
        say(color(f"━━ Phase 1/3 · CSync pre-push checks · {base[:9]}..{head[:9]}", "1"))
        cs = csync_round(repo, cfg, base, head, branch, mode)
        show(cs, cfg=cfg)
        code, sha = fix_and_commit(repo, cfg, cs, can_fix, "fix: clear CSync pre-push findings")
        if code:
            return code
        if sha:
            head = sha
            commits.append(sha)
            say(color("  running the CSync checks again on the fixed code…", "2"))
            cs = csync_round(repo, cfg, base, head, branch, mode + ", after fixing")
            show(cs, cfg=cfg)
        code = gate(cs, cfg, "CSync")
        if code:
            return code
    say(color(f"━━ Phase 2/3 · code review · {base[:9]}..{head[:9]}", "1"))
    res = stage_review(repo, cfg, base, head, mode, branch, with_csync=False)
    if res:
        res["repo"] = str(repo)
        show(res, cfg=cfg)
        code, sha = fix_and_commit(repo, cfg, res, can_fix and head == git(repo, "rev-parse", "HEAD"),
                                   "fix: address pre-push review findings")
        if code:
            return code
        if sha:
            head = sha
            commits.append(sha)
        code = gate(res, cfg, "review")
        if code:
            return code
    say(color("━━ Phase 3/3 · push", "1"))
    remember_reviewed(repo, branch, head)
    if not commits:
        start_coderabbit_watch(repo, cfg, push, local_sha, branch)
        return 0  # nothing changed: git continues with your push
    shas = ", ".join(c[:9] for c in commits)
    if push_mode(cfg) == "manual":
        say(color(f"Added {len(commits)} fix commit(s) on top of your branch ({shas}). Nothing was pushed "
                  "(push.mode is \"manual\").", "1;32"))
        say(color(f"Check them with `git show {commits[-1][:9]}`, then run `git push` yourself. That push skips "
                  "the review, because these commits were just reviewed.", "1;33"))
        say(color("Git will now say \"failed to push\": that is pushguard stopping the push on purpose.", "2"))
        return 1
    if push_fixed(repo, push):
        say(color(f"Pushed your commits plus {len(commits)} fix commit(s) ({shas}).", "1;32"))
        say(color("Git will now say the original push \"failed\": ignore that, the fixed branch is already on "
                  "GitHub.", "1;33"))
        start_coderabbit_watch(repo, cfg, push, head, branch)
    else:
        say(color("The fix commits are ready locally but the push failed (see above). Run `git push` again.", "1;31"))
    return 1


# ----------------------------------------------------------------- CodeRabbit watch

def start_coderabbit_watch(repo, cfg, push, sha, branch):
    """Background process: once GitHub has `sha`, wait for CodeRabbit's review of it and notify."""
    cr = cfg.get("coderabbit_watch", {})
    if not cr.get("enabled", True) or not shutil.which("gh"):
        return
    log = STATE_DIR / "coderabbit_watch.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "a") as out:
        subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "watch", "--remote", push["remote"],
                          "--branch", branch, "--sha", sha], cwd=repo, stdout=out, stderr=out,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    say(color(f"  CodeRabbit watch started: you get a notification when it reviews {sha[:9]} "
              f"(log: {log}).", "2"))


def notify(title, text):
    say(f"{title}: {text}")
    if shutil.which("osascript"):
        run(["osascript", "-e", f"display notification {json.dumps(text)} with title {json.dumps(title)}"],
            check=False)


CR_SEV = re.compile(r"(Critical|Major|Minor|Trivial)\b")


def summarize_coderabbit(repo, slug, pr, sha, branch, reviews):
    ids = {r["id"] for r in reviews}
    # The PR comments list carries line numbers; the per-review list does not.
    raw = run(["gh", "api", f"repos/{slug}/pulls/{pr}/comments", "--paginate", "-q", ".[]"], check=False).stdout
    comments = [c for c in (json.loads(x) for x in raw.splitlines() if x.strip())
                if c.get("pull_request_review_id") in ids and not c.get("in_reply_to_id")]
    sev, rows = {}, ["| S.No. | Issue | Severity |", "|---|---|---|"]
    for i, c in enumerate(comments, 1):
        body = c.get("body", "")
        m_sev = CR_SEV.search(body[:400])
        k = m_sev.group(1) if m_sev else "?"
        sev[k] = sev.get(k, 0) + 1
        title = next((ln.strip().strip("*_ ") for ln in body.splitlines()
                      if ln.strip().startswith("**") and "<" not in ln and len(ln.strip()) > 6), "")[:120]
        rows.append(f"| {i} | `{c.get('path')}:{c.get('line') or c.get('original_line') or '?'}` "
                    f"{title.replace('|', '/')} | {k} |")
    path = REPORT_DIR / repo_name(repo) / re.sub(r"[^A-Za-z0-9._-]", "_", branch) / f"{sha[:12]}.coderabbit.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# CodeRabbit on PR #{pr} at {sha[:12]}\n\n" + "\n".join(rows) + "\n")
    return path, len(comments), ", ".join(f"{k} {v}" for k, v in sev.items()) or "no inline comments"


def cmd_watch(args, cfg):
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    cr = cfg.get("coderabbit_watch", {})
    m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?$", git(repo, "remote", "get-url", args.remote, check=False))
    if not m:
        return 0
    slug = m.group(1)
    deadline = time.time() + 600
    while time.time() < deadline:  # wait for the push to land
        out = git(repo, "ls-remote", args.remote, f"refs/heads/{args.branch}", check=False)
        if out.split()[:1] == [args.sha]:
            break
        time.sleep(10)
    else:
        return 0
    pr = run(["gh", "pr", "list", "--repo", slug, "--head", args.branch, "--state", "open", "--json", "number",
              "-q", ".[0].number"], check=False).stdout.strip()
    if not pr:
        notify("CodeRabbit", f"No open PR for {args.branch} yet, so CodeRabbit has nothing to review.")
        return 0
    deadline = time.time() + 60 * cr.get("timeout_minutes", 30)
    while time.time() < deadline:
        time.sleep(60)
        reviews = json.loads(run(["gh", "api", f"repos/{slug}/pulls/{pr}/reviews", "--paginate"],
                                 check=False).stdout or "[]")
        mine = [r for r in reviews if "coderabbit" in r["user"]["login"] and r.get("commit_id") == args.sha]
        if not mine:
            issue = run(["gh", "api", f"repos/{slug}/issues/{pr}/comments", "--paginate", "-q",
                         '.[]|select(.user.login|test("coderabbit"))|.body'], check=False).stdout
            if re.search(r"Review limit reached|Reviews paused|Review skipped", issue[-4000:]):
                notify("CodeRabbit", f"PR #{pr}: CodeRabbit did not review (limit, paused or skipped). "
                                     "The local review is your only review for this push.")
                return 0
            continue
        path, n, summary = summarize_coderabbit(repo, slug, pr, args.sha, args.branch, mine)
        notify("CodeRabbit", f"PR #{pr}: {n} comment(s) on {args.sha[:9]} ({summary}). Report: {path.name}")
        try:
            line = learn_from_review(repo, for_repo(cfg, repo), slug, pr, args.sha, args.branch)
            if line:
                say(f"learn: {line}")
        except Exception as exc:  # learning is a bonus; never fail the watch for it
            say(f"learn skipped: {exc}")
        return 0
    notify("CodeRabbit", f"PR #{pr}: no CodeRabbit review of {args.sha[:9]} after "
                         f"{cr.get('timeout_minutes', 30)} min.")
    return 0


# ----------------------------------------------------------------- learning from CodeRabbit
# After CodeRabbit reviews a push, compare its comments with pushguard's own findings for
# that commit and log the ones pushguard missed. `pushguard learn` (or the watch, once
# enough misses are waiting) turns the misses into general review questions: the kind of
# defect and the way of looking that finds it, never the comment itself. The questions go
# to rules/local/learned_<repo>_<area>_auto.md; the raw comment text is deleted once used.

MATCH_SYSTEM = """You compare two code reviews of the same change. For each numbered comment
from reviewer A, decide whether any finding from reviewer B reports the same defect: the
same root cause in the same place or the same behaviour, even if worded differently or
pointing a few lines away. A finding about a different problem in the same file is not a
match. Return one verdict per A comment."""

MATCH_SCHEMA = {
    "type": "object",
    "properties": {"matches": {"type": "array", "items": {
        "type": "object",
        "properties": {"a": {"type": "integer"}, "b": {"type": ["integer", "null"]}, "why": {"type": "string"}},
        "required": ["a", "b", "why"], "additionalProperties": False}}},
    "required": ["matches"], "additionalProperties": False,
}

DISTILL_SYSTEM = """You maintain the review question list of an automated code reviewer. You get
review comments it MISSED on real pull requests (found by another reviewer), its current
built-in checklist, and its current learned list. Update the learned list so that next
time it would find defects of the same KIND in different code.

Rules, all strict:
- Learn the pattern, never the instance. Each entry names a class of defect and the way
  of looking that finds it. No file names, paths, function, class, field, endpoint,
  table, component or product-specific names, no quoted text from the comments, no
  numbers or ids from them. Write it so it would make sense in an unrelated codebase of
  the same kind.
- Each entry has: a question to ask of new code, and a method: the concrete reasoning
  step a reviewer takes to answer it (what to compare with what, which other code to
  open, which state or path to try).
- Only add an entry when at least one missed comment is a real instance of it. Merge
  with existing entries instead of adding near-duplicates; keep an existing entry unless
  it is now covered by a broader one.
- Skip a miss when the built-in checklist already asks it in so many words; list such
  misses in covered (the reviewer had the question and still missed it), with the
  checklist item it falls under. Skip pure style or preference comments.
- Severity: major when the pattern breaks behaviour or data on a normal path, else minor.
- Keep the list to the strongest entries, at most the given maximum, ordered by how much
  they would catch."""

DISTILL_SCHEMA = {
    "type": "object",
    "properties": {
        "entries": {"type": "array", "items": {
            "type": "object",
            "properties": {"group": {"type": "string"}, "severity": {"type": "string", "enum": ["major", "minor"]},
                           "question": {"type": "string"}, "method": {"type": "string"},
                           "instances": {"type": "integer"}},
            "required": ["group", "severity", "question", "method", "instances"], "additionalProperties": False}},
        "covered": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["entries", "covered"], "additionalProperties": False,
}


def learn_dir(name):
    return STATE_DIR / "learn" / name


def cr_title(body):
    return next((ln.strip().strip("*_ ") for ln in body.splitlines()
                 if ln.strip().startswith("**") and "<" not in ln and len(ln.strip()) > 6), body.strip()[:120])[:160]


def cr_text(body, limit=900):
    """A comment's prose without CodeRabbit's collapsed blocks (diffs, prompts for agents)."""
    body = re.sub(r"<details>.*?</details>", "", body, flags=re.S)
    body = re.sub(r"```.*?```", "", body, flags=re.S)
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    return re.sub(r"\n{3,}", "\n\n", body).strip()[:limit]


def fetch_cr_comments(slug, pr):
    """CodeRabbit's inline comments on a PR, grouped by the commit each review covered."""
    raw = run(["gh", "api", f"repos/{slug}/pulls/{pr}/reviews", "--paginate", "-q", ".[]"], check=False).stdout
    reviews = {r["id"]: r for r in (json.loads(x) for x in raw.splitlines() if x.strip())
               if "coderabbit" in r["user"]["login"]}
    raw = run(["gh", "api", f"repos/{slug}/pulls/{pr}/comments", "--paginate", "-q", ".[]"], check=False).stdout
    out = []
    for c in (json.loads(x) for x in raw.splitlines() if x.strip()):
        r = reviews.get(c.get("pull_request_review_id"))
        if not r or c.get("in_reply_to_id"):
            continue
        sev = CR_SEV.search(c.get("body", "")[:400])
        out.append({"id": c.get("id"), "sha": r["commit_id"], "path": c.get("path"), "line": c.get("original_line") or c.get("line"),
                    "severity": (sev.group(1) if sev else "?").lower(), "title": cr_title(c.get("body", "")),
                    "text": cr_text(c.get("body", ""))})
    return out


def our_result_for(name, branch, sha, repo=None):
    """pushguard's newest cached review whose head is this commit (or, failing that, an
    ancestor of it on the same branch)."""
    state = load_state(state_path(name, branch))
    results = list(state.get("cache", {}).values())
    exact = [r for r in results if r.get("head") == sha]
    if exact:
        return exact[-1]
    if repo is not None:  # manual push mode: the pushed tip is the reviewed commit plus pushguard's fix commits
        for r in reversed(results):
            if r.get("head") and is_ancestor(repo, r["head"], sha):
                subjects = git(repo, "log", "--format=%s", f"{r['head']}..{sha}", check=False).splitlines()
                if all(x.startswith(("fix: address pre-push review findings", "fix: clear CSync")) for x in subjects):
                    return r
    return None


def match_comments(repo, cfg, comments, ours):
    """{comment index: our item index or None}. One cheap Claude call, no tools."""
    if not comments:
        return {}, 0.0
    if not ours:
        return {i: None for i in range(len(comments))}, 0.0
    a = "\n".join(f"[{i}] {c['path']}:{c['line']} ({c['severity']}) {c['title']}\n    {c['text'][:500]}"
                  for i, c in enumerate(comments))
    b = "\n".join(f"[{i}] {it['file']}:{it['line']} ({it['severity']}) {it['title']}\n    "
                  f"{(it.get('failure_scenario') or it.get('explanation') or '')[:300]}" for i, it in enumerate(ours))
    lc = cfg.get("learn", {})
    out, cost = claude(repo, MATCH_SYSTEM, f"<reviewer_a>\n{a}\n</reviewer_a>\n\n<reviewer_b>\n{b}\n</reviewer_b>",
                       MATCH_SCHEMA, cfg, tools="", allowed="", effort="low", model=lc.get("model", "sonnet"))
    got = {m["a"]: m["b"] for m in out["matches"] if 0 <= m["a"] < len(comments)}
    return {i: (got.get(i) if got.get(i) is not None and 0 <= got[i] < len(ours) else None)
            for i in range(len(comments))}, cost


def reported(res):
    """What pushguard showed the user: valid findings it did not drop."""
    return [it for it in (res or {}).get("items", []) if it.get("valid") and it.get("need_to_fix") != "no"]


def comment_key(c):
    return str(c.get("id") or hashlib.sha1(f"{c.get('path')}|{c.get('title')}".encode()).hexdigest()[:12])


def log_misses(name, cfg, pr, comments, matched, reviewed):
    """Log the comments pushguard missed. A comment logged before (by the watch or an earlier
    `learn --pr`) is skipped, so nothing is counted or learned twice."""
    d = learn_dir(name)
    d.mkdir(parents=True, exist_ok=True)
    hist = load_json(d / "history.json", {"rounds": []})
    seen = set(hist.get("seen", []))
    fresh = [i for i, c in enumerate(comments) if comment_key(c) not in seen]
    if not fresh:
        return
    comments_all, comments = comments, [comments[i] for i in fresh]
    matched = {j: matched.get(i) for j, i in enumerate(fresh)}
    with open(d / "inbox.jsonl", "a") as fh:
        for i, c in enumerate(comments):
            if matched.get(i) is None and c["severity"] != "trivial":
                fh.write(json.dumps(dict(c, pr=pr, area=file_area(c["path"] or "", cfg),
                                         seed=is_seed(c["path"] or "", cfg), reviewed=reviewed)) + "\n")
    hist["seen"] = sorted(seen | {comment_key(c) for c in comments_all})
    hist["rounds"].append({"pr": pr, "time": int(time.time()), "comments": len(comments), "reviewed": reviewed,
                           "matched": sum(1 for v in matched.values() if v is not None)})
    (d / "history.json").write_text(json.dumps(hist, indent=1))


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError):
        return default


def inbox(name):
    p = learn_dir(name) / "inbox.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []


def identifiers(comments):
    """Names a learned entry must not contain: code spans, path parts, snake_case and camelCase words."""
    names = set()
    for c in comments:
        for part in re.split(r"[/.]", c.get("path") or ""):
            if len(part) >= 4 and not part.isalpha():
                names.add(part.lower())
            elif len(part) >= 4 and re.search(r"[a-z][A-Z]", part):
                names.add(part.lower())
        for tok in re.findall(r"`([^`\n]{3,60})`", c.get("text", "") + " " + c.get("title", "")):
            if re.search(r"[_./()]|[a-z][A-Z]|\d", tok):
                names.add(tok.lower())
        for tok in re.findall(r"\b\w*(?:_\w+|[a-z][A-Z]\w*)\b", c.get("text", "")):
            if len(tok) >= 5:
                names.add(tok.lower())
    return names


def render_learned(name, area, entries):
    groups = {}
    for e in entries:
        groups.setdefault(" ".join(e["group"].split()) or "General", []).append(e)
    lines = [f"<!-- Written by `pushguard learn` from review comments it missed in {name}. General patterns only; "
             f"edit freely, the next learn run merges with what is here. -->"]
    for g, es in groups.items():
        lines.append(f"\n## {g}")
        one = lambda t: " ".join(str(t).split())  # noqa: E731  one line each, so parse_learned reads it back
        lines += [f"- [{e['severity'].title()}] {one(e['question'])} How to check: {one(e['method'])}" for e in es]
    return "\n".join(lines) + "\n"


def parse_learned(text):
    entries, group = [], "General"
    for ln in text.splitlines():
        if ln.startswith("## "):
            group = ln[3:].strip()
        m = re.match(r"- \[(Major|Minor)\] (.*?) How to check: (.*)$", ln)
        if m:
            entries.append({"group": group, "severity": m.group(1).lower(), "question": m.group(2),
                            "method": m.group(3), "instances": 1})
    return entries


def distill(repo, name, cfg, min_new=None):
    """Turn logged misses into general patterns, one file per area. Returns a summary line."""
    lc = cfg.get("learn", {})
    items = inbox(name)
    need = int(lc.get("distill_after", 5) if min_new is None else min_new)
    if len(items) < max(1, need):
        return f"{len(items)} miss(es) waiting; learning starts at {need}."
    cfg = dict(cfg, _repo=name)
    by_area, cost, notes, failed = {}, 0.0, [], []
    for it in items:
        by_area.setdefault("seed" if it.get("seed") else it["area"], []).append(it)
    rules_dir = HOME_DIR / lc.get("rules_dir", "rules/local")
    rules_dir.mkdir(parents=True, exist_ok=True)
    for area, misses in by_area.items():
        target_area = "backend" if area == "seed" else area
        path = rules_dir / f"learned_{name}_{target_area}_auto.md"
        current = parse_learned(path.read_text()) if path.exists() else []
        if target_area == "backend":  # seed entries share the backend file under "Seed data:" headings
            current = [e for e in current if e["group"].startswith("Seed data") == (area == "seed")]
            current = [dict(e, group=e["group"].replace("Seed data: ", "", 1)) for e in current]
        builtin = AREA_CHECKLIST.get(target_area, "") + ("\n\n" + SEED_CHECKLIST if area == "seed" else "")
        miss_text = "\n".join(f"[{i}] ({m['severity']}) {m['title']}\n    {m['text'][:700]}"
                              for i, m in enumerate(misses))
        prompt = (f"Area: {target_area}{' (seed and demo-data scripts)' if area == 'seed' else ''}. "
                  f"Maximum entries: {int(lc.get('max_entries_per_area', 40))}.\n\n"
                  f"<builtin_checklist>\n{REVIEW_CHECKLIST['logic']}\n{REVIEW_CHECKLIST['contracts']}\n{builtin}\n"
                  f"</builtin_checklist>\n\n<current_learned_list>\n"
                  f"{render_learned(name, target_area, current) if current else 'empty'}\n</current_learned_list>\n\n"
                  f"<missed_comments>\n{miss_text}\n</missed_comments>")
        try:
            out, c = claude(repo, DISTILL_SYSTEM, prompt, DISTILL_SCHEMA, cfg, tools="", allowed="",
                            effort=lc.get("effort", "medium"), model=lc.get("distill_model"))
        except ClaudeError as exc:
            cost += exc.cost
            notes.append(f"{target_area}: failed ({str(exc)[:80]}), kept for the next run")
            failed += misses
            continue
        cost += c
        banned = identifiers(misses)
        known = {" ".join(e["question"].split()) for e in current}
        keep, dropped = [], 0
        for e in out["entries"]:
            text = f"{e['question']} {e['method']} {e['group']}".lower()
            if " ".join(e["question"].split()) not in known and any(re.search(rf"(?<![\w]){re.escape(b)}(?![\w])", text) for b in banned):
                dropped += 1  # names something from the comments: an instance, not a pattern
                continue
            keep.append(e)
        if target_area == "backend":  # keep the other half of the shared file as it is
            disk = parse_learned(path.read_text()) if path.exists() else []
            if area == "seed":
                keep = [e for e in disk if not e["group"].startswith("Seed data")] + \
                       [dict(e, group=f"Seed data: {e['group']}") for e in keep]
            else:
                keep += [e for e in disk if e["group"].startswith("Seed data")]
        path.write_text(render_learned(name, target_area, keep))
        notes.append(f"{target_area}{'/seed' if area == 'seed' else ''}: {len(misses)} miss(es) -> "
                     f"{len(keep)} entries ({dropped} dropped as too specific, "
                     f"{len(out['covered'])} already on the checklist)")
    # The comments have been learned from; keep only counts, not their text.
    (learn_dir(name) / "inbox.jsonl").write_text("".join(json.dumps(m) + "\n" for m in failed))
    hist = load_json(learn_dir(name) / "history.json", {"rounds": []})
    hist.setdefault("distills", []).append({"time": int(time.time()), "misses": len(items), "cost": round(cost, 4),
                                            "notes": notes})
    (learn_dir(name) / "history.json").write_text(json.dumps(hist, indent=1))
    return f"learned from {len(items)} miss(es) (${cost:.2f}): " + "; ".join(notes)


def learn_from_review(repo, cfg, slug, pr, sha, branch):
    """Called by the watch once CodeRabbit has reviewed `sha`."""
    lc = cfg.get("learn", {})
    if not lc.get("enabled", True):
        return None
    comments = [c for c in fetch_cr_comments(slug, pr) if c["sha"] == sha]
    if not comments:
        return None
    name = repo_name(repo)
    cfg = dict(cfg, _repo=name)
    res = our_result_for(name, branch, sha, repo)
    if res is None:
        return "no pushguard review of this commit to compare with"
    ours = reported(res)
    matched, cost = match_comments(repo, cfg, comments, ours)
    log_misses(name, cfg, pr, comments, matched, reviewed=True)
    hit = sum(1 for v in matched.values() if v is not None)
    line = f"pushguard had {hit} of {len(comments)} CodeRabbit comment(s) (match ${cost:.2f})"
    if lc.get("auto_distill", True):
        line += "; " + distill(repo, name, cfg)
    return line


def cmd_learn(args, cfg):
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    cfg = for_repo(cfg, repo)
    name = repo_name(repo)
    cfg = dict(cfg, _repo=name)
    if args.status:
        hist = load_json(learn_dir(name) / "history.json", {"rounds": []})
        rounds = hist.get("rounds", [])
        seen = sum(r["comments"] for r in rounds if r.get("reviewed"))
        hit = sum(r["matched"] for r in rounds if r.get("reviewed"))
        say(f"{name}: {len(inbox(name))} miss(es) waiting; {len(rounds)} CodeRabbit round(s) logged; "
            f"pushguard had {hit} of {seen} comment(s) on commits it reviewed; "
            f"{len(hist.get('distills', []))} learn run(s).")
        for area in ("frontend", "backend", "docs", "other"):
            for p in learned_files(area, cfg):
                say(f"  {p}: {len(parse_learned(p.read_text()))} entries")
        return 0
    m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?$", git(repo, "remote", "get-url", "origin", check=False))
    for pr in args.pr or []:
        if not m:
            say("No GitHub origin remote.")
            return 1
        comments = fetch_cr_comments(m.group(1), pr)
        by_sha = {}
        for c in comments:
            by_sha.setdefault(c["sha"], []).append(c)
        for sha, cs in by_sha.items():
            branch = run(["gh", "pr", "view", str(pr), "--repo", m.group(1), "--json", "headRefName", "-q",
                          ".headRefName"], check=False).stdout.strip()
            res = our_result_for(name, branch, sha) if branch else None
            matched, _ = match_comments(repo, cfg, cs, reported(res)) if res else ({i: None for i in range(len(cs))}, 0)
            log_misses(name, cfg, pr, cs, matched, reviewed=res is not None)
            say(f"PR #{pr} {sha[:9]}: {len(cs)} comment(s), "
                f"{'pushguard had ' + str(sum(v is not None for v in matched.values())) if res else 'no pushguard review to compare, all logged'}")
    say(distill(repo, name, cfg, min_new=1 if (args.now or args.pr) else None))
    return 0


# ----------------------------------------------------------------- plain git hook

HOOK_MARK = "# pushguard pre-push hook"
OLD_HOOK_MARK = "# ai-reviewer pre-push hook"


def cmd_install_hook(args, cfg):
    """Only needed when the global hook is not installed: add a pre-push hook to this repo that runs
    pushguard and then any pre-push hook the repo already had (kept as pre-push.before-pushguard)."""
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    local_path = git(repo, "config", "--local", "--get", "core.hooksPath", check=False)
    if local_path:
        say(f"{repo.name} sets its own hooks folder ({local_path}, for example husky), so the global pushguard "
            f"hook is skipped there. Add this line to its pre-push hook:\n"
            f"  /usr/bin/env python3 \"{Path(__file__).resolve()}\" hook \"$@\" || exit 1")
        return 0
    hooks = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir")) / "hooks"
    hook = hooks / "pre-push"
    if hook.exists() and (HOOK_MARK in hook.read_text() or OLD_HOOK_MARK in hook.read_text()):
        say(f"Already installed in {repo.name}.")
        return 0
    old = hooks / "pre-push.before-pushguard"
    if hook.exists():
        hook.rename(old)
    hook.write_text(f"""#!/bin/sh
{HOOK_MARK} (remove with: pushguard uninstall-hook)
input=$(cat)
if [ "${{PUSHGUARD_SKIP:-${{AI_REVIEW_SKIP:-0}}}}" != "1" ] && [ "${{PUSHGUARD_NESTED:-0}}" != "1" ]; then
  printf '%s\\n' "$input" | /usr/bin/env python3 "{Path(__file__).resolve()}" hook "$@" || exit 1
fi
if [ -x "$(dirname "$0")/pre-push.before-pushguard" ]; then
  printf '%s\\n' "$input" | "$(dirname "$0")/pre-push.before-pushguard" "$@" || exit 1
fi
""")
    hook.chmod(0o755)
    names = cfg.get("enabled_repos", [])
    say(f"Installed in {repo.name}." + ("" if "*" in names or repo.name in names else
        f" Add \"{repo.name}\" (or \"*\") to enabled_repos in config.json to switch it on."))
    return 0


def cmd_uninstall_hook(args, cfg):
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    hooks = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir")) / "hooks"
    hook, old = hooks / "pre-push", hooks / "pre-push.before-pushguard"
    if hook.exists() and (HOOK_MARK in hook.read_text() or OLD_HOOK_MARK in hook.read_text()):
        hook.unlink()
        if old.exists():
            old.rename(hook)
        say(f"Removed from {repo.name}.")
    else:
        say(f"No pushguard hook in {repo.name}.")
    return 0


# ----------------------------------------------------------------- reports

def cmd_report(args, cfg):
    """Open the newest report for this repo and branch (or list where they are)."""
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    branch = git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    folder = REPORT_DIR / repo_name(repo) / re.sub(r"[^A-Za-z0-9._-]", "_", branch)
    files = sorted(folder.glob("*.md"), key=lambda p: p.stat().st_mtime, reverse=True) if folder.exists() else []
    if not files:
        say(f"No reports yet for {repo_name(repo)} / {branch}. They are saved in {REPORT_DIR}/<repo>/<branch>/.")
        return 0
    say(f"Reports for {branch} (newest first), in {folder}:")
    for f in files[:10]:
        kind = ("CodeRabbit" if f.name.endswith(".coderabbit.md") else
                "CSync checks" if f.name.endswith(".csync.md") else "code review")
        say(f"  {time.strftime('%Y-%m-%d %H:%M', time.localtime(f.stat().st_mtime))}  {kind:<12} {f.name}")
    if shutil.which("open"):
        run(["open", str(files[0])], check=False)
        say(f"Opened {files[0].name}.")
    return 0


# ----------------------------------------------------------------- on / off

DISABLED_FLAG = HOME_DIR / ".disabled"


def cmd_toggle(args, cfg):
    if args.cmd == "off":
        DISABLED_FLAG.write_text("disabled\n")
        say("pushguard is OFF: git push runs only the repo's own checks. Turn it back on with: pushguard on")
    elif args.cmd == "on":
        if DISABLED_FLAG.exists():
            DISABLED_FLAG.unlink()
        say("pushguard is ON for: " + ", ".join(cfg.get("enabled_repos", [])) + ".")
    else:
        hooks_path = run(["git", "config", "--global", "--get", "core.hooksPath"], check=False).stdout.strip()
        hooked = Path(hooks_path).expanduser().resolve() == (HOME_DIR / "hooks").resolve() if hooks_path else False
        say(f"pushguard: {'OFF (pushguard on to enable)' if DISABLED_FLAG.exists() else 'ON'}; "
            f"hook {'installed for every repo' if hooked else 'NOT installed globally (run ./install.sh)'}; "
            f"fix.mode {cfg.get('fix', {}).get('mode')}, after_fix {cfg.get('fix', {}).get('after_fix')}, "
            f"push.mode {push_mode(cfg)}, "
            f"csync.block {cfg.get('csync', {}).get('block')}")
    return 0


# ----------------------------------------------------------------- commands

def setup_lines(repo, cfg):
    """What pushguard worked out for this repo: nothing here needs hand setup."""
    files = git(repo, "ls-files", check=False).splitlines()
    areas = {}
    for f in files:
        areas[file_area(f, cfg)] = areas.get(file_area(f, cfg), 0) + 1
    kinds = ", ".join(f"{a} {n}" for a, n in sorted(areas.items(), key=lambda x: -x[1]) if a != "other") or "none"
    check = detect_check_command(repo, cfg, [f for f in files if f.endswith(".py")][:1]) or "none found"
    if check.startswith("ruff check "):
        check = "ruff on the changed Python files"
    docs = [n for n in cfg.get("rules_files", []) + cfg.get("review", {}).get("repo_docs", []) if (repo / n).exists()]
    scanners = [t for t, on in cfg.get("scanners", {}).items() if on and shutil.which(t)]
    missing = [t for t, on in cfg.get("scanners", {}).items() if on and not shutil.which(t)]
    learned = [p.name for a in ("frontend", "backend", "docs", "other") for p in learned_files(a, dict(cfg, _repo=repo_name(repo)))]
    return [
        f"Repo {repo_name(repo)}, default branch {detect_default_branch(repo, cfg)}",
        f"Files by kind: {kinds} (each kind gets its own checklist)",
        f"Repo rules read on every review: {', '.join(docs) or 'none (add AGENTS.md or CLAUDE.md to teach it your conventions)'}",
        f"Check run before a fix is committed: {check}",
        f"CSync checks: {'on (this looks like a CSync environment repo)' if csync_on(repo, cfg) else 'off (not a CSync environment repo)'}",
        f"Scanners: {', '.join(scanners) or 'none'}" + (f"; not installed: {', '.join(missing)}" if missing else ""),
        "Learning from CodeRabbit: " + ("on" if shutil.which("gh") and cfg.get("learn", {}).get("enabled", True)
                                       else "off (install and sign in to the gh CLI to turn it on)")
        + (f"; learned lists: {', '.join(learned)}" if learned else "; nothing learned yet"),
    ]


def first_run(repo, cfg):
    """Print the setup summary the first time pushguard sees a repo."""
    mark = STATE_DIR / "setup" / repo_name(repo)
    if mark.exists():
        return
    try:
        lines = setup_lines(repo, cfg)
    except (RuntimeError, OSError):
        return
    say(color("pushguard: first review in this repo. Set up automatically:", "1"))
    for ln in lines:
        say("  " + ln)
    say(color("  See this again with: pushguard setup", "2"))
    mark.parent.mkdir(parents=True, exist_ok=True)
    mark.write_text("\n".join(lines) + "\n")


def cmd_setup(args, cfg):
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    cfg = for_repo(cfg, repo)
    say(color(f"pushguard {'is ON' if repo_enabled(repo, cfg) and not DISABLED_FLAG.exists() else 'is OFF'} for this repo", "1"))
    for ln in setup_lines(repo, cfg):
        say("  " + ln)
    return 0


def cmd_hook(args, cfg):
    if DISABLED_FLAG.exists():
        return 0
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    cfg = for_repo(cfg, repo)
    if not repo_enabled(repo, cfg):
        return 0
    default_branch = cfg["default_branch"] = detect_default_branch(repo, cfg)
    first_run(repo, cfg)
    head_now = git(repo, "rev-parse", "HEAD")
    status = 0
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        local_ref, local_sha, remote_ref, remote_sha = parts
        if local_sha == ZERO or not local_ref.startswith("refs/heads/") or local_sha == remote_sha:
            continue
        base, mode = plan_hook_range(repo, local_sha, remote_sha, default_branch)
        push = {"remote": args.remote or "origin", "remote_ref": remote_ref, "remote_sha": remote_sha,
                "rewritten": mode.startswith("full (history")}
        branch = local_ref[len("refs/heads/"):]
        seen = reviewed_base(repo, branch, base, local_sha)
        if seen == local_sha:
            say(color(f"pushguard: {local_sha[:9]} was already reviewed, pushing without a new review.", "2"))
            start_coderabbit_watch(repo, cfg, push, local_sha, branch)
            continue
        if seen:
            base, mode = seen, mode + ", new commits since the last review"
        try:
            if run_push_pipeline(repo, cfg, base, local_sha, mode, branch, push,
                                 can_fix=(local_sha == head_now)) != 0:
                status = 1
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            say(color(f"pushguard could not finish: {exc}", "33"))
            if not cfg.get("fail_open", True):
                status = 1
    return status


def cmd_csync_only(repo, cfg, base, head, mode, branch):
    """Only the CSync pre-push checks: no Claude calls, no tokens. Pattern hits are unconfirmed."""
    if not csync_on(repo, cfg):
        say("CSync checks are off here: this repo does not look like a CSync environment. "
            "Set csync.repos to [\"*\"] or list this repo to run them anyway.")
        return 0
    candidates, certain, info = stage_csync(repo, cfg, base, head, cfg.get("default_branch", "origin/main"))
    items = certain + candidates
    for it in certain:
        it.update(valid=True, need_to_fix="yes", resolved="No (not fixed yet)")
    for it in candidates:
        it.update(valid=True, need_to_fix="check", resolved="-")
    res = {"name": repo_name(repo), "branch": branch, "base": base, "head": head, "mode": mode + ", CSync only",
           "files": csync_files(repo, base, head, cfg.get("default_branch", "origin/main")), "items": items,
           "summary": "CSync checks only. Pattern hits are candidates: read each one (need to fix = check), or run "
                      "pushguard to have Claude confirm them.", "scanner_status": {}, "csync": info,
           "cost": 0.0, "seconds": 0, "cached": False, "repo": str(repo)}
    show(res, cfg=cfg)
    return 1 if any(it.get("certain") for it in items) else 0


def cmd_review(args, cfg):
    repo = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    cfg = for_repo(cfg, repo)
    head = git(repo, "rev-parse", args.head or "HEAD")
    branch = args.branch or git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    cfg["default_branch"] = detect_default_branch(repo, cfg)
    base, mode = plan_manual_range(repo, head, cfg["default_branch"], args.base, args.full)
    if not args.json_out:
        first_run(repo, cfg)
    if args.csync:
        return cmd_csync_only(repo, cfg, base, head, mode, branch)
    res = stage_review(repo, cfg, base, head, mode, branch, use_cache=not args.no_cache,
                       with_csync=not args.no_csync)
    if res is None:
        return 0
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(res, indent=1))
    if args.fix:
        cfg.setdefault("fix", {})["mode"] = "auto"
    elif not args.json_out:
        cfg.setdefault("fix", {})["mode"] = cfg.get("fix", {}).get("mode", "ask")
    if args.json_out:
        res["repo"] = str(repo)
        show(res, cfg=cfg)
        return 0
    handle(repo, cfg, res, can_fix=(head == git(repo, "rev-parse", "HEAD")))
    return 0


def merge(base, over):
    for k, v in over.items():
        base[k] = merge(base.get(k, {}), v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return base


def load_config():
    """config.json (shared defaults) with config.local.json (yours, not in git) on top."""
    cfg = json.loads(CONFIG_PATH.read_text())
    local = HOME_DIR / "config.local.json"
    if local.exists():
        cfg = merge(cfg, json.loads(local.read_text()))
    return cfg


def for_repo(cfg, repo):
    """cfg with repo_overrides.<repo name> merged on top (lists are replaced, not appended)."""
    over = cfg.get("repo_overrides", {}).get(repo_name(repo))
    return merge(json.loads(json.dumps(cfg)), over) if over else cfg


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("hook")
    h.add_argument("remote", nargs="?")
    h.add_argument("url", nargs="?")
    r = sub.add_parser("review")
    r.add_argument("--base", help="review against this ref")
    r.add_argument("--full", action="store_true", help="review the whole branch against main")
    r.add_argument("--fix", action="store_true", help="fix confirmed issues without asking")
    r.add_argument("--csync", action="store_true", help="only the CSync pre-push checks (no Claude, no tokens)")
    r.add_argument("--head", help=argparse.SUPPRESS)
    r.add_argument("--branch", help=argparse.SUPPRESS)
    r.add_argument("--no-cache", action="store_true", help=argparse.SUPPRESS)
    r.add_argument("--json-out", help=argparse.SUPPRESS)
    r.add_argument("--default-branch", help=argparse.SUPPRESS)
    r.add_argument("--no-csync", action="store_true", help=argparse.SUPPRESS)
    w = sub.add_parser("watch", help=argparse.SUPPRESS)
    w.add_argument("--remote")
    w.add_argument("--branch")
    w.add_argument("--sha")
    sub.add_parser("report", help="open the newest report for this branch")
    ln = sub.add_parser("learn", help="learn review patterns from CodeRabbit comments pushguard missed")
    ln.add_argument("--pr", type=int, action="append", help="also read this PR's CodeRabbit comments")
    ln.add_argument("--now", action="store_true", help="learn from the waiting misses now")
    ln.add_argument("--status", action="store_true", help="show the catch rate and learned files")
    sub.add_parser("setup", help="show what pushguard worked out for this repo")
    sub.add_parser("install-hook", help="add the hook to this repo only (when the global hook is not used)")
    sub.add_parser("uninstall-hook", help="remove that hook from this repo")
    for name in ("on", "off", "status"):
        sub.add_parser(name, help=f"turn the reviewer {name}" if name != "status" else "show whether it is on")
    argv = sys.argv[1:]
    if not argv or argv[0].startswith("-"):
        argv = ["review"] + argv  # plain `pushguard` or `pushguard --full` means review
    if len(argv) >= 2 and argv[0] == "review" and argv[1] in ("on", "off", "status", "setup", "install-hook", "uninstall-hook", "report", "learn"):
        argv = argv[1:]  # the old ai-review alias adds "review"
    args = parser.parse_args(argv)
    cfg = load_config()
    if getattr(args, "default_branch", None):
        cfg["default_branch"] = args.default_branch
    try:
        if args.cmd == "report":
            return cmd_report(args, cfg)
        if args.cmd == "learn":
            return cmd_learn(args, cfg)
        if args.cmd == "setup":
            return cmd_setup(args, cfg)
        if args.cmd == "install-hook":
            return cmd_install_hook(args, cfg)
        if args.cmd == "uninstall-hook":
            return cmd_uninstall_hook(args, cfg)
        if args.cmd in ("on", "off", "status"):
            return cmd_toggle(args, cfg)
        if args.cmd == "watch":
            return cmd_watch(args, cfg)
        return cmd_hook(args, cfg) if args.cmd == "hook" else cmd_review(args, cfg)
    except Exception as exc:  # never break a push because the reviewer itself crashed
        say(color(f"pushguard skipped: {exc}", "33"))
        return 0 if cfg.get("fail_open", True) else 1


if __name__ == "__main__":
    sys.exit(main())
