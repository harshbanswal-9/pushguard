#!/usr/bin/env bash
# Installs pushguard for the current user, for every git repo. Safe to run again.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RC_FILE="${HOME}/.zshrc"
[ "$(basename "${SHELL:-}")" = "bash" ] && RC_FILE="${HOME}/.bashrc"
MARK="# >>> pushguard >>>"

echo "pushguard folder: ${HERE}"

# 1. Requirements
command -v git >/dev/null || { echo "git is missing."; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is missing. Install it, then run this again."; exit 1; }
CLAUDE="$(command -v claude || true)"
[ -z "${CLAUDE}" ] && [ -x "${HOME}/.local/bin/claude" ] && CLAUDE="${HOME}/.local/bin/claude"
if [ -z "${CLAUDE}" ]; then
  echo "Claude Code is not installed. Install it from https://claude.com/claude-code, sign in, then run this again."
  exit 1
fi
echo "Claude Code: ${CLAUDE} ($("${CLAUDE}" --version 2>/dev/null || echo unknown version))"

# 2. One global hook for every repo. Each repo's own hooks still run after it.
chmod +x "${HERE}/hooks/_dispatch"
CURRENT="$(git config --global --get core.hooksPath || true)"
if [ -z "${CURRENT}" ] || [ "${CURRENT}" = "${HERE}/hooks" ]; then
  git config --global core.hooksPath "${HERE}/hooks"
  echo "Hook installed for every repo (git config --global core.hooksPath ${HERE}/hooks)."
else
  echo "You already have a global hooks folder (${CURRENT}), so pushguard did not replace it."
  echo "  Either add this line to ${CURRENT}/pre-push:"
  echo "    /usr/bin/env python3 \"${HERE}/pushguard.py\" hook \"\$@\" || exit 1"
  echo "  or run 'pushguard install-hook' inside each repo you want reviewed."
fi

# 3. The pushguard command (replaces an older pushguard or ai-reviewer block)
if [ -f "${RC_FILE}" ] && grep -qE "# >>> (pushguard|ai-reviewer) >>>" "${RC_FILE}"; then
  cp "${RC_FILE}" "${RC_FILE}.bak-pushguard"
  sed -i.tmp -e '/# >>> pushguard >>>/,/# <<< pushguard <<</d' -e '/# >>> ai-reviewer >>>/,/# <<< ai-reviewer <<</d' "${RC_FILE}"
  rm -f "${RC_FILE}.tmp"
fi
cat >> "${RC_FILE}" <<EOT

${MARK}
export PUSHGUARD_HOME="${HERE}"
alias pushguard='python3 "${HERE}/pushguard.py"'
# <<< pushguard <<<
EOT
echo "Added the pushguard command to ${RC_FILE}."

# 4. Security scanners (optional; installed for you when Homebrew or pip is available)
missing=()
for t in gitleaks semgrep bandit; do command -v "$t" >/dev/null || missing+=("$t"); done
if [ ${#missing[@]} -gt 0 ] && [ "${PUSHGUARD_NO_SCANNERS:-}" != "1" ]; then
  if command -v brew >/dev/null; then
    echo "Installing scanners with Homebrew: ${missing[*]}"
    brew install "${missing[@]}" >/dev/null 2>&1 || echo "  Homebrew could not install some of them; pushguard runs without them."
  elif command -v pipx >/dev/null || command -v pip3 >/dev/null; then
    pip_tools=(); for t in "${missing[@]}"; do [ "$t" != gitleaks ] && pip_tools+=("$t"); done
    for t in "${pip_tools[@]}"; do
      echo "Installing $t with pip"
      if command -v pipx >/dev/null; then pipx install "$t" >/dev/null 2>&1; else pip3 install --user -q "$t" >/dev/null 2>&1; fi \
        || echo "  Could not install $t; pushguard runs without it."
    done
    [[ " ${missing[*]} " == *" gitleaks "* ]] && echo "gitleaks needs Homebrew or a download from github.com/gitleaks/gitleaks; pushguard runs without it."
  else
    echo "Optional scanners not installed: ${missing[*]}. pushguard runs without them."
  fi
fi

# 5. GitHub CLI: lets pushguard read CodeRabbit's review and learn from what it missed
if ! command -v gh >/dev/null; then
  if command -v brew >/dev/null && [ "${PUSHGUARD_NO_SCANNERS:-}" != "1" ]; then
    echo "Installing the GitHub CLI (gh) with Homebrew"
    brew install gh >/dev/null 2>&1 || echo "  Could not install gh; learning from CodeRabbit stays off."
  else
    echo "GitHub CLI (gh) not found: learning from CodeRabbit stays off until it is installed."
  fi
fi
command -v gh >/dev/null && ! gh auth status >/dev/null 2>&1 && echo "Run 'gh auth login' once so pushguard can read CodeRabbit reviews."

echo
echo "Done. Open a new terminal and restart VS Code. Every git push is now reviewed."
echo "Nothing to set up per repo: the first push in each repo prints what pushguard found (pushguard setup shows it again)."
echo "  Try it without pushing:  pushguard        Turn off / on:  pushguard off / pushguard on"
echo "  Skip once:  PUSHGUARD_SKIP=1 git push    Remove:  ./uninstall.sh"
