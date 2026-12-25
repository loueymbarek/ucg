#!/usr/bin/env bash
# Prepares a Linux computer for building step 1. Safe to run again.
# It never asks for the administrator password: when a system package is
# missing it prints the command for the owner and stops with code 3.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"
owner() { printf '\nOWNER ACTION NEEDED: %s\n\n    %s\n\nThen run ./scripts/setup.sh again.\n' "$1" "$2"; exit 3; }

[ "$(uname -s)" = Linux ] || { echo "UCG is built on Linux. On Windows, use WSL 2 (wsl --install), then start again inside Ubuntu." >&2; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Use your normal account, not root." >&2; exit 1; }

# 1. System packages
pg() { compgen -G '/usr/lib/postgresql/*/bin/initdb' >/dev/null || command -v initdb >/dev/null; }
missing=
for c in git curl jq gcc; do command -v $c >/dev/null || missing="$missing $c"; done
pg || missing="$missing postgresql"
if [ -n "$missing" ]; then
  if command -v apt-get >/dev/null; then cmd="sudo apt-get update && sudo apt-get install -y git curl jq build-essential postgresql"
  elif command -v dnf >/dev/null; then cmd="sudo dnf install -y git curl jq gcc postgresql-server"
  elif command -v pacman >/dev/null; then cmd="sudo pacman -S --needed git curl jq base-devel postgresql"
  else cmd="install these with your package manager:$missing"; fi
  owner "missing:$missing. Open a second terminal and run" "$cmd"
fi
echo "ok    system packages"

# 2. Go, without administrator rights
need=1.26
have=$(go env GOVERSION 2>/dev/null | sed 's/^go//; s/[^0-9.].*//' || true)
if [ -z "$have" ] || [ "$(printf '%s\n%s\n' $need "$have" | sort -V | head -1)" != $need ]; then
  case $(uname -m) in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) echo "install Go $need or newer by hand" >&2; exit 1 ;; esac
  read -r file sum < <(curl -fsSL 'https://go.dev/dl/?mode=json' |
    jq -r --arg a $arch 'first(.[] | select(.stable)) | .files[] | select(.os=="linux" and .arch==$a and .kind=="archive") | "\(.filename) \(.sha256)"')
  [ -n "${file:-}" ] && [ ${#sum} = 64 ] || { echo "could not find the Go download" >&2; exit 1; }
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  echo "      downloading $file"
  curl -fsSL -o "$tmp/go.tgz" "https://go.dev/dl/$file"
  echo "$sum  $tmp/go.tgz" | sha256sum -c --quiet
  tar -C "$tmp" -xzf "$tmp/go.tgz"
  mkdir -p "$HOME/.local/bin"
  rm -rf "$HOME/.local/ucg-go"; mv "$tmp/go" "$HOME/.local/ucg-go"
  ln -sf "$HOME/.local/ucg-go/bin/go" "$HOME/.local/ucg-go/bin/gofmt" "$HOME/.local/bin/"
fi
v=$(go env GOVERSION) && [ -n "$v" ] || { echo "Go was installed but does not run" >&2; exit 1; }
echo "ok    $v"

# 3. Reviewed skills of step 1
./scripts/get-skills.sh core security >/dev/null
echo "ok    skills: $(ls .claude/skills | wc -l)"

# 4. Local test database
./scripts/db.sh start

# 5. Every check, with the three real programs
./scripts/check.sh all

# 6. First commit
[ -d .git ] || git init -q -b main
if ! git rev-parse -q --verify HEAD >/dev/null; then
  git config user.email >/dev/null && git config user.name >/dev/null ||
    owner "git needs your name for the commits. Run with your own name and email" \
      'git config --global user.name "Your Name" && git config --global user.email "you@example.com"'
  git add -A && git commit -q -m "First working part"
fi
echo "ok    git"
case ":$(bash -lc 'echo $PATH' 2>/dev/null):" in *":$HOME/.local/bin:"*) ;; *)
  command -v claude >/dev/null && [ "$(command -v go)" != "$HOME/.local/bin/go" ] || echo "note  add this line to ~/.bashrc: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;; esac
[ -z "${ANTHROPIC_API_KEY:-}" ] || echo "note  ANTHROPIC_API_KEY is set. Claude Code may bill that key instead of using the Pro plan."
echo "READY"
