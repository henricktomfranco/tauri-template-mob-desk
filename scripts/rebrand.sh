#!/usr/bin/env bash
# rebrand.sh — turn this framework clone into a new app.
#
# Usage:
#   scripts/rebrand.sh <kebab-name> <reverse-domain-id> [--dry-run] [--skip-verify]
#
# Example:
#   scripts/rebrand.sh notes-app com.franco.notes --dry-run
#
# Refuses to run on a dirty working tree. Never touches icons or signing
# material. Run it in a disposable CLONE of the framework, never in the
# template repo itself.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

# ---- argument parsing -------------------------------------------------------
NAME=""
NEW_ID=""
DRY_RUN=0
SKIP_VERIFY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --skip-verify) SKIP_VERIFY=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *)
      if [[ -z "$NAME" ]]; then NAME="$1";
      elif [[ -z "$NEW_ID" ]]; then NEW_ID="$1";
      else die "unexpected argument: $1"; fi
      ;;
  esac
  shift
done

[[ -n "$NAME" ]] || die "usage: rebrand.sh <kebab-name> <reverse-domain-id> [--dry-run] [--skip-verify]"
[[ -n "$NEW_ID" ]] || die "usage: rebrand.sh <kebab-name> <reverse-domain-id> [--dry-run] [--skip-verify]"
[[ "$NAME" =~ ^[a-z][a-z0-9-]*$ ]] || die "name must be kebab-case (letters, digits, hyphens): got '$NAME'"
[[ "$NEW_ID" =~ ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]{1,})+$ ]] || die "bundle id must be reverse-domain: got '$NEW_ID'"

# ---- derived identities -----------------------------------------------------
DISPLAY=$(echo "$NAME" | awk -F- '{for(i=1;i<=NF;i++) $i=toupper(substr($i,1,1)) substr($i,2)}1' OFS="")
SNAKE=${NAME//-/_}
CRATE="${NAME}-backend"
LIB="${SNAKE}_lib"
DB="${SNAKE}_db"
THEMEKEY="${NAME}-theme"
ID_PATH="${NEW_ID//.//}"

echo "Rebrand plan:"
echo "  display name : $DISPLAY      (was MyApps)"
echo "  bundle id    : $NEW_ID       (was com.myapps.app)"
echo "  crate        : $CRATE        (was myapps-backend)"
echo "  lib target   : $LIB          (was myapps_lib)"
echo "  db namespace : $DB           (was myapps_db)"
echo "  theme key    : $THEMEKEY     (was myapps-theme)"

# ---- guards -----------------------------------------------------------------
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "not a git repository"
if [[ -n "$(git status --porcelain)" ]]; then
  git status --porcelain | head -10 >&2
  die "working tree is dirty — run in a clean disposable clone (git status must be empty)"
fi

# ---- substitution rules: file|old|new|expected-occurrences ------------------
# expected = exact occurrence count required in the file; 0 allowed where a
# pattern may legitimately be absent in some tree states.
RULES=(
  "src-tauri/tauri.conf.json|com.myapps.app|$NEW_ID|1"
  "src-tauri/tauri.conf.json|MyApps|$DISPLAY|2"
  "src-tauri/Cargo.toml|myapps-backend|$CRATE|1"
  "src-tauri/Cargo.toml|myapps_lib|$LIB|1"
  "src-tauri/Cargo.lock|myapps-backend|$CRATE|1"
  "src-tauri/src/main.rs|myapps_lib|$LIB|1"
  "src-tauri/src/lib.rs|myapps_db|$DB|1"
  "src-tauri/src/lib.rs|myapps.db|${SNAKE}.db|1"
  "src-tauri/src/lib.rs|myapps_lib_test_|${SNAKE}_lib_test_|*"
  "src-tauri/src/auth.rs|myapps_test_|${SNAKE}_test_|*"
  "src-tauri/src/auth.rs|myapps_sqlite_test_|${SNAKE}_sqlite_test_|*"
  "package.json|\"name\": \"myapps\"|\"name\": \"$NAME\"|1"
  "package.json|MyApps — reusable|$DISPLAY — reusable|1"
  "package-lock.json|\"name\": \"myapps\"|\"name\": \"$NAME\"|2"
  "index.html|MyApps|$DISPLAY|1"
  "src/App.tsx|MyApps|$DISPLAY|1"
  "src/components/Home.tsx|MyApps|$DISPLAY|1"
  "src/pages/Dashboard.tsx|MyApps|$DISPLAY|1"
  "src/context/ThemeContext.tsx|myapps-theme|$THEMEKEY|2"
  "src-tauri/gen/android/app/build.gradle.kts|com.myapps.app|$NEW_ID|2"
  "src-tauri/gen/android/app/src/main/AndroidManifest.xml|Theme.myapps_backend|Theme.$LIB|1"
  "src-tauri/gen/android/app/src/main/res/values/themes.xml|Theme.myapps_backend|Theme.$LIB|1"
  "src-tauri/gen/android/app/src/main/res/values-night/themes.xml|Theme.myapps_backend|Theme.$LIB|1"
  "src-tauri/gen/android/app/src/main/res/values/strings.xml|MyApps|$DISPLAY|2"
  "src-tauri/gen/android/app/src/main/java/com/myapps/app/MainActivity.kt|package com.myapps.app|package $NEW_ID|1"
  # buildSrc kotlin files (BuildTask/RustPlugin) contain no package declaration
  # or identity strings — they are covered by the directory rename below.
)

# ---- pre-check every rule (fail before touching anything) -------------------
echo "--- verifying expected structure ---"
for rule in "${RULES[@]}"; do
  IFS='|' read -r file old new expected <<< "$rule"
  [[ -f "$file" ]] || die "missing expected file: $file"
  found=$(grep -oF "$old" "$file" | wc -l)
  if [[ "$expected" == "*" ]]; then
    echo "  ok (found $found): $file :: $old"
  elif [[ "$found" -ne "$expected" ]]; then
    die "structure mismatch in $file: expected $expected of '$old', found $found — refusing to continue"
  else
    echo "  ok ($found): $file :: $old"
  fi
done

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "--- DRY RUN complete. No files modified. ---"
  exit 0
fi

# ---- apply substitutions ----------------------------------------------------
echo "--- applying substitutions ---"
for rule in "${RULES[@]}"; do
  IFS='|' read -r file old new _ <<< "$rule"
  if grep -qF "$old" "$file"; then
    sed -i "s/$(printf '%s' "$old" | sed 's/[&/\\.]/\\&/g')/$(printf '%s' "$new" | sed 's/[&/]/\\&/g')/g" "$file"
    echo "  replaced: $file :: $old -> $new"
  fi
done

# ---- android package directory renames --------------------------------------
echo "--- renaming android package directories ---"
for src in \
  "src-tauri/gen/android/app/src/main/java/com/myapps/app" \
  "src-tauri/gen/android/buildSrc/src/main/java/com/myapps/app"; do
  dest="${src/com\/myapps\/app/$ID_PATH}"
  mkdir -p "$(dirname "$dest")"
  git mv "$src" "$dest" || die "git mv failed: $src -> $dest"
  echo "  moved: $src -> $dest"
done

echo "--- summary of modified paths ---"
git status --porcelain

# ---- post-verification ------------------------------------------------------
if [[ "$SKIP_VERIFY" -eq 1 ]]; then
  echo "--- verification skipped (--skip-verify) ---"
  exit 0
fi

echo "--- running verification suite ---"
[[ -d node_modules ]] || npm ci
npm test || die "frontend tests failed"
npm run build || die "frontend build failed"
( cd src-tauri && PKG_CONFIG=${PKG_CONFIG:-/usr/bin/pkg-config} cargo test ) || die "rust tests (sqlite) failed"
( cd src-tauri && PKG_CONFIG=${PKG_CONFIG:-/usr/bin/pkg-config} cargo test --features sled ) || die "rust tests (sled) failed"
( cd src-tauri && PKG_CONFIG=${PKG_CONFIG:-/usr/bin/pkg-config} cargo clippy -- -D warnings ) || die "clippy failed"

echo "REBRAND COMPLETE: $NAME ($NEW_ID). All checks green."
