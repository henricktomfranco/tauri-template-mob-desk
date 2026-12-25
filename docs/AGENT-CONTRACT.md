# Agent Contract — MyApps Framework

Rules for AI agents (and humans) working in this repository. Violations fail review.

## Architecture boundaries

- ALL data access goes through the `AuthStore` trait in `src-tauri/src/auth.rs`. Commands and frontend code never touch sled/SQLite directly.
- Tauri commands in `src-tauri/src/lib.rs` are the ONLY IPC surface. Every command touching user data must resolve the caller via `authorized_user()` (server-side session). Never trust a client-supplied user id.
- `src-tauri/gen/android/` is a generated project. Never hand-edit its generated files (`tauri.settings.gradle`, `app/tauri.build.gradle.kts`, `.tauri/`, `jniLibs`); they regenerate during `npx tauri android build`. The committed `gen/android` is the CLI template output — regenerate with `npx tauri android init`, don't patch by hand.
- Frontend/backend contract: every command returns `{ ok: bool, ...payload, error? }`. `User` fields are camelCase, `Note` fields are snake_case (serde). Frontend must handle `ok:false` responses — never assume success.
- No new dependency without stating why in the task description. No new Tauri plugins or capability permissions without owner approval.

## Required verification (no change is done until all pass)

```bash
cd src-tauri && PKG_CONFIG=/usr/bin/pkg-config cargo test
cd src-tauri && PKG_CONFIG=/usr/bin/pkg-config cargo test --features sqlite
cd src-tauri && PKG_CONFIG=/usr/bin/pkg-config cargo clippy -- -D warnings
cd src-tauri && PKG_CONFIG=/usr/bin/pkg-config cargo clippy --features sqlite -- -D warnings
npm test
npm run build
```

Report each command with its exact exit code. Never claim a check passed without recorded output. `PKG_CONFIG` is required on this host (a Go pkg-config shadows the system one).

## Git and production safeguards

- No commit, push, branch, reset, rebase, or force operation without explicit owner authorization. Working-tree changes only unless told otherwise.
- Never rewrite `main` history. Never discard working-tree changes you did not create.
- Rebranding ONLY via `scripts/rebrand.sh` in a disposable clone — never ad-hoc sed against the framework.
- No deployment, signing, OTA, or device installation without explicit authorization.

## Rebranding / new app from this template

Clone the repo, run `scripts/rebrand.sh <kebab-name> <reverse-domain-id> --dry-run`, review, then run without `--dry-run` in the clone. See README.
