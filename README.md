# MyApps Framework

A reusable Tauri 2 + React 18 + TypeScript starter for building desktop and Android apps from one codebase. Clone it, rebrand it, build your app on top.

```
React UI (src/)  ──invoke──▶  Tauri commands (src-tauri/src/lib.rs)
                                   │ authorized_user() — session-derived identity
                                   ▼
                             AuthStore trait (src-tauri/src/auth.rs)
                             ├── SqliteAuthStore (default — bundled SQLite, versioned migrations)
                             └── SledAuthStore   (legacy KV, optional `sled` feature)
```

Included: register/login with Argon2 hashing, session tokens, per-user Notes CRUD with server-side ownership enforcement, dashboard shell (sidebar + mobile nav), light/dark theme, UI kit, full icon sets.

## Prerequisites

Verified with: Rust 1.97+ · Node 22 (`engines` enforced, `.nvmrc` provided) · JDK 17 · Android SDK + NDK 26.1.10909125.

Linux desktop packages:

```bash
sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev pkg-config
```

Android: install SDK with cmdline-tools, then `sdkmanager "ndk;26.1.10909125" "platforms;android-34" "build-tools;34.0.0"` and accept licenses. Export before every Android command:

```bash
export PATH=/usr/bin:/bin:$PATH        # ensure Node 22, not another installed version
export ANDROID_HOME=~/android-sdk
export NDK_HOME=$ANDROID_HOME/ndk/26.1.10909125
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
```

Note: `PKG_CONFIG=/usr/bin/pkg-config` is required for cargo on hosts where another pkg-config shadows the system one.

## Verified commands

```bash
npm ci                      # install frontend deps
npm test                    # 13 vitest tests
npm run build               # tsc + vite production build

cd src-tauri
PKG_CONFIG=/usr/bin/pkg-config cargo test                        # default SQLite store + migrations
PKG_CONFIG=/usr/bin/pkg-config cargo test --features sled        # optional legacy sled store
PKG_CONFIG=/usr/bin/pkg-config cargo clippy -- -D warnings
cd ..

npx tauri build             # desktop bundles: deb / rpm / AppImage / pacman
```

## Android build (verified, self-regenerating)

```bash
npx tauri android init
npx tauri android build --apk --debug
# APK: src-tauri/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk
```

The Gradle wiring (`tauri.settings.gradle`, `app/tauri.build.gradle.kts`, `.tauri/tauri-api`) is **regenerated automatically** by the build script during `tauri android build` — do not hand-edit those files; they are gitignored on purpose. Release APKs additionally need a signing config (not included).

## Platform status

| Target | Status |
|---|---|
| Linux desktop | ✅ verified (bundles + runtime smoke test) |
| Android APK | ✅ build verified; device runtime not yet exercised |
| Windows / macOS | ⚠️ untested — `tauri build` targets `all` but never run there |
| iOS | ❌ icons exist, project not initialized |
| Web | ⚠️ `npm run build` emits a static bundle, but the backend is embedded Rust — `invoke()` has no browser backend. Web needs an API-layer abstraction first. |

## Rebranding (new app from this template)

```bash
git clone <this-repo> my-new-app && cd my-new-app
scripts/rebrand.sh my-new-app com.yourname.mynewapp --dry-run   # review plan
scripts/rebrand.sh my-new-app com.yourname.mynewapp             # apply + verify
```

The script rewrites all identity references (bundle id, crate/lib names, product name, Android package dirs, db namespace `myapps_db`, theme key `myapps-theme`, UI strings), validates every substitution count, refuses a dirty tree, and runs the full verification suite. Icons are not touched — supply your own via `npx tauri icon path/to/icon.png`. Agents must follow [`docs/AGENT-CONTRACT.md`](docs/AGENT-CONTRACT.md).

## Android release signing (optional, local)

- Each rebranded app generates its **own** keystore **outside the repository**, e.g. `keytool -genkey -v -keystore ~/myapps-release-keystore.jks -keyalg RSA -keysize 2048 -validity 10000 -alias upload`.
- Point `src-tauri/gen/android/keystore.properties` (gitignored) at it: `storeFile=<absolute path>`, `keyAlias=<alias>`, `password=<passphrase>` — the passphrase must never enter git, CI, logs, or chat.
- With the file present, release builds (`npx tauri android build --apk` / `--aab`) are signed automatically; debug builds are unaffected. Without it, release artifacts come out as `*-unsigned.apk`.
- **Always verify before distributing**: `java -jar <sdk>/build-tools/<v>/lib/apksigner.jar verify --print-certs <apk>`. An artifact that does not verify is not releasable.
- Back up the keystore and passphrase securely; losing them makes it impossible to ship an update under the same app identity.

## Known limitations

- Session tokens persist via OS-backed secure storage (desktop: keyring — Secret Service/Credential Manager/Keychain; Android: Keystore). On Linux without a Secret Service provider, apps start logged out (fail-safe, never plaintext).
- No CI-enforced platform builds beyond Linux; no release signing config.
- Storage note: SQLite (default) has a versioned migration mechanism; sled is an optional legacy backend and is unmaintained upstream.
