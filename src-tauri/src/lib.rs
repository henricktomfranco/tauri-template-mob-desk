// Large `Err` payloads (ApiResponse / AuthError) are intentional: the command
// layer always returns envelopes, and this crate never sits on a hot error path.
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use tauri::{Manager, State};

mod auth;
mod secure_store;
use auth::{ApiResponse, AppState, AuthError, AuthStore, User};

fn require_token(state: &State<'_, AppState>) -> Result<String, ApiResponse> {
    state
        .current_token
        .lock()
        .expect("current_token poisoned")
        .clone()
        .ok_or_else(|| ApiResponse::err(AuthError::SessionNotFound))
}

/// Resolves the calling user exclusively from the server-side session token.
/// A missing or invalid token is rejected before any store access; client-supplied
/// user ids are never trusted for authorization.
fn authorized_user(store: &Arc<dyn AuthStore>, token: &Option<String>) -> Result<User, ApiResponse> {
    let token = token
        .as_ref()
        .ok_or_else(|| ApiResponse::err(AuthError::SessionNotFound))?;
    store.current_user(token).map_err(ApiResponse::err)
}

/// Attempts to restore a persisted session at startup. Fail-closed: any
/// secure-storage or validation failure leaves the app logged out. Stored
/// tokens that no longer validate are cleared when possible.
fn restore_session(state: &AppState) {
    let token = match state.secure.load() {
        Ok(Some(token)) => token,
        Ok(None) => return,
        Err(e) => {
            eprintln!("session restore skipped: {}", e);
            return;
        }
    };
    match state.store.current_user(&token) {
        Ok(_) => {
            *state.current_token.lock().expect("current_token poisoned") = Some(token);
        }
        Err(_) => {
            // Invalid or expired: clear the stored token (best-effort).
            if let Err(e) = state.secure.delete() {
                eprintln!("stored session cleanup failed: {}", e);
            }
        }
    }
}

/// Login with secure persistence. The in-memory session is set regardless of
/// persistence outcome; `persisted` tells the caller whether the token was
/// durably stored (never exposes the token itself).
fn login_with_persistence(state: &AppState, username: &str, password: &str) -> Result<ApiResponse, String> {
    Ok(match state.store.login(username, password) {
        Ok((user, session)) => {
            let persisted = match state.secure.save(&session.token) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("session persistence failed: {}", e);
                    false
                }
            };
            *state.current_token.lock().expect("current_token poisoned") = Some(session.token);
            ApiResponse { user: Some(user), persisted: Some(persisted), ..ApiResponse::ok() }
        }
        Err(e) => ApiResponse::err(e),
    })
}

/// Logout: invalidate the server-side session, clear the in-memory token, and
/// remove the stored token. Secure-storage cleanup failures are logged but do
/// not prevent logout (the session is already invalidated server-side and the
/// frontend clears its state from the response).
fn logout_and_clear(state: &AppState) -> Result<ApiResponse, String> {
    let token = state.current_token.lock().expect("current_token poisoned").clone();
    let Some(token) = token else {
        return Ok(ApiResponse::err(AuthError::SessionNotFound));
    };
    let result = state.store.logout(&token);
    *state.current_token.lock().expect("current_token poisoned") = None;
    if let Err(e) = state.secure.delete() {
        eprintln!("stored session cleanup failed: {}", e);
    }
    match result {
        Ok(()) => Ok(ApiResponse::ok()),
        Err(e) => Ok(ApiResponse::err(e)),
    }
}

#[tauri::command]
async fn auth_register(
    state: State<'_, AppState>,
    username: String,
    password: String,
) -> Result<ApiResponse, String> {
    Ok(match state.store.register(&username, &password) {
        Ok(user) => ApiResponse { user: Some(user), ..ApiResponse::ok() },
        Err(e) => ApiResponse::err(e),
    })
}

#[tauri::command]
async fn auth_login(state: State<'_, AppState>, username: String, password: String) -> Result<ApiResponse, String> {
    login_with_persistence(&state, &username, &password)
}

#[tauri::command]
async fn auth_logout(state: State<'_, AppState>) -> Result<ApiResponse, String> {
    logout_and_clear(&state)
}

#[tauri::command]
async fn auth_current_user(state: State<'_, AppState>) -> Result<ApiResponse, String> {
    Ok(match require_token(&state) {
        Err(resp) => resp,
        Ok(token) => match state.store.current_user(&token) {
            Ok(user) => ApiResponse { user: Some(user), ..ApiResponse::ok() },
            Err(e) => ApiResponse::err(e),
        },
    })
}

#[tauri::command]
async fn note_create(state: State<'_, AppState>, title: String, content: String) -> Result<ApiResponse, String> {
    Ok(match authorized_user(&state.store, &state.current_token.lock().expect("current_token poisoned")) {
        Err(resp) => resp,
        Ok(user) => match state.store.create_note(&user.id, &title, &content) {
            Ok(note) => ApiResponse { note: Some(note), ..ApiResponse::ok() },
            Err(e) => ApiResponse::err(e),
        },
    })
}

#[tauri::command]
async fn note_list(state: State<'_, AppState>) -> Result<ApiResponse, String> {
    Ok(match authorized_user(&state.store, &state.current_token.lock().expect("current_token poisoned")) {
        Err(resp) => resp,
        Ok(user) => match state.store.get_notes(&user.id) {
            Ok(notes) => ApiResponse { notes: Some(notes), ..ApiResponse::ok() },
            Err(e) => ApiResponse::err(e),
        },
    })
}

#[tauri::command]
async fn note_update(state: State<'_, AppState>, id: String, title: String, content: String) -> Result<ApiResponse, String> {
    Ok(match authorized_user(&state.store, &state.current_token.lock().expect("current_token poisoned")) {
        Err(resp) => resp,
        Ok(user) => match state.store.update_note(&user.id, &id, &title, &content) {
            Ok(()) => ApiResponse::ok(),
            Err(e) => ApiResponse::err(e),
        },
    })
}

#[tauri::command]
async fn note_delete(state: State<'_, AppState>, id: String) -> Result<ApiResponse, String> {
    Ok(match authorized_user(&state.store, &state.current_token.lock().expect("current_token poisoned")) {
        Err(resp) => resp,
        Ok(user) => match state.store.delete_note(&user.id, &id) {
            Ok(()) => ApiResponse::ok(),
            Err(e) => ApiResponse::err(e),
        },
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            auth_register,
            auth_login,
            auth_logout,
            auth_current_user,
            note_create,
            note_list,
            note_update,
            note_delete
        ])
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .expect("failed to resolve app data dir");
            std::fs::create_dir_all(&data_dir).expect("failed to create app data dir");
            // Backend selection: `sled` feature overrides the default SQLite
            // store. Exactly one backend is active per build.
            #[cfg(feature = "sled")]
            let store: Arc<dyn auth::AuthStore> = Arc::new(
                auth::SledAuthStore::open(data_dir.join("myapps_db"))
                    .expect("failed to open auth store"),
            );
            #[cfg(not(feature = "sled"))]
            let store: Arc<dyn auth::AuthStore> = Arc::new(
                auth::SqliteAuthStore::open(data_dir.join("myapps.db"))
                    .expect("failed to open auth store"),
            );
            let state = AppState {
                store,
                current_token: std::sync::Mutex::new(None),
                secure: Arc::new(secure_store::KeyringSecureStore::new(
                    app.config().identifier.clone(),
                )),
            };
            // Restore a persisted session (fail-closed) before any command runs.
            restore_session(&state);
            app.manage(state);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth::SqliteAuthStore;
    use secure_store::{MockSecureStore, SecureStore};

    fn test_store() -> Arc<dyn AuthStore> {
        let dir = std::env::temp_dir().join(format!("myapps_lib_test_{}", uuid::Uuid::new_v4()));
        Arc::new(
            SqliteAuthStore::open(dir.join("test.db")).expect("open temp store"),
        )
    }

    fn test_app_state(fail_load: bool, fail_save: bool, fail_delete: bool) -> (AppState, Arc<MockSecureStore>) {
        let mock = Arc::new(MockSecureStore::new());
        mock.fail_load.store(fail_load, std::sync::atomic::Ordering::SeqCst);
        mock.fail_save.store(fail_save, std::sync::atomic::Ordering::SeqCst);
        mock.fail_delete.store(fail_delete, std::sync::atomic::Ordering::SeqCst);
        let state = AppState {
            store: test_store(),
            current_token: std::sync::Mutex::new(None),
            secure: mock.clone(),
        };
        (state, mock)
    }

    // ---- restore (startup) ----

    #[test]
    fn restore_valid_token_sets_session() {
        let (state, mock) = test_app_state(false, false, false);
        let user = state.store.register("alice", "password123").unwrap();
        let (_, session) = state.store.login("alice", "password123").unwrap();
        mock.save(&session.token).unwrap();
        restore_session(&state);
        assert_eq!(
            state.current_token.lock().unwrap().as_deref(),
            Some(session.token.as_str())
        );
        // The restored user is resolvable through the normal current_user path.
        let resolved = authorized_user(&state.store, &state.current_token.lock().unwrap()).unwrap();
        assert_eq!(resolved.id, user.id);
    }

    #[test]
    fn restore_missing_token_starts_logged_out() {
        let (state, _mock) = test_app_state(false, false, false);
        restore_session(&state);
        assert!(state.current_token.lock().unwrap().is_none());
    }

    #[test]
    fn restore_invalid_token_starts_logged_out_and_clears() {
        let (state, mock) = test_app_state(false, false, false);
        mock.save("bogus-token").unwrap();
        restore_session(&state);
        assert!(state.current_token.lock().unwrap().is_none());
        assert_eq!(mock.len(), 0, "invalid stored token must be cleared");
    }

    #[test]
    fn restore_expired_token_starts_logged_out_and_clears() {
        let mock = Arc::new(MockSecureStore::new());
        let sqlite = Arc::new(SqliteAuthStore::open(
            std::env::temp_dir()
                .join(format!("myapps_lib_test_{}", uuid::Uuid::new_v4()))
                .join("test.db"),
        ).unwrap());
        sqlite.register("alice", "password123").unwrap();
        let (_, session) = sqlite.login("alice", "password123").unwrap();
        sqlite.expire_session_for_test(&session.token);

        // current_user detects expiry, reports SessionExpired and self-cleans
        // the expired session from the store.
        assert!(matches!(
            sqlite.current_user(&session.token),
            Err(AuthError::SessionExpired)
        ));

        // A stored token for an expired (now-consumed) session fails the
        // restore path: logged out, stored token cleared.
        let state = AppState {
            store: sqlite.clone(),
            current_token: std::sync::Mutex::new(None),
            secure: mock.clone(),
        };
        mock.save(&session.token).unwrap();
        restore_session(&state);
        assert!(state.current_token.lock().unwrap().is_none());
        assert_eq!(mock.len(), 0, "stored token for expired session must be cleared");
    }

    #[test]
    fn restore_storage_error_fails_closed() {
        let (state, _mock) = test_app_state(true, false, false);
        restore_session(&state);
        assert!(
            state.current_token.lock().unwrap().is_none(),
            "a storage failure must never produce a restored session"
        );
    }

    // ---- login persistence ----

    #[test]
    fn login_persists_token_to_secure_store() {
        let (state, mock) = test_app_state(false, false, false);
        state.store.register("alice", "password123").unwrap();
        let resp = login_with_persistence(&state, "alice", "password123").unwrap();
        assert!(resp.ok);
        assert_eq!(resp.persisted, Some(true));
        let token = state.current_token.lock().unwrap().clone().unwrap();
        assert!(mock.contains(&token));
    }

    #[test]
    fn login_persistence_failure_reports_not_persisted_but_session_works() {
        let (state, mock) = test_app_state(false, true, false);
        state.store.register("alice", "password123").unwrap();
        let resp = login_with_persistence(&state, "alice", "password123").unwrap();
        assert!(resp.ok, "login must still succeed for this launch");
        assert_eq!(
            resp.persisted, Some(false),
            "persistence failure must be reported, not hidden"
        );
        assert!(state.current_token.lock().unwrap().is_some());
        assert_eq!(mock.len(), 0);
    }

    // ---- logout ----

    #[test]
    fn logout_clears_memory_and_stored_token() {
        let (state, mock) = test_app_state(false, false, false);
        state.store.register("alice", "password123").unwrap();
        login_with_persistence(&state, "alice", "password123").unwrap();
        let resp = logout_and_clear(&state).unwrap();
        assert!(resp.ok);
        assert!(state.current_token.lock().unwrap().is_none());
        assert_eq!(mock.len(), 0, "stored token must be removed on logout");
    }

    #[test]
    fn logout_cleanup_failure_still_logs_out() {
        let (state, _mock) = test_app_state(false, false, true);
        state.store.register("alice", "password123").unwrap();
        login_with_persistence(&state, "alice", "password123").unwrap();
        let resp = logout_and_clear(&state).unwrap();
        assert!(resp.ok, "logout succeeds even if secure cleanup failed");
        assert!(
            state.current_token.lock().unwrap().is_none(),
            "memory token must be cleared regardless of cleanup failure"
        );
    }

    // ---- command-layer session resolution (existing coverage) ----

    #[test]
    fn unauthenticated_note_access_is_rejected() {
        let store = test_store();
        let resp = authorized_user(&store, &None).unwrap_err();
        assert!(!resp.ok);
        assert_eq!(resp.error.as_deref(), Some("session not found"));
    }

    #[test]
    fn invalid_session_token_is_rejected() {
        let store = test_store();
        let resp = authorized_user(&store, &Some("bogus-token".to_string())).unwrap_err();
        assert!(!resp.ok);
        assert_eq!(resp.error.as_deref(), Some("session not found"));
    }

    #[test]
    fn valid_session_resolves_owner() {
        let store = test_store();
        let user = store.register("alice", "password123").unwrap();
        let (_, session) = store.login("alice", "password123").unwrap();
        let resolved = authorized_user(&store, &Some(session.token)).unwrap();
        assert_eq!(resolved.id, user.id);
        assert_eq!(resolved.username, "alice");
    }
}
