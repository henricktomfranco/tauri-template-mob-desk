// Large `Err` payloads (ApiResponse / AuthError) are intentional: the command
// layer always returns envelopes, and this crate never sits on a hot error path.
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use tauri::{Manager, State};

mod auth;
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
    Ok(match state.store.login(&username, &password) {
        Ok((user, session)) => {
            *state.current_token.lock().expect("current_token poisoned") = Some(session.token);
            ApiResponse { user: Some(user), ..ApiResponse::ok() }
        }
        Err(e) => ApiResponse::err(e),
    })
}

#[tauri::command]
async fn auth_logout(state: State<'_, AppState>) -> Result<ApiResponse, String> {
    Ok(match require_token(&state) {
        Err(resp) => resp,
        Ok(token) => {
            let result = state.store.logout(&token);
            *state.current_token.lock().expect("current_token poisoned") = None;
            match result {
                Ok(()) => ApiResponse::ok(),
                Err(e) => ApiResponse::err(e),
            }
        }
    })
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
            app.manage(AppState {
                store: Arc::new(
                    auth::SledAuthStore::open(data_dir.join("myapps_db"))
                        .expect("failed to open auth store"),
                ),
                current_token: std::sync::Mutex::new(None),
            });
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth::SledAuthStore;

    fn test_store() -> Arc<dyn AuthStore> {
        let dir = std::env::temp_dir().join(format!("myapps_lib_test_{}", uuid::Uuid::new_v4()));
        Arc::new(SledAuthStore::open(dir).expect("open temp store"))
    }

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
