use std::sync::Arc;
use tauri::{Manager, State};

mod auth;
use auth::{ApiResponse, AppState, AuthError, Note};

fn require_token(state: &State<'_, AppState>) -> Result<String, ApiResponse> {
    state
        .current_token
        .lock()
        .expect("current_token poisoned")
        .clone()
        .ok_or_else(|| ApiResponse::err(AuthError::SessionNotFound))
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
    Ok(match require_token(&state) {
        Err(resp) => resp,
        Ok(token) => match state.store.current_user(&token) {
            Err(e) => ApiResponse::err(e),
            Ok(user) => match state.store.create_note(&user.id, &title, &content) {
                Ok(note) => ApiResponse { note: Some(note), ..ApiResponse::ok() },
                Err(e) => ApiResponse::err(e),
            },
        },
    })
}

#[tauri::command]
async fn note_list(state: State<'_, AppState>) -> Result<ApiResponse, String> {
    Ok(match require_token(&state) {
        Err(resp) => resp,
        Ok(token) => match state.store.current_user(&token) {
            Err(e) => ApiResponse::err(e),
            Ok(user) => match state.store.get_notes(&user.id) {
                Ok(notes) => ApiResponse { notes: Some(notes), ..ApiResponse::ok() },
                Err(e) => ApiResponse::err(e),
            },
        },
    })
}

#[tauri::command]
async fn note_update(state: State<'_, AppState>, id: String, title: String, content: String) -> Result<ApiResponse, String> {
    Ok(match state.store.update_note(&id, &title, &content) {
        Ok(()) => ApiResponse::ok(),
        Err(e) => ApiResponse::err(e),
    })
}

#[tauri::command]
async fn note_delete(state: State<'_, AppState>, id: String) -> Result<ApiResponse, String> {
    Ok(match state.store.delete_note(&id) {
        Ok(()) => ApiResponse::ok(),
        Err(e) => ApiResponse::err(e),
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
