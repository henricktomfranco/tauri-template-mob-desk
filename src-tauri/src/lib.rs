use std::sync::Arc;
use tauri::State;

mod auth;
use auth::{AppState, AuthError, AuthStore, CurrentUserResponse, LoginResponse, RegisterResponse};

#[tauri::command]
async fn auth_register(
    state: State<'_, AppState>,
    username: String,
    password: String,
) -> Result<RegisterResponse, String> {
    let user = state
        .store
        .register(&username, &password)
        .map_err(|e| e.to_string())?;
    Ok(RegisterResponse { user })
}

#[tauri::command]
async fn auth_login(
    state: State<'_, AppState>,
    username: String,
    password: String,
) -> Result<LoginResponse, String> {
    let (user, session) = state.store.login(&username, &password).map_err(|e| e.to_string())?;
    Ok(LoginResponse { user, session })
}

#[tauri::command]
async fn auth_logout(state: State<'_, AppState>, token: String) -> Result<(), String> {
    state.store.logout(&token).map_err(|e| e.to_string())
}

#[tauri::command]
async fn auth_current_user(state: State<'_, AppState>, token: String) -> Result<CurrentUserResponse, String> {
    let user = state.store.current_user(&token).map_err(|e| e.to_string())?;
    Ok(CurrentUserResponse { user })
}

fn main() {
    tauri::Builder::default()
        .manage(AppState {
            store: Arc::new(
                auth::SledAuthStore::open("myapps_db").expect("failed to open auth store"),
            ),
        })
        .invoke_handler(tauri::generate_handler![
            auth_register,
            auth_login,
            auth_logout,
            auth_current_user
        ])
        .setup(|app| {
            if let Some(path) = app.path_resolver().app_data_dir() {
                let _ = std::fs::create_dir_all(&path);
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
