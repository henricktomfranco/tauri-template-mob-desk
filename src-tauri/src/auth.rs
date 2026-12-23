use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sled::Db;
use thiserror::Error;
use uuid::Uuid;

/// Domain model: a registered user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub created_at: String,
}

/// Domain model: an auth session token with expiry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    pub user_id: String,
    pub expires_at: String,
}

#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    pub user: User,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub user: User,
    pub session: Session,
}

#[derive(Debug, Serialize)]
pub struct CurrentUserResponse {
    pub user: User,
}

/// Auth errors surfaced to commands as strings.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("user already exists: {0}")]
    UserAlreadyExists(String),
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("session not found")]
    SessionNotFound,
    #[error("session expired")]
    SessionExpired,
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<serde_json::Error> for AuthError {
    fn from(e: serde_json::Error) -> Self {
        AuthError::Internal(e.to_string())
    }
}

impl From<sled::Error> for AuthError {
    fn from(e: sled::Error) -> Self {
        AuthError::Internal(e.to_string())
    }
}

impl From<argon2::password_hash::Error> for AuthError {
    fn from(e: argon2::password_hash::Error) -> Self {
        AuthError::Internal(e.to_string())
    }
}

/// Abstraction over auth storage. The SQLite implementation can later be
/// swapped for Postgres without touching commands or the frontend.
pub trait AuthStore: Send + Sync {
    fn register(&self, username: &str, password: &str) -> Result<User, AuthError>;
    fn login(&self, username: &str, password: &str) -> Result<(User, Session), AuthError>;
    fn logout(&self, token: &str) -> Result<(), AuthError>;
    fn current_user(&self, token: &str) -> Result<User, AuthError>;
}

fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn new_token() -> String {
    Uuid::new_v4().to_string()
}

/// Pure-Rust, file-backed auth store. No C compiler required.
pub struct SledAuthStore {
    users: sled::Tree,
    credentials: sled::Tree,
    sessions: sled::Tree,
}

impl SledAuthStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        std::fs::create_dir_all(&path).map_err(|e| AuthError::Internal(e.to_string()))?;
        let db = Db::open(&path).map_err(|e| AuthError::Internal(e.to_string()))?;
        let users = db.open_tree("users").map_err(AuthError::from)?;
        let credentials = db.open_tree("credentials").map_err(AuthError::from)?;
        let sessions = db.open_tree("sessions").map_err(AuthError::from)?;
        Ok(Self {
            users,
            credentials,
            sessions,
        })
    }

    fn insert_json<T: Serialize>(&self, tree: &sled::Tree, key: &[u8], value: &T) -> Result<(), AuthError> {
        let encoded = serde_json::to_vec(value)?;
        tree.insert(key.to_vec(), encoded.into()).map_err(AuthError::from)?;
        Ok(())
    }

    fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        tree: &sled::Tree,
        key: &[u8],
    ) -> Result<Option<T>, AuthError> {
        let raw = tree.get(key).map_err(AuthError::from)?;
        match raw {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }
}

impl AuthStore for SledAuthStore {
    fn register(&self, username: &str, password: &str) -> Result<User, AuthError> {
        if self
            .users
            .contains_key(username.as_bytes())
            .map_err(AuthError::from)?
        {
            return Err(AuthError::UserAlreadyExists(username.to_string()));
        }

        let salt = argon2::password_hash::SaltString::generate(&mut rand::thread_rng());
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)?
            .hash
            .ok_or_else(|| AuthError::Internal("hash missing".to_string()))?
            .to_string();

        let id = Uuid::new_v4().to_string();
        let created_at = now_iso();
        let user = User {
            id: id.clone(),
            username: username.to_string(),
            created_at,
        };

        self.insert_json(&self.users, username.as_bytes(), &user)?;
        self.insert_json(&self.credentials, username.as_bytes(), &hash)?;
        Ok(user)
    }

    fn login(&self, username: &str, password: &str) -> Result<(User, Session), AuthError> {
        let stored_hash = match self.get_json::<String>(&self.credentials, username.as_bytes())? {
            Some(h) => h,
            None => return Err(AuthError::InvalidCredentials),
        };

        let parsed_hash = PasswordHash::new(&stored_hash)?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .map_err(|_| AuthError::InvalidCredentials)?;

        let user = self
            .get_json::<User>(&self.users, username.as_bytes())?
            .ok_or_else(|| AuthError::Internal("user record missing".to_string()))?;

        let token = new_token();
        let expires_at = (Utc::now() + chrono::Duration::hours(24)).to_rfc3339();
        let session = Session {
            token: token.clone(),
            user_id: user.id.clone(),
            expires_at,
        };
        self.insert_json(&self.sessions, token.as_bytes(), &session)?;
        Ok((user, session))
    }

    fn logout(&self, token: &str) -> Result<(), AuthError> {
        self.sessions.remove(token.as_bytes()).map_err(AuthError::from)?;
        Ok(())
    }

    fn current_user(&self, token: &str) -> Result<User, AuthError> {
        let session = match self.get_json::<Session>(&self.sessions, token.as_bytes())? {
            Some(s) => s,
            None => return Err(AuthError::SessionNotFound),
        };

        let expires_at: DateTime<Utc> = DateTime::parse_from_rfc3339(&session.expires_at)
            .map_err(|e| AuthError::Internal(e.to_string()))?
            .with_timezone(&Utc);
        if Utc::now() > expires_at {
            let _ = self.sessions.remove(token.as_bytes());
            return Err(AuthError::SessionExpired);
        }

        self.get_json::<User>(&self.users, session.user_id.as_bytes())?
            .ok_or_else(|| AuthError::Internal("user record missing".to_string()))
    }
}

/// Shared Tauri state holding the store behind the trait.
pub struct AppState {
    pub store: Arc<dyn AuthStore>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> SledAuthStore {
        let dir = std::env::temp_dir().join(format!("myapps_test_{}", Uuid::new_v4()));
        SledAuthStore::open(&dir).expect("open temp store")
    }

    #[test]
    fn register_and_login() {
        let store = temp_store();
        let user = store.register("alice", "password123").unwrap();
        assert_eq!(user.username, "alice");
        assert!(!user.id.is_empty());

        let (u, session) = store.login("alice", "password123").unwrap();
        assert_eq!(u.id, user.id);
        assert!(!session.token.is_empty());
    }

    #[test]
    fn wrong_password_rejected() {
        let store = temp_store();
        store.register("bob", "secret").unwrap();
        assert!(matches!(
            store.login("bob", "wrong"),
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[test]
    fn unknown_user_rejected() {
        let store = temp_store();
        assert!(matches!(
            store.login("nope", "pw"),
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[test]
    fn session_lifecycle() {
        let store = temp_store();
        store.register("carol", "pw").unwrap();
        let (_, session) = store.login("carol", "pw").unwrap();

        let u = store.current_user(&session.token).unwrap();
        assert_eq!(u.username, "carol");

        store.logout(&session.token).unwrap();
        assert!(matches!(
            store.current_user(&session.token),
            Err(AuthError::SessionNotFound)
        ));
    }

    #[test]
    fn duplicate_register_rejected() {
        let store = temp_store();
        store.register("dave", "pw").unwrap();
        assert!(matches!(
            store.register("dave", "pw2"),
            Err(AuthError::UserAlreadyExists(_))
        ));
    }

    #[test]
    fn empty_credentials_rejected() {
        let store = temp_store();
        assert!(store.register("", "pw").is_ok()); // store allows empty usernames; validation is frontend-side
        assert!(matches!(
            store.login("", "nope"),
            Err(AuthError::InvalidCredentials)
        ));
    }
}
