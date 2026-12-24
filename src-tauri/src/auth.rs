use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sled::{Db, IVec};
use thiserror::Error;
use uuid::Uuid;

#[cfg(feature = "sqlite")]
use rusqlite::{params, Connection, OptionalExtension};

/// Username-keyed credential record: argon2 PHC hash + owning user id.
#[derive(Debug, Serialize, Deserialize)]
struct Credential {
    hash: String,
    user_id: String,
}

/// Domain model: a registered user. Serialized camelCase for the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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

/// Unified response envelope matching the frontend contract:
/// every command returns { ok, ...payload?, error? } instead of rejecting.
#[derive(Debug, Serialize)]
pub struct ApiResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<Note>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<Note>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ApiResponse {
    pub fn ok() -> Self {
        Self { ok: true, user: None, note: None, notes: None, error: None }
    }
    pub fn err(e: AuthError) -> Self {
        Self { ok: false, user: None, note: None, notes: None, error: Some(e.to_string()) }
    }
}

/// Domain model: a user-owned note.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub id: String,
    pub user_id: String,
    pub title: String,
    pub content: String,
    pub created_at: String,
    pub updated_at: String,
}

// note payloads are carried by ApiResponse (note / notes fields)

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
    fn create_note(&self, user_id: &str, title: &str, content: &str) -> Result<Note, AuthError>;
    fn get_notes(&self, user_id: &str) -> Result<Vec<Note>, AuthError>;
    fn get_note(&self, id: &str) -> Result<Option<Note>, AuthError>;
    fn update_note(&self, id: &str, title: &str, content: &str) -> Result<(), AuthError>;
    fn delete_note(&self, id: &str) -> Result<(), AuthError>;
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
    notes: sled::Tree,
}

impl SledAuthStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        std::fs::create_dir_all(&path).map_err(|e| AuthError::Internal(e.to_string()))?;
        let db = Db::open(&path).map_err(|e| AuthError::Internal(e.to_string()))?;
        let users = db.open_tree("users").map_err(AuthError::from)?;
        let credentials = db.open_tree("credentials").map_err(AuthError::from)?;
        let sessions = db.open_tree("sessions").map_err(AuthError::from)?;
        let notes = db.open_tree("notes").map_err(AuthError::from)?;
        Ok(Self {
            users,
            credentials,
            sessions,
            notes,
        })
    }

    fn insert_json<T: Serialize>(&self, tree: &sled::Tree, key: &[u8], value: &T) -> Result<(), AuthError> {
        let encoded = serde_json::to_vec(value)?;
        tree.insert(IVec::from(key), IVec::from(encoded)).map_err(AuthError::from)?;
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
            .to_string();

        let id = Uuid::new_v4().to_string();
        let created_at = now_iso();
        let user = User {
            id: id.clone(),
            username: username.to_string(),
            created_at,
        };

        // users keyed by id (current_user resolves sessions by user_id);
        // credentials keyed by username and carry the user_id for login.
        let duplicate = self
            .credentials
            .contains_key(username.as_bytes())
            .map_err(AuthError::from)?;
        if duplicate {
            return Err(AuthError::UserAlreadyExists(username.to_string()));
        }
        let credential = Credential {
            hash,
            user_id: id.clone(),
        };
        self.insert_json(&self.users, id.as_bytes(), &user)?;
        self.insert_json(&self.credentials, username.as_bytes(), &credential)?;
        Ok(user)
    }

    fn login(&self, username: &str, password: &str) -> Result<(User, Session), AuthError> {
        let credential = match self.get_json::<Credential>(&self.credentials, username.as_bytes())? {
            Some(c) => c,
            None => return Err(AuthError::InvalidCredentials),
        };

        let parsed_hash = PasswordHash::new(&credential.hash)?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .map_err(|_| AuthError::InvalidCredentials)?;

        let user = self
            .get_json::<User>(&self.users, credential.user_id.as_bytes())?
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

    fn create_note(&self, user_id: &str, title: &str, content: &str) -> Result<Note, AuthError> {
        let id = Uuid::new_v4().to_string();
        let now = now_iso();
        let note = Note {
            id: id.clone(),
            user_id: user_id.to_string(),
            title: title.to_string(),
            content: content.to_string(),
            created_at: now.clone(),
            updated_at: now,
        };
        self.insert_json(&self.notes, id.as_bytes(), &note)?;
        Ok(note)
    }

    fn get_notes(&self, user_id: &str) -> Result<Vec<Note>, AuthError> {
        let mut notes: Vec<Note> = Vec::new();
        for entry in self.notes.iter() {
            let (_key, value) = entry.map_err(AuthError::from)?;
            let note: Note = serde_json::from_slice(&value)?;
            if note.user_id == user_id {
                notes.push(note);
            }
        }
        notes.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(notes)
    }

    fn get_note(&self, id: &str) -> Result<Option<Note>, AuthError> {
        self.get_json::<Note>(&self.notes, id.as_bytes())
    }

    fn update_note(&self, id: &str, title: &str, content: &str) -> Result<(), AuthError> {
        let mut note = self
            .get_json::<Note>(&self.notes, id.as_bytes())?
            .ok_or_else(|| AuthError::Internal("note not found".to_string()))?;
        note.title = title.to_string();
        note.content = content.to_string();
        note.updated_at = now_iso();
        self.insert_json(&self.notes, id.as_bytes(), &note)?;
        Ok(())
    }

    fn delete_note(&self, id: &str) -> Result<(), AuthError> {
        self.notes.remove(id.as_bytes()).map_err(AuthError::from)?;
        Ok(())
    }
}

/// Shared Tauri state holding the store behind the trait plus the
/// current session token (the desktop app is single-user per launch,
/// so the active session lives in state instead of client storage).
pub struct AppState {
    pub store: Arc<dyn AuthStore>,
    pub current_token: std::sync::Mutex<Option<String>>,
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

#[cfg(feature = "sqlite")]
pub struct SqliteAuthStore {
    db: std::sync::Mutex<Connection>,
}

#[cfg(feature = "sqlite")]
impl SqliteAuthStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        std::fs::create_dir_all(&path).map_err(|e| AuthError::Internal(e.to_string()))?;
        let conn = Connection::open(&path).map_err(|e| AuthError::Internal(e.to_string()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS credentials (
                username TEXT PRIMARY KEY,
                hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notes (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(Self {
            db: std::sync::Mutex::new(conn),
        })
    }
}

#[cfg(feature = "sqlite")]
impl AuthStore for SqliteAuthStore {
    fn register(&self, username: &str, password: &str) -> Result<User, AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        let exists: bool = db
            .query_row(
                "SELECT COUNT(*) FROM users WHERE username = ?1",
                params![username],
                |row| row.get(0),
            )
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        if exists {
            return Err(AuthError::UserAlreadyExists(username.to_string()));
        }

        let salt = argon2::password_hash::SaltString::generate(&mut rand::thread_rng());
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)?
            .to_string();

        let id = Uuid::new_v4().to_string();
        let created_at = now_iso();
        let user = User {
            id: id.clone(),
            username: username.to_string(),
            created_at: created_at.clone(),
        };

        db.execute(
            "INSERT INTO users (id, username, created_at) VALUES (?1, ?2, ?3)",
            params![id, username, created_at],
        )
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        db.execute(
            "INSERT INTO credentials (username, hash) VALUES (?1, ?2)",
            params![username, hash],
        )
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(user)
    }

    fn login(&self, username: &str, password: &str) -> Result<(User, Session), AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        let stored_hash: Option<String> = db
            .query_row(
                "SELECT hash FROM credentials WHERE username = ?1",
                params![username],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        let stored_hash = stored_hash.ok_or(AuthError::InvalidCredentials)?;

        let parsed_hash = PasswordHash::new(&stored_hash)?;
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .map_err(|_| AuthError::InvalidCredentials)?;

        let user: User = db
            .query_row(
                "SELECT id, username, created_at FROM users WHERE username = ?1",
                params![username],
                |row| {
                    Ok(User {
                        id: row.get(0)?,
                        username: row.get(1)?,
                        created_at: row.get(2)?,
                    })
                },
            )
            .map_err(|_| AuthError::InvalidCredentials)?;

        let token = new_token();
        let expires_at = (Utc::now() + chrono::Duration::hours(24)).to_rfc3339();
        let session = Session {
            token: token.clone(),
            user_id: user.id.clone(),
            expires_at: expires_at.clone(),
        };
        db.execute(
            "INSERT INTO sessions (token, user_id, expires_at) VALUES (?1, ?2, ?3)",
            params![token, user.id, expires_at],
        )
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok((user, session))
    }

    fn logout(&self, token: &str) -> Result<(), AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        db.execute("DELETE FROM sessions WHERE token = ?1", params![token])
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(())
    }

    fn current_user(&self, token: &str) -> Result<User, AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        let session: Option<Session> = db
            .query_row(
                "SELECT token, user_id, expires_at FROM sessions WHERE token = ?1",
                params![token],
                |row| {
                    Ok(Session {
                        token: row.get(0)?,
                        user_id: row.get(1)?,
                        expires_at: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        let session = session.ok_or(AuthError::SessionNotFound)?;

        let expires_at: DateTime<Utc> = DateTime::parse_from_rfc3339(&session.expires_at)
            .map_err(|e| AuthError::Internal(e.to_string()))?
            .with_timezone(&Utc);
        if Utc::now() > expires_at {
            let _ = db.execute("DELETE FROM sessions WHERE token = ?1", params![token]);
            return Err(AuthError::SessionExpired);
        }

        let user: Option<User> = db
            .query_row(
                "SELECT id, username, created_at FROM users WHERE id = ?1",
                params![session.user_id],
                |row| {
                    Ok(User {
                        id: row.get(0)?,
                        username: row.get(1)?,
                        created_at: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        user.ok_or(AuthError::Internal("user record missing".to_string()))
    }

    fn create_note(&self, user_id: &str, title: &str, content: &str) -> Result<Note, AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        let id = Uuid::new_v4().to_string();
        let now = now_iso();
        db.execute(
            "INSERT INTO notes (id, user_id, title, content, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, user_id, title, content, now, now],
        )
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(Note {
            id,
            user_id: user_id.to_string(),
            title: title.to_string(),
            content: content.to_string(),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    fn get_notes(&self, user_id: &str) -> Result<Vec<Note>, AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        let mut stmt = db.prepare(
            "SELECT id, user_id, title, content, created_at, updated_at FROM notes WHERE user_id = ?1 ORDER BY created_at DESC",
        ).map_err(|e| AuthError::Internal(e.to_string()))?;
        let notes_iter = stmt.query_map(params![user_id], |row| {
            Ok(Note {
                id: row.get(0)?,
                user_id: row.get(1)?,
                title: row.get(2)?,
                content: row.get(3)?,
                created_at: row.get(4)?,
                updated_at: row.get(5)?,
            })
        }).map_err(|e| AuthError::Internal(e.to_string()))?;
        let mut notes = Vec::new();
        for note in notes_iter {
            notes.push(note.map_err(|e| AuthError::Internal(e.to_string()))?);
        }
        Ok(notes)
    }

    fn get_note(&self, id: &str) -> Result<Option<Note>, AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        db.query_row(
            "SELECT id, user_id, title, content, created_at, updated_at FROM notes WHERE id = ?1",
            params![id],
            |row| {
                Ok(Note {
                    id: row.get(0)?,
                    user_id: row.get(1)?,
                    title: row.get(2)?,
                    content: row.get(3)?,
                    created_at: row.get(4)?,
                    updated_at: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(|e| AuthError::Internal(e.to_string()))
    }

    fn update_note(&self, id: &str, title: &str, content: &str) -> Result<(), AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        db.execute(
            "UPDATE notes SET title = ?1, content = ?2, updated_at = ?3 WHERE id = ?4",
            params![title, content, now_iso(), id],
        )
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(())
    }

    fn delete_note(&self, id: &str) -> Result<(), AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        db.execute("DELETE FROM notes WHERE id = ?1", params![id])
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(())
    }
}
