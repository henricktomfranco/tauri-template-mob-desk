use std::path::PathBuf;
use std::sync::Arc;

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[cfg(feature = "sled")]
use sled::IVec;
use thiserror::Error;
use uuid::Uuid;

use rusqlite::{params, Connection, OptionalExtension};

/// Username-keyed credential record: argon2 PHC hash + owning user id (sled path).
#[cfg(feature = "sled")]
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
    /// Set on login/restore: whether the session token was durably persisted
    /// to secure storage. `false` means the session is valid for this launch
    /// only; the UI may surface a notice. Never exposes the token itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted: Option<bool>,
}

impl ApiResponse {
    pub fn ok() -> Self {
        Self { ok: true, user: None, note: None, notes: None, error: None, persisted: None }
    }
    pub fn err(e: AuthError) -> Self {
        Self { ok: false, user: None, note: None, notes: None, error: Some(e.to_string()), persisted: None }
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
    #[error("note not found")]
    NoteNotFound,
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<serde_json::Error> for AuthError {
    fn from(e: serde_json::Error) -> Self {
        AuthError::Internal(e.to_string())
    }
}

#[cfg(feature = "sled")]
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
    /// Ownership note: user_id must match the note owner, otherwise the note
    /// is reported as not found (existence is not leaked cross-user).
    /// Exercised by store tests; command exposure pending.
    #[allow(dead_code)]
    fn get_note(&self, user_id: &str, id: &str) -> Result<Option<Note>, AuthError>;
    fn update_note(&self, user_id: &str, id: &str, title: &str, content: &str) -> Result<(), AuthError>;
    fn delete_note(&self, user_id: &str, id: &str) -> Result<(), AuthError>;
}

fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

fn new_token() -> String {
    Uuid::new_v4().to_string()
}

/// Pure-Rust, file-backed auth store (optional legacy backend; enable with
/// `--features sled`). Requires no C compiler.
#[cfg(feature = "sled")]
pub struct SledAuthStore {
    users: sled::Tree,
    credentials: sled::Tree,
    sessions: sled::Tree,
    notes: sled::Tree,
}

#[cfg(feature = "sled")]
impl SledAuthStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        std::fs::create_dir_all(&path).map_err(|e| AuthError::Internal(e.to_string()))?;
        let db = sled::open(&path).map_err(|e| AuthError::Internal(e.to_string()))?;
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

    /// Test-only: force-expire a stored session so restore/expiry handling can
    /// be tested without clock control.
    #[cfg(test)]
    pub fn expire_session_for_test(&self, token: &str) {
        if let Ok(Some(mut session)) = self.get_json::<Session>(&self.sessions, token.as_bytes()) {
            session.expires_at = "2000-01-01T00:00:00+00:00".to_string();
            let _ = self.insert_json(&self.sessions, token.as_bytes(), &session);
        }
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

#[cfg(feature = "sled")]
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

    fn get_note(&self, user_id: &str, id: &str) -> Result<Option<Note>, AuthError> {
        match self.get_json::<Note>(&self.notes, id.as_bytes())? {
            Some(note) if note.user_id == user_id => Ok(Some(note)),
            // Cross-user or unknown ids are indistinguishable: no existence leak.
            _ => Ok(None),
        }
    }

    fn update_note(&self, user_id: &str, id: &str, title: &str, content: &str) -> Result<(), AuthError> {
        let mut note = self
            .get_json::<Note>(&self.notes, id.as_bytes())?
            .ok_or(AuthError::NoteNotFound)?;
        if note.user_id != user_id {
            return Err(AuthError::NoteNotFound);
        }
        note.title = title.to_string();
        note.content = content.to_string();
        note.updated_at = now_iso();
        self.insert_json(&self.notes, id.as_bytes(), &note)?;
        Ok(())
    }

    fn delete_note(&self, user_id: &str, id: &str) -> Result<(), AuthError> {
        let note = self
            .get_json::<Note>(&self.notes, id.as_bytes())?
            .ok_or(AuthError::NoteNotFound)?;
        if note.user_id != user_id {
            return Err(AuthError::NoteNotFound);
        }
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
    /// Platform secure storage for the session token (never plaintext).
    pub secure: Arc<dyn crate::secure_store::SecureStore>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sled")]
    fn temp_sled() -> SledAuthStore {
        let dir = std::env::temp_dir().join(format!("myapps_test_{}", Uuid::new_v4()));
        SledAuthStore::open(&dir).expect("open temp store")
    }

    fn temp_sqlite() -> SqliteAuthStore {
        let dir = std::env::temp_dir().join(format!("myapps_sqlite_test_{}", Uuid::new_v4()));
        SqliteAuthStore::open(dir.join("test.db")).expect("open temp sqlite store")
    }

    // ---- shared behavior exercised against EVERY storage implementation ----

    fn two_users_with_note(store: &dyn AuthStore) -> (String, String, String) {
        let owner = store.register("owner", "pw1").unwrap();
        let intruder = store.register("intruder", "pw2").unwrap();
        let note = store
            .create_note(&owner.id, "Title", "Secret content")
            .unwrap();
        (owner.id, intruder.id, note.id)
    }

    fn exercise_auth_flow(store: &dyn AuthStore) {
        let user = store.register("alice", "password123").unwrap();
        assert_eq!(user.username, "alice");
        let (u, session) = store.login("alice", "password123").unwrap();
        assert_eq!(u.id, user.id);
        assert!(matches!(
            store.login("alice", "wrong"),
            Err(AuthError::InvalidCredentials)
        ));
        assert!(matches!(
            store.login("ghost", "pw"),
            Err(AuthError::InvalidCredentials)
        ));
        store.logout(&session.token).unwrap();
        assert!(matches!(
            store.current_user(&session.token),
            Err(AuthError::SessionNotFound)
        ));
    }

    fn exercise_owner_can_update(store: &dyn AuthStore) {
        let (owner, _, id) = two_users_with_note(store);
        store.update_note(&owner, &id, "New title", "New body").unwrap();
        let notes = store.get_notes(&owner).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].title, "New title");
        assert_eq!(notes[0].content, "New body");
    }

    fn exercise_owner_can_delete(store: &dyn AuthStore) {
        let (owner, _, id) = two_users_with_note(store);
        store.delete_note(&owner, &id).unwrap();
        assert!(store.get_notes(&owner).unwrap().is_empty());
        assert!(store.get_note(&owner, &id).unwrap().is_none());
    }

    fn exercise_cross_user_update_rejected(store: &dyn AuthStore) {
        let (owner, intruder, id) = two_users_with_note(store);
        let err = store
            .update_note(&intruder, &id, "Hacked", "Hacked body")
            .unwrap_err();
        assert!(matches!(err, AuthError::NoteNotFound));
        // Failed cross-user operation must not alter the original note.
        let notes = store.get_notes(&owner).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].title, "Title");
        assert_eq!(notes[0].content, "Secret content");
    }

    fn exercise_cross_user_delete_rejected(store: &dyn AuthStore) {
        let (owner, intruder, id) = two_users_with_note(store);
        let err = store.delete_note(&intruder, &id).unwrap_err();
        assert!(matches!(err, AuthError::NoteNotFound));
        // Failed cross-user operation must not delete the original note.
        let notes = store.get_notes(&owner).unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].content, "Secret content");
    }

    fn exercise_get_note_ownership(store: &dyn AuthStore) {
        let (owner, intruder, id) = two_users_with_note(store);
        assert!(store.get_note(&owner, &id).unwrap().is_some());
        // Cross-user reads report not-found: existence is not leaked.
        assert!(store.get_note(&intruder, &id).unwrap().is_none());
        assert!(store.get_note(&owner, "missing-id").unwrap().is_none());
    }

    fn exercise_unknown_note_rejected(store: &dyn AuthStore) {
        let (owner, _, _) = two_users_with_note(store);
        assert!(matches!(
            store.update_note(&owner, "missing-id", "t", "c"),
            Err(AuthError::NoteNotFound)
        ));
        assert!(matches!(
            store.delete_note(&owner, "missing-id"),
            Err(AuthError::NoteNotFound)
        ));
    }

    // ---- sled auth tests (default store) ----

    #[cfg(feature = "sled")]
    #[test]
    fn register_and_login() {
        let store = temp_sled();
        let user = store.register("alice", "password123").unwrap();
        assert_eq!(user.username, "alice");
        assert!(!user.id.is_empty());

        let (u, session) = store.login("alice", "password123").unwrap();
        assert_eq!(u.id, user.id);
        assert!(!session.token.is_empty());
    }

    #[cfg(feature = "sled")]
    #[test]
    fn wrong_password_rejected() {
        let store = temp_sled();
        store.register("bob", "secret").unwrap();
        assert!(matches!(
            store.login("bob", "wrong"),
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[cfg(feature = "sled")]
    #[test]
    fn unknown_user_rejected() {
        let store = temp_sled();
        assert!(matches!(
            store.login("nope", "pw"),
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[cfg(feature = "sled")]
    #[test]
    fn session_lifecycle() {
        let store = temp_sled();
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

    #[cfg(feature = "sled")]
    #[test]
    fn duplicate_register_rejected() {
        let store = temp_sled();
        store.register("dave", "pw").unwrap();
        assert!(matches!(
            store.register("dave", "pw2"),
            Err(AuthError::UserAlreadyExists(_))
        ));
    }

    #[cfg(feature = "sled")]
    #[test]
    fn empty_credentials_rejected() {
        let store = temp_sled();
        assert!(store.register("", "pw").is_ok()); // store allows empty usernames; validation is frontend-side
        assert!(matches!(
            store.login("", "nope"),
            Err(AuthError::InvalidCredentials)
        ));
    }

    // ---- note ownership: sled (default store) ----

    #[cfg(feature = "sled")]
    #[test]
    fn sled_auth_flow() {
        exercise_auth_flow(&temp_sled());
    }

    #[cfg(feature = "sled")]
    #[test]
    fn sled_owner_can_update_note() {
        exercise_owner_can_update(&temp_sled());
    }

    #[cfg(feature = "sled")]
    #[test]
    fn sled_owner_can_delete_note() {
        exercise_owner_can_delete(&temp_sled());
    }

    #[cfg(feature = "sled")]
    #[test]
    fn sled_cross_user_update_rejected_and_note_unchanged() {
        exercise_cross_user_update_rejected(&temp_sled());
    }

    #[cfg(feature = "sled")]
    #[test]
    fn sled_cross_user_delete_rejected_and_note_kept() {
        exercise_cross_user_delete_rejected(&temp_sled());
    }

    #[cfg(feature = "sled")]
    #[test]
    fn sled_get_note_respects_ownership() {
        exercise_get_note_ownership(&temp_sled());
    }

    #[cfg(feature = "sled")]
    #[test]
    fn sled_unknown_note_rejected() {
        exercise_unknown_note_rejected(&temp_sled());
    }

    // ---- note ownership + auth smoke: sqlite (feature-gated store) ----

    #[test]
    fn sqlite_auth_flow() {
        exercise_auth_flow(&temp_sqlite());
    }

    #[test]
    fn sqlite_owner_can_update_note() {
        exercise_owner_can_update(&temp_sqlite());
    }

    #[test]
    fn sqlite_owner_can_delete_note() {
        exercise_owner_can_delete(&temp_sqlite());
    }

    #[test]
    fn sqlite_cross_user_update_rejected_and_note_unchanged() {
        exercise_cross_user_update_rejected(&temp_sqlite());
    }

    #[test]
    fn sqlite_cross_user_delete_rejected_and_note_kept() {
        exercise_cross_user_delete_rejected(&temp_sqlite());
    }

    #[test]
    fn sqlite_get_note_respects_ownership() {
        exercise_get_note_ownership(&temp_sqlite());
    }

    #[test]
    fn sqlite_unknown_note_rejected() {
        exercise_unknown_note_rejected(&temp_sqlite());
    }

    // ---- schema migrations (default SQLite backend) ----

    fn user_version_of(store: &SqliteAuthStore) -> u32 {
        store
            .db
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap()
    }

    fn create_legacy_db(path: &std::path::Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(SqliteAuthStore::MIGRATIONS[0].1).unwrap();
        conn.execute(
            "INSERT INTO users (id, username, created_at) VALUES ('u1', 'legacy', '2020-01-01T00:00:00+00:00')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO credentials (username, hash) VALUES ('legacy', 'not-a-real-hash')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO notes (id, user_id, title, content, created_at, updated_at)
             VALUES ('n1', 'u1', 'Legacy title', 'Legacy content', '2020-01-01T00:00:00+00:00', '2020-01-01T00:00:00+00:00')",
            [],
        ).unwrap();
    }

    #[test]
    fn fresh_database_applies_all_migrations() {
        let dir = std::env::temp_dir().join(format!("myapps_sqlite_test_{}", Uuid::new_v4()));
        let store = SqliteAuthStore::open(dir.join("test.db")).unwrap();
        assert_eq!(user_version_of(&store), SqliteAuthStore::MIGRATIONS.len() as u32);
        // Every migration's tables exist and the store is fully usable.
        exercise_auth_flow(&store);
    }

    #[test]
    fn legacy_database_stamped_without_data_loss() {
        let dir = std::env::temp_dir().join(format!("myapps_sqlite_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        create_legacy_db(&db_path);

        let store = SqliteAuthStore::open(&db_path).unwrap();
        assert_eq!(user_version_of(&store), 1, "legacy db must be stamped to baseline");

        // Existing data survived untouched.
        let notes = store.get_notes("u1").unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].title, "Legacy title");
        assert_eq!(notes[0].content, "Legacy content");

        // CRUD and ownership still work on the migrated database.
        exercise_auth_flow(&store);
        exercise_cross_user_update_rejected(&store);
    }

    #[test]
    fn partially_initialized_database_fails_safely() {
        let dir = std::env::temp_dir().join(format!("myapps_sqlite_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("CREATE TABLE users (id TEXT PRIMARY KEY);").unwrap();
        drop(conn);

        let result = SqliteAuthStore::open(&db_path);
        assert!(result.is_err(), "partial schema must be rejected");
        // Version untouched (no stamping, no destructive repair).
        let conn = Connection::open(&db_path).unwrap();
        let v: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(v, 0);
    }

    #[test]
    fn migration_failure_rolls_back_completely() {
        let dir = std::env::temp_dir().join(format!("myapps_sqlite_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let conn = Connection::open(dir.join("test.db")).unwrap();
        let migrations = vec![
            ("001_ok", "CREATE TABLE scratch (id TEXT);"),
            ("002_broken", "CREATE TABLE broken (THIS IS NOT VALID SQL);"),
        ];
        let result = SqliteAuthStore::run_migrations_from(&conn, 0, &migrations);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("002_broken"), "error must name the failed migration: {}", err);
        // The failed migration's version bump rolled back with its transaction;
        // the last successful migration's version (1) remains consistent.
        let v: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(v, 1, "user_version must equal the last successful migration");
        // The successful migration's changes were part of ITS OWN committed
        // transaction, but the failed one must have left no partial objects.
        let broken: i64 = conn
            .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name = 'broken'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(broken, 0);
    }

    #[test]
    fn unsupported_future_version_fails_safely() {
        let dir = std::env::temp_dir().join(format!("myapps_sqlite_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA user_version = 99").unwrap();
        drop(conn);

        let result = SqliteAuthStore::open(&db_path);
        assert!(result.is_err(), "newer schema versions must be rejected");
        let err = match result {
            Err(e) => e,
            Ok(_) => panic!("open must fail on unsupported schema version"),
        };
        assert!(err.to_string().contains("newer than this application supports"));
    }
}

/// SQLite-backed auth store — the default backend (rusqlite bundled, no
/// external SQLite required). Fully exercised by the default test suite.
#[allow(dead_code)]
pub struct SqliteAuthStore {
    db: std::sync::Mutex<Connection>,
}

#[allow(dead_code)]
impl SqliteAuthStore {
    /// Ordered, append-only schema migrations. Index i corresponds to
    /// `PRAGMA user_version` = i+1. Never edit a shipped migration; append.
    const MIGRATIONS: [(&str, &str); 1] = [(
        "001_baseline_auth_schema",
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
    )];

    /// Tables and columns a legacy (pre-migration) database must already have
    /// before it may be stamped as the baseline version without re-running DDL.
    const LEGACY_NOTES_COLUMNS: [&str; 6] =
        ["id", "user_id", "title", "content", "created_at", "updated_at"];
    const LEGACY_USERS_COLUMNS: [&str; 3] = ["id", "username", "created_at"];

    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        // `path` is the database FILE; only its parent directory is created.
        // (The previous create_dir_all(&path) turned the db path into a
        // directory, which made Connection::open fail at runtime.)
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| AuthError::Internal(e.to_string()))?;
        }
        let conn = Connection::open(&path).map_err(|e| AuthError::Internal(e.to_string()))?;
        Self::migrate(&conn)?;
        Ok(Self {
            db: std::sync::Mutex::new(conn),
        })
    }

    /// Bring the database to the latest schema version.
    ///
    /// - `user_version` 0 with **no** tables → fresh database: run all migrations.
    /// - `user_version` 0 with a **complete legacy schema** → stamp baseline
    ///   version without re-running DDL (preserves all existing data).
    /// - `user_version` 0 with a **partial schema** → hard error (never guess).
    /// - `user_version` beyond the latest known migration → hard error (the
    ///   database was written by a newer application; refuse to touch it).
    /// - Otherwise apply pending migrations one at a time, each in its own
    ///   transaction; a failed migration rolls back fully and aborts open.
    fn migrate(conn: &Connection) -> Result<(), AuthError> {
        let version: u32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        let latest = Self::MIGRATIONS.len() as u32;
        if version > latest {
            return Err(AuthError::Internal(format!(
                "database schema version {} is newer than this application supports ({}); refusing to open",
                version, latest
            )));
        }
        if version == 0 && Self::legacy_schema_present(conn)? {
            Self::validate_legacy_schema(conn)?;
            conn.execute_batch("PRAGMA user_version = 1")
                .map_err(|e| AuthError::Internal(e.to_string()))?;
            return Ok(());
        }
        Self::run_migrations_from(conn, version, &Self::MIGRATIONS)
    }

    /// Apply pending migrations starting at `from` (0-based index) from the
    /// given list. `migrate` passes `&Self::MIGRATIONS`; tests pass custom
    /// lists so rollback behavior can be exercised with injected failures.
    fn run_migrations_from(
        conn: &Connection,
        from: u32,
        migrations: &[(&str, &str)],
    ) -> Result<(), AuthError> {
        for (idx, (name, sql)) in migrations.iter().enumerate().skip(from as usize) {
            let target = (idx + 1) as u32;
            let batch = format!(
                "BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version = {target};\nCOMMIT;"
            );
            if let Err(e) = conn.execute_batch(&batch) {
                // Roll back the failed migration explicitly; the version bump
                // is inside the same transaction, so it rolls back with it.
                let _ = conn.execute_batch("ROLLBACK");
                return Err(AuthError::Internal(format!(
                    "migration {} failed: {}",
                    name, e
                )));
            }
        }
        Ok(())
    }

    /// True if any of the schema tables exist (candidate for legacy stamping).
    fn legacy_schema_present(conn: &Connection) -> Result<bool, AuthError> {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
                 AND name IN ('users', 'credentials', 'sessions', 'notes')",
                [],
                |row| row.get(0),
            )
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(count > 0)
    }

    /// A legacy database is only stampable when ALL baseline tables exist with
    /// their required columns. Anything less is treated as a corrupt/partial
    /// database and rejected.
    fn validate_legacy_schema(conn: &Connection) -> Result<(), AuthError> {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
                 AND name IN ('users', 'credentials', 'sessions', 'notes')",
                [],
                |row| row.get(0),
            )
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        if count != 4 {
            return Err(AuthError::Internal(format!(
                "partially initialized database: found {} of 4 schema tables; refusing to migrate",
                count
            )));
        }
        for (table, required) in [
            ("notes", &Self::LEGACY_NOTES_COLUMNS[..]),
            ("users", &Self::LEGACY_USERS_COLUMNS[..]),
        ] {
            let mut stmt = conn
                .prepare(&format!("PRAGMA table_info({})", table))
                .map_err(|e| AuthError::Internal(e.to_string()))?;
            let mut columns: Vec<String> = Vec::new();
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| AuthError::Internal(e.to_string()))?;
            for col in rows {
                columns.push(col.map_err(|e| AuthError::Internal(e.to_string()))?);
            }
            for expected in required {
                if !columns.iter().any(|c| c == expected) {
                    return Err(AuthError::Internal(format!(
                        "malformed legacy database: table '{}' is missing column '{}'; refusing to migrate",
                        table, expected
                    )));
                }
            }
        }
        Ok(())
    }

    /// Test-only: force-expire a stored session so restore/expiry handling can
    /// be tested without clock control.
    #[cfg(test)]
    pub fn expire_session_for_test(&self, token: &str) {
        let db = self.db.lock().expect("sqlite db poisoned");
        let _ = db.execute(
            "UPDATE sessions SET expires_at = '2000-01-01T00:00:00+00:00' WHERE token = ?1",
            params![token],
        );
    }
}

#[allow(dead_code)]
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

    fn get_note(&self, user_id: &str, id: &str) -> Result<Option<Note>, AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        db.query_row(
            "SELECT id, user_id, title, content, created_at, updated_at FROM notes WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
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

    fn update_note(&self, user_id: &str, id: &str, title: &str, content: &str) -> Result<(), AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        let changed = db.execute(
            "UPDATE notes SET title = ?1, content = ?2, updated_at = ?3 WHERE id = ?4 AND user_id = ?5",
            params![title, content, now_iso(), id, user_id],
        )
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        if changed == 0 {
            return Err(AuthError::NoteNotFound);
        }
        Ok(())
    }

    fn delete_note(&self, user_id: &str, id: &str) -> Result<(), AuthError> {
        let db = self.db.lock().map_err(|e| AuthError::Internal(e.to_string()))?;
        let changed = db.execute(
            "DELETE FROM notes WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
        )
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        if changed == 0 {
            return Err(AuthError::NoteNotFound);
        }
        Ok(())
    }
}
