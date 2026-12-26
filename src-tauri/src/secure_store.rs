//! Secure session-token persistence.
//!
//! Contract (fail-closed):
//! - `load` returns `Ok(None)` when nothing is stored, `Err` on a real storage
//!   failure. A storage failure must never yield a restored session.
//! - Token values are never logged and never leave the backend process.

/// Platform-appropriate secure storage for one secret (the session token).
pub trait SecureStore: Send + Sync {
    fn save(&self, token: &str) -> Result<(), String>;
    fn load(&self) -> Result<Option<String>, String>;
    fn delete(&self) -> Result<(), String>;
}

/// OS-backed secure storage via the `keyring` crate:
/// - Linux: DBus Secret Service (requires a running secret-service provider)
/// - Windows: Credential Manager
/// - macOS: local keychain
/// - Android: Android Keystore (`android-native-keyring-store` feature)
pub struct KeyringSecureStore {
    service: String,
    user: String,
}

impl KeyringSecureStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            user: "session-token".to_string(),
        }
    }

    fn entry(&self) -> Result<keyring::Entry, String> {
        keyring::Entry::new(&self.service, &self.user)
            .map_err(|e| format!("secure store unavailable: {}", e))
    }
}

impl SecureStore for KeyringSecureStore {
    fn save(&self, token: &str) -> Result<(), String> {
        self.entry()?
            .set_password(token)
            .map_err(|e| format!("secure store write failed: {}", e))
    }

    fn load(&self) -> Result<Option<String>, String> {
        match self.entry()?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("secure store read failed: {}", e)),
        }
    }

    fn delete(&self) -> Result<(), String> {
        match self.entry()?.delete_credential() {
            Ok(_) => Ok(()),
            Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(format!("secure store delete failed: {}", e)),
        }
    }
}

/// In-memory mock used by the session-lifecycle tests. Fails can be injected
/// per operation to verify the fail-closed behavior.
#[cfg(test)]
#[derive(Default)]
pub struct MockSecureStore {
    inner: std::sync::Mutex<std::collections::HashMap<String, String>>,
    pub fail_load: std::sync::atomic::AtomicBool,
    pub fail_save: std::sync::atomic::AtomicBool,
    pub fail_delete: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl MockSecureStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, token: &str) -> bool {
        self.inner
            .lock()
            .expect("mock poisoned")
            .values()
            .any(|v| v == token)
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("mock poisoned").len()
    }
}

#[cfg(test)]
impl SecureStore for MockSecureStore {
    fn save(&self, token: &str) -> Result<(), String> {
        if self.fail_save.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("injected save failure".to_string());
        }
        self.inner
            .lock()
            .expect("mock poisoned")
            .insert("token".to_string(), token.to_string());
        Ok(())
    }

    fn load(&self) -> Result<Option<String>, String> {
        if self.fail_load.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("injected load failure".to_string());
        }
        Ok(self
            .inner
            .lock()
            .expect("mock poisoned")
            .get("token")
            .cloned())
    }

    fn delete(&self) -> Result<(), String> {
        if self.fail_delete.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("injected delete failure".to_string());
        }
        self.inner.lock().expect("mock poisoned").clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_roundtrip() {
        let store = MockSecureStore::new();
        assert_eq!(store.load().unwrap(), None);
        store.save("abc").unwrap();
        assert_eq!(store.load().unwrap(), Some("abc".to_string()));
        assert!(store.contains("abc"));
        store.delete().unwrap();
        assert_eq!(store.load().unwrap(), None);
    }

    #[test]
    fn mock_injections() {
        let store = MockSecureStore::new();
        store.fail_save.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(store.save("x").is_err());
        store.fail_save.store(false, std::sync::atomic::Ordering::SeqCst);
        store.fail_load.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(store.load().is_err());
        store.fail_load.store(false, std::sync::atomic::Ordering::SeqCst);
        store.fail_delete.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(store.delete().is_err());
    }
}
