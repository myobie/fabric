//! Admission keys a machine holds: the secret half, its name, and the nodes to
//! dial first. Held as files in `<home>/keys/<name>.key` and carried between
//! machines as a ticket string.
//!
//! A held key is a secret. Anyone with the file or the ticket can join every
//! machine that accepts the key, with whatever its rules allow. Files are
//! written 0600 and refused if they are readable by others.

use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use iroh::{EndpointId, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};

/// What a ticket starts with. The digit is the ticket format version.
pub const TICKET_PREFIX: &str = "fabrickey1";

/// An admission key this machine holds.
#[derive(Clone)]
pub struct HeldKey {
    pub name: String,
    pub secret: SecretKey,
    /// Machines that accept this key, dialled first when joining.
    pub bootstrap: Vec<EndpointId>,
}

impl std::fmt::Debug for HeldKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldKey")
            .field("name", &self.name)
            .field("id", &self.id())
            .field("bootstrap", &self.bootstrap)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    name: String,
    secret: String,
    #[serde(default)]
    bootstrap: Vec<EndpointId>,
}

#[derive(Serialize, Deserialize)]
struct TicketBody {
    v: u8,
    name: String,
    secret: [u8; 32],
    bootstrap: Vec<[u8; 32]>,
}

impl HeldKey {
    pub fn generate(name: &str) -> Result<Self> {
        validate_key_name(name)?;
        Ok(Self {
            name: name.to_string(),
            secret: SecretKey::generate(),
            bootstrap: Vec::new(),
        })
    }

    /// The key's public half, which is its ID in `key:` rules.
    pub fn id(&self) -> PublicKey {
        self.secret.public()
    }

    /// The single string a person pastes into a new machine.
    pub fn to_ticket(&self) -> String {
        let body = TicketBody {
            v: 1,
            name: self.name.clone(),
            secret: self.secret.to_bytes(),
            bootstrap: self.bootstrap.iter().map(|id| *id.as_bytes()).collect(),
        };
        let json = serde_json::to_vec(&body).expect("ticket body serializes");
        format!("{TICKET_PREFIX}{}", base32().encode(&json))
    }

    pub fn from_ticket(ticket: &str) -> Result<Self> {
        let ticket = ticket.trim();
        let encoded = ticket.strip_prefix(TICKET_PREFIX).with_context(|| {
            format!("not a fabric key ticket: it should start with {TICKET_PREFIX}")
        })?;
        let json = base32()
            .decode(encoded.to_ascii_lowercase().as_bytes())
            .context("the ticket is damaged: it is not valid base32")?;
        let body: TicketBody =
            serde_json::from_slice(&json).context("the ticket is damaged: it does not decode")?;
        if body.v != 1 {
            bail!(
                "ticket format {} is newer than this fabric understands",
                body.v
            );
        }
        validate_key_name(&body.name)?;
        let bootstrap = body
            .bootstrap
            .iter()
            .map(|bytes| PublicKey::from_bytes(bytes).context("the ticket names an invalid node"))
            .collect::<Result<_>>()?;
        Ok(Self {
            name: body.name,
            secret: SecretKey::from_bytes(&body.secret),
            bootstrap,
        })
    }

    fn to_file(&self) -> Result<String> {
        Ok(toml::to_string(&KeyFile {
            name: self.name.clone(),
            secret: data_encoding::HEXLOWER.encode(&self.secret.to_bytes()),
            bootstrap: self.bootstrap.clone(),
        })?)
    }

    fn from_file(raw: &str, path: &Path) -> Result<Self> {
        let file: KeyFile =
            toml::from_str(raw).with_context(|| format!("failed to parse {}", path.display()))?;
        validate_key_name(&file.name)?;
        let secret: SecretKey = file
            .secret
            .parse()
            .with_context(|| format!("{}: secret is not a valid key", path.display()))?;
        Ok(Self {
            name: file.name,
            secret,
            bootstrap: file.bootstrap,
        })
    }
}

/// The keys this machine holds, one file each under a directory.
#[derive(Debug, Clone)]
pub struct KeyStore {
    dir: PathBuf,
}

impl KeyStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.key"))
    }

    /// Every held key, sorted by name. A missing directory holds nothing.
    pub fn load_all(&self) -> Result<Vec<HeldKey>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to read {}", self.dir.display()));
            }
        };
        let mut keys = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("key") {
                continue;
            }
            keys.push(self.load_path(&path)?);
        }
        keys.sort_by(|a, b| a.name.cmp(&b.name));
        let mut seen = std::collections::HashSet::new();
        for key in &keys {
            if !seen.insert(key.id()) {
                bail!(
                    "two files in {} hold the same key ({})",
                    self.dir.display(),
                    key.name
                );
            }
        }
        Ok(keys)
    }

    pub fn load(&self, name: &str) -> Result<HeldKey> {
        validate_key_name(name)?;
        self.load_path(&self.path_for(name))
    }

    fn load_path(&self, path: &Path) -> Result<HeldKey> {
        let metadata =
            fs::metadata(path).with_context(|| format!("failed to read {}", path.display()))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!(
                "{} is readable by other users; it holds a secret. Run: chmod 600 {}",
                path.display(),
                path.display()
            );
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let key = HeldKey::from_file(&raw, path)?;
        let expected = path.file_stem().and_then(|stem| stem.to_str());
        if expected != Some(key.name.as_str()) {
            bail!(
                "{} says its name is {:?}; the file must be named {}.key",
                path.display(),
                key.name,
                key.name
            );
        }
        Ok(key)
    }

    /// Write `key`, replacing a held key of the same name only if it is the
    /// same key (to update its bootstrap list). Returns the file's path.
    pub fn save(&self, key: &HeldKey) -> Result<PathBuf> {
        validate_key_name(&key.name)?;
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("failed to create {}", self.dir.display()))?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to restrict {}", self.dir.display()))?;
        let path = self.path_for(&key.name);
        if path.exists() {
            let existing = self.load_path(&path)?;
            if existing.id() != key.id() {
                bail!(
                    "a different key is already held as {:?}; remove {} first",
                    key.name,
                    path.display()
                );
            }
        }
        let temp = self
            .dir
            .join(format!(".{}.key.tmp-{}", key.name, std::process::id()));
        let written = (|| -> Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
                .with_context(|| format!("failed to create {}", temp.display()))?;
            file.write_all(key.to_file()?.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temp, &path)
                .with_context(|| format!("failed to write {}", path.display()))?;
            Ok(())
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temp);
        }
        written.map(|()| path)
    }

    pub fn remove(&self, name: &str) -> Result<bool> {
        validate_key_name(name)?;
        match fs::remove_file(self.path_for(name)) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

pub fn validate_key_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if !valid {
        bail!("{name:?} is not a key name: use letters, digits, - and _");
    }
    Ok(())
}

fn base32() -> data_encoding::Encoding {
    let mut spec = data_encoding::Specification::new();
    spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
    spec.encoding().expect("valid base32 spec")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, KeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::new(dir.path().join("keys"));
        (dir, store)
    }

    #[test]
    fn a_ticket_round_trips_and_keeps_the_key() {
        let mut key = HeldKey::generate("fleet").unwrap();
        key.bootstrap = vec![
            SecretKey::generate().public(),
            SecretKey::generate().public(),
        ];
        let ticket = key.to_ticket();
        assert!(ticket.starts_with(TICKET_PREFIX));
        assert!(
            ticket.bytes().all(|b| b.is_ascii_alphanumeric()),
            "{ticket}"
        );
        let back = HeldKey::from_ticket(&format!("  {ticket}\n")).unwrap();
        assert_eq!(back.id(), key.id());
        assert_eq!(back.name, "fleet");
        assert_eq!(back.bootstrap, key.bootstrap);
        assert_eq!(
            HeldKey::from_ticket(&ticket.to_ascii_uppercase().replacen(
                "FABRICKEY1",
                TICKET_PREFIX,
                1
            ))
            .unwrap()
            .id(),
            key.id()
        );
    }

    #[test]
    fn damaged_tickets_say_so() {
        let ticket = HeldKey::generate("fleet").unwrap().to_ticket();
        for (bad, expected) in [
            ("nope".to_string(), "should start with"),
            (format!("{TICKET_PREFIX}!!!"), "not valid base32"),
            (ticket[..ticket.len() - 8].to_string(), "damaged"),
        ] {
            let error = format!("{:#}", HeldKey::from_ticket(&bad).unwrap_err());
            assert!(error.contains(expected), "{bad}: {error}");
        }
    }

    #[test]
    fn a_ticket_never_contains_the_secret_in_hex() {
        let key = HeldKey::generate("fleet").unwrap();
        let hex = data_encoding::HEXLOWER.encode(&key.secret.to_bytes());
        assert!(!key.to_ticket().contains(&hex));
        assert!(!format!("{key:?}").contains(&hex));
    }

    #[test]
    fn the_store_saves_0600_files_and_loads_them_back() {
        let (_dir, store) = store();
        assert!(store.load_all().unwrap().is_empty());
        let mut key = HeldKey::generate("fleet").unwrap();
        let path = store.save(&key).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(store.dir()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        key.bootstrap.push(SecretKey::generate().public());
        store.save(&key).unwrap();
        let loaded = store.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id(), key.id());
        assert_eq!(loaded[0].bootstrap, key.bootstrap);
        assert!(store.remove("fleet").unwrap());
        assert!(!store.remove("fleet").unwrap());
    }

    #[test]
    fn a_hand_written_key_file_loads() {
        let (_dir, store) = store();
        fs::create_dir_all(store.dir()).unwrap();
        let secret = SecretKey::generate();
        let node = SecretKey::generate().public();
        let path = store.dir().join("cloud.key");
        fs::write(
            &path,
            format!(
                "name = \"cloud\"\nsecret = \"{}\"\nbootstrap = [\"{node}\"]\n",
                data_encoding::HEXLOWER.encode(&secret.to_bytes())
            ),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let key = store.load("cloud").unwrap();
        assert_eq!(key.id(), secret.public());
        assert_eq!(key.bootstrap, vec![node]);
    }

    #[test]
    fn refuses_unsafe_or_inconsistent_files() {
        let (_dir, store) = store();
        let key = HeldKey::generate("fleet").unwrap();
        let path = store.save(&key).unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(format!("{:#}", store.load_all().unwrap_err()).contains("readable by other users"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let renamed = store.dir().join("other.key");
        fs::rename(&path, &renamed).unwrap();
        assert!(format!("{:#}", store.load_all().unwrap_err()).contains("must be named fleet.key"));
        fs::rename(&renamed, &path).unwrap();

        let different = HeldKey::generate("fleet").unwrap();
        assert!(format!("{:#}", store.save(&different).unwrap_err()).contains("different key"));
    }

    #[test]
    fn key_names_are_restricted() {
        for good in ["fleet", "cloud-agents", "a_1"] {
            validate_key_name(good).unwrap();
        }
        for bad in ["", "-x", "../etc", "a b", "a.key", &"x".repeat(65)] {
            assert!(validate_key_name(bad).is_err(), "{bad:?}");
        }
    }
}
