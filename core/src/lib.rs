//! Harpocrates core: OpenPGP key management and file encryption.
//!
//! Everything here is plain Rust built on Sequoia-PGP (pure-Rust crypto
//! backend), so it behaves identically on Linux, Windows and macOS.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;

use openpgp::cert::prelude::*;
use openpgp::crypto::{Password, SessionKey};
use openpgp::packet::{PKESK, SKESK};
use openpgp::parse::stream::*;
use openpgp::parse::Parse;
use openpgp::policy::StandardPolicy;
use openpgp::serialize::stream::*;
use openpgp::serialize::SerializeInto;
use openpgp::types::SymmetricAlgorithm;
use openpgp::{Cert, Fingerprint, KeyHandle};
use sequoia_openpgp as openpgp;

mod librepgp;

const POLICY: &StandardPolicy = &StandardPolicy::new();

/// Summary of a key, as shown in the UI.
#[derive(Debug, Clone, Serialize)]
pub struct KeyInfo {
    pub fingerprint: String,
    pub key_id: String,
    pub user_ids: Vec<String>,
    pub primary_user_id: String,
    pub created: u64,
    pub expires: Option<u64>,
    pub algorithm: String,
    pub has_secret: bool,
    /// Whether a passphrase protects the secret key.
    pub has_passphrase: bool,
    pub can_encrypt: bool,
    pub revoked: bool,
    pub identities: Vec<Identity>,
}

/// One user ID on a key, and whether you have certified it.
#[derive(Debug, Clone, Serialize)]
pub struct Identity {
    pub user_id: String,
    pub revoked: bool,
    /// Your newest certification, if any. Only filled in by [`Keystore::list`].
    pub certification: Option<Certification>,
}

/// A certification of someone's user ID made by one of your keys.
#[derive(Debug, Clone, Serialize)]
pub struct Certification {
    pub by: String,
    pub expires: Option<u64>,
    pub expired: bool,
}

/// Result of decrypting a file.
#[derive(Debug, Clone, Serialize)]
pub struct DecryptInfo {
    /// Fingerprint of the key (in our keyring) that opened the message.
    pub decrypted_with: Option<String>,
    pub output: String,
}

/// Which algorithm family to generate.
#[derive(Debug, Clone, Copy, serde::Deserialize, Default)]
pub enum KeyKind {
    /// Ed25519 signing + Cv25519 encryption (modern default).
    #[default]
    Cv25519,
    /// RSA 4096 for compatibility with old software.
    Rsa4k,
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn key_info(cert: &Cert) -> KeyInfo {
    let valid = cert.with_policy(POLICY, None).ok();
    let user_ids: Vec<String> = cert
        .userids()
        .map(|u| String::from_utf8_lossy(u.userid().value()).into_owned())
        .collect();
    let primary_user_id = valid
        .as_ref()
        .and_then(|v| v.primary_userid().ok())
        .map(|u| String::from_utf8_lossy(u.userid().value()).into_owned())
        .or_else(|| user_ids.first().cloned())
        .unwrap_or_else(|| "(no user ID)".into());
    let can_encrypt = valid
        .as_ref()
        .map(|v| {
            v.keys()
                .supported()
                .alive()
                .revoked(false)
                .for_storage_encryption()
                .for_transport_encryption()
                .next()
                .is_some()
        })
        .unwrap_or(false);
    let expires = valid
        .as_ref()
        .and_then(|v| v.primary_key().key_expiration_time())
        .map(unix);
    let revoked = matches!(
        cert.revocation_status(POLICY, None),
        openpgp::types::RevocationStatus::Revoked(_)
    );
    let pk = cert.primary_key().key();
    let algorithm = match pk.mpis().bits() {
        Some(bits) if !matches!(pk.pk_algo(), openpgp::types::PublicKeyAlgorithm::EdDSA | openpgp::types::PublicKeyAlgorithm::Ed25519) => {
            format!("{} {}", pk.pk_algo(), bits)
        }
        _ => format!("{}", pk.pk_algo()),
    };
    KeyInfo {
        fingerprint: cert.fingerprint().to_hex(),
        key_id: cert.keyid().to_hex(),
        user_ids,
        primary_user_id,
        created: unix(pk.creation_time()),
        expires,
        algorithm,
        has_secret: cert.is_tsk(),
        has_passphrase: cert.keys().secret().any(|ka| secret_state(ka.key().secret()) == SecretState::Locked),
        can_encrypt,
        revoked,
        identities: cert
            .userids()
            .map(|u| Identity {
                user_id: String::from_utf8_lossy(u.userid().value()).into_owned(),
                revoked: matches!(
                    u.revocation_status(POLICY, None),
                    openpgp::types::RevocationStatus::Revoked(_)
                ),
                certification: None,
            })
            .collect(),
    }
}

/// Build a "Name <email>" user ID string.
pub fn make_user_id(name: &str, email: &str) -> Result<String> {
    let name = name.trim();
    let email = email.trim();
    if name.is_empty() && email.is_empty() {
        bail!("Enter a name or an email address");
    }
    Ok(match (name.is_empty(), email.is_empty()) {
        (false, false) => format!("{name} <{email}>"),
        (false, true) => name.to_string(),
        _ => format!("<{email}>"),
    })
}

fn years(n: u64) -> Duration {
    Duration::from_secs(n * 365 * 24 * 60 * 60)
}

/// Generate a new key pair. The secret key material is protected with
/// `passphrase` (which must not be empty).
pub fn generate(user_id: &str, passphrase: &str, kind: KeyKind, years_valid: Option<u64>) -> Result<Cert> {
    if passphrase.is_empty() {
        bail!("A passphrase is required to protect your secret key");
    }
    let suite = match kind {
        KeyKind::Cv25519 => CipherSuite::Cv25519,
        KeyKind::Rsa4k => CipherSuite::RSA4k,
    };
    let validity = years_valid.filter(|y| *y > 0).map(years);
    let (cert, _rev) = CertBuilder::general_purpose(Some(user_id))
        .set_cipher_suite(suite)
        .set_validity_period(validity)
        .set_password(Some(Password::from(passphrase)))
        .generate()?;
    Ok(cert)
}

#[derive(PartialEq)]
enum SecretState {
    Open,
    Locked,
    /// GnuPG's placeholder for offline and smartcard keys: no secret in it.
    Stub,
}

fn secret_state(secret: &openpgp::packet::key::SecretKeyMaterial) -> SecretState {
    use openpgp::crypto::S2K;
    use openpgp::packet::key::SecretKeyMaterial;
    match secret {
        SecretKeyMaterial::Unencrypted(_) => SecretState::Open,
        SecretKeyMaterial::Encrypted(e) if matches!(e.s2k(), S2K::Private { .. } | S2K::Unknown { .. }) => {
            SecretState::Stub
        }
        SecretKeyMaterial::Encrypted(_) => SecretState::Locked,
    }
}

/// The newest signature wins and times have one-second resolution, so never
/// sign in the same second as the signature being replaced.
fn wait_past(newest: Option<SystemTime>) {
    if newest.is_some_and(|t| unix(t) >= unix(SystemTime::now())) {
        std::thread::sleep(Duration::from_millis(1100));
    }
}

/// Unlock the primary secret key, which signs every change to a key.
fn primary_signer(cert: &Cert, passphrase: &str) -> Result<openpgp::crypto::KeyPair> {
    const NO_PRIMARY: &str = "This copy of the key doesn't include its main secret key, which this needs. \
                              Use the computer, backup or smartcard that holds the main key.";
    let key = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .map_err(|_| anyhow!(NO_PRIMARY))?;
    let key = match secret_state(key.secret()) {
        SecretState::Open => key,
        SecretState::Stub => bail!(NO_PRIMARY),
        SecretState::Locked => key
            .decrypt_secret(&Password::from(passphrase))
            .map_err(|_| no_key_error(true, false, true, passphrase.is_empty()))?,
    };
    key.into_keypair()
}

/// Make `cert` expire at `expires` (`None`: never). Works on keys that have
/// already expired. Needs the passphrase of the primary secret key.
///
/// Subkeys get the same date, except revoked ones and ones that were left to
/// expire before the primary key did (replaced by a newer subkey, usually).
pub fn set_expiration(cert: &Cert, passphrase: &str, expires: Option<SystemTime>) -> Result<Cert> {
    use openpgp::packet::signature::SignatureBuilder;
    use openpgp::types::{RevocationStatus, SignatureType};
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    if !cert.is_tsk() {
        bail!("Only the owner of a key can change when it expires, because it takes the secret key");
    }
    if matches!(cert.revocation_status(POLICY, None), RevocationStatus::Revoked(_)) {
        bail!("This key is revoked, so its expiry date can't be changed");
    }
    if expires.is_some_and(|e| e <= SystemTime::now()) {
        bail!("Choose an expiry date in the future");
    }
    let mut signer = primary_signer(cert, passphrase)?;

    let newest = cert
        .with_policy(POLICY, None)?
        .keys()
        .filter_map(|ka| ka.binding_signature().signature_creation_time())
        .max();
    wait_past(newest);

    let now = SystemTime::now();
    let valid = cert.with_policy(POLICY, now)?;
    let primary = valid.primary_key();
    let mut sigs = primary.set_expiration_time(&mut signer, expires)?;
    // Sequoia also puts the date in a signature directly on the key. GnuPG
    // keys don't have one, and with it GnuPG and Kleopatra would ignore any
    // later change made there. Only write it to replace an existing date.
    let direct_has_date = primary
        .direct_key_signature()
        .is_ok_and(|s| s.key_validity_period().is_some());
    if !direct_has_date && sigs.len() > 1 {
        sigs.retain(|s| s.typ() != SignatureType::DirectKey);
    }

    let lapsed_early = |t: Option<SystemTime>| match (t, primary.key_expiration_time()) {
        (Some(t), _) if t > now => false,
        (Some(t), Some(p)) => t + DAY < p,
        (Some(_), None) => true,
        (None, _) => false,
    };
    let subkeys: Vec<_> = valid.keys().subkeys().revoked(false).collect();
    let encrypts = |k: &ValidSubordinateKeyAmalgamation<_>| k.for_storage_encryption() || k.for_transport_encryption();
    // If every encryption subkey lapsed early, bring back the newest one;
    // otherwise the key still couldn't be used after this.
    let revive = if subkeys.iter().any(|k| encrypts(k) && !lapsed_early(k.key_expiration_time())) {
        None
    } else {
        subkeys
            .iter()
            .filter(|k| encrypts(k))
            .max_by_key(|k| k.key().creation_time())
            .map(|k| k.key().fingerprint())
    };
    for sub in &subkeys {
        if lapsed_early(sub.key_expiration_time()) && revive != Some(sub.key().fingerprint()) {
            continue;
        }
        let validity = expires
            .map(|e| e.duration_since(sub.key().creation_time()))
            .transpose()
            .context("A subkey was created after that date")?;
        // Starting from the current signature keeps a signing subkey's own
        // counter-signature, so its secret isn't needed here.
        let sig = SignatureBuilder::from(sub.binding_signature().clone())
            .set_signature_creation_time(now)?
            .set_key_validity_period(validity)?
            .sign_subkey_binding(&mut signer, cert.primary_key().key(), sub.key())?;
        sigs.push(sig);
    }

    let updated = cert.clone().insert_packets(sigs)?.0;
    if key_info(&updated).expires != expires.map(unix) {
        bail!("The new expiry date didn't take effect. Check that this computer's clock is right.");
    }
    Ok(updated)
}

/// Protect every secret in `cert` with `new`. `current` is the passphrase it
/// has now, and is ignored if it has none.
pub fn set_passphrase(cert: &Cert, current: &str, new: &str) -> Result<Cert> {
    use openpgp::Packet;
    if new.is_empty() {
        bail!("Enter a new passphrase");
    }
    if !cert.is_tsk() {
        bail!("This key has no secret part to protect");
    }
    let (current_pw, new_pw) = (Password::from(current), Password::from(new));
    let mut packets: Vec<Packet> = Vec::new();
    for ka in cert.keys().secret() {
        let key = ka.key().clone();
        let key = match secret_state(key.secret()) {
            SecretState::Stub => continue,
            SecretState::Open => key,
            SecretState::Locked => key
                .decrypt_secret(&current_pw)
                .map_err(|_| no_key_error(true, false, true, current.is_empty()))?,
        }
        .encrypt_secret(&new_pw)?;
        packets.push(if ka.primary() {
            key.role_into_primary().into()
        } else {
            key.role_into_subordinate().into()
        });
    }
    if packets.is_empty() {
        bail!("This copy of the key only points to secrets kept elsewhere, such as on a smartcard");
    }
    Ok(cert.clone().insert_packets(packets)?.0)
}

/// How to certify someone's key.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertifyOptions {
    /// The user IDs to vouch for, exactly as they appear on the key.
    pub user_ids: Vec<String>,
    pub years_valid: Option<u64>,
    /// Include the certification when the key is exported. Otherwise it
    /// stays in this keyring.
    pub share: bool,
}

/// State with `signer`'s key that `cert` belongs to the people it names.
/// Certifying again replaces the earlier certification.
pub fn certify(cert: &Cert, signer: &Cert, passphrase: &str, opts: &CertifyOptions) -> Result<Cert> {
    use openpgp::packet::signature::SignatureBuilder;
    use openpgp::types::{RevocationStatus, SignatureType};

    if opts.user_ids.is_empty() {
        bail!("Choose at least one name to certify");
    }
    for (c, whose) in [(cert, "This key"), (signer, "Your key")] {
        if matches!(c.revocation_status(POLICY, None), RevocationStatus::Revoked(_)) {
            bail!("{whose} is revoked");
        }
        if c.with_policy(POLICY, None)?.alive().is_err() {
            bail!("{whose} has expired");
        }
    }
    if !signer.with_policy(POLICY, None)?.primary_key().for_certification() {
        bail!("Your key isn't allowed to certify other keys");
    }
    let mut pair = primary_signer(signer, passphrase)?;

    let handle = signer.key_handle();
    let mut newest = None;
    let mut chosen = Vec::new();
    for wanted in &opts.user_ids {
        let ua = cert
            .userids()
            .find(|u| u.userid().value() == wanted.as_bytes())
            .ok_or_else(|| anyhow!("{wanted} is not on this key"))?;
        if matches!(ua.revocation_status(POLICY, None), RevocationStatus::Revoked(_)) {
            bail!("{wanted} has been revoked on this key");
        }
        newest = newest.max(
            ua.certifications()
                .chain(ua.other_revocations())
                .filter(|s| s.get_issuers().iter().any(|i| i.aliases(&handle)))
                .filter_map(|s| s.signature_creation_time())
                .max(),
        );
        chosen.push(ua.userid().clone());
    }
    wait_past(newest);

    let now = SystemTime::now();
    let mut sigs = Vec::new();
    for uid in &chosen {
        let mut b = SignatureBuilder::new(SignatureType::GenericCertification).set_signature_creation_time(now)?;
        if let Some(y) = opts.years_valid.filter(|y| *y > 0) {
            b = b.set_signature_validity_period(years(y))?;
        }
        if !opts.share {
            b = b.set_exportable_certification(false)?;
        }
        sigs.push(b.sign_userid_binding(&mut pair, cert.primary_key().key(), uid)?);
    }
    Ok(cert.clone().insert_packets(sigs)?.0)
}

/// The best certification on `ua` made by one of `own`: one that still counts
/// if there is one, otherwise the newest that expired.
fn find_certification(cert: &Cert, ua: &UserIDAmalgamation, own: &[Cert]) -> Option<Certification> {
    let pk = cert.primary_key().key();
    own.iter()
        .filter(|o| o.fingerprint() != cert.fingerprint())
        .filter_map(|o| {
            let (handle, signer) = (o.key_handle(), o.primary_key().key());
            let by_me = |s: &&openpgp::packet::Signature| s.get_issuers().iter().any(|i| i.aliases(&handle));
            let sig = ua
                .certifications()
                .filter(by_me)
                .filter(|s| s.verify_userid_binding(signer, pk, ua.userid()).is_ok())
                .max_by_key(|s| s.signature_creation_time())?;
            let withdrawn = ua
                .other_revocations()
                .filter(by_me)
                .filter(|s| s.verify_userid_revocation(signer, pk, ua.userid()).is_ok())
                .any(|s| s.signature_creation_time() >= sig.signature_creation_time());
            if withdrawn {
                return None;
            }
            let expires = sig.signature_expiration_time();
            Some(Certification {
                by: o.fingerprint().to_hex(),
                expires: expires.map(unix),
                expired: expires.is_some_and(|e| e <= SystemTime::now()),
            })
        })
        .max_by_key(|c| (!c.expired, c.expires.unwrap_or(u64::MAX)))
}

/// Parse every certificate found in `data` (armored or binary).
pub fn parse_certs(data: &[u8]) -> Result<Vec<Cert>> {
    let mut out = Vec::new();
    for c in CertParser::from_bytes(data)? {
        out.push(c?);
    }
    if out.is_empty() {
        bail!("No OpenPGP keys found in that input");
    }
    Ok(out)
}

/// The key as others should get it: without certifications kept private.
pub fn armored_public(cert: &Cert) -> Result<String> {
    Ok(String::from_utf8(cert.armored().export_to_vec()?)?)
}

pub fn armored_secret(cert: &Cert) -> Result<String> {
    if !cert.is_tsk() {
        bail!("This key has no secret part");
    }
    Ok(String::from_utf8(cert.as_tsk().armored().to_vec()?)?)
}

/// A keyring stored as one armored file per key in a directory.
pub struct Keystore {
    dir: PathBuf,
}

impl Keystore {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir).with_context(|| format!("Creating {}", dir.display()))?;
        Ok(Keystore { dir })
    }

    fn path_for(&self, fp: &Fingerprint) -> PathBuf {
        self.dir.join(format!("{}.asc", fp.to_hex()))
    }

    pub fn all(&self) -> Result<Vec<Cert>> {
        let mut certs = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("asc") {
                continue;
            }
            match Cert::from_file(&path) {
                Ok(c) => certs.push(c),
                Err(e) => eprintln!("skipping unreadable key {}: {e}", path.display()),
            }
        }
        certs.sort_by_key(|c| (!c.is_tsk(), key_info(c).primary_user_id.to_lowercase()));
        Ok(certs)
    }

    pub fn list(&self) -> Result<Vec<KeyInfo>> {
        let certs = self.all()?;
        let own: Vec<Cert> = certs.iter().filter(|c| c.is_tsk()).cloned().collect();
        Ok(certs
            .iter()
            .map(|c| {
                let mut info = key_info(c);
                for (identity, ua) in info.identities.iter_mut().zip(c.userids()) {
                    identity.certification = find_certification(c, &ua, &own);
                }
                info
            })
            .collect())
    }

    pub fn get(&self, fingerprint: &str) -> Result<Cert> {
        let fp: Fingerprint = fingerprint.parse().context("Bad fingerprint")?;
        let path = self.path_for(&fp);
        if !path.exists() {
            bail!("Key {fingerprint} is not in your keyring");
        }
        Cert::from_file(&path)
    }

    /// Insert or update a certificate, merging with any copy already stored
    /// (so importing someone's updated public key never drops your secrets).
    pub fn save(&self, cert: Cert) -> Result<Cert> {
        let path = self.path_for(&cert.fingerprint());
        let merged = if path.exists() {
            let old = Cert::from_file(&path)?;
            old.merge_public_and_secret(cert)?
        } else {
            cert
        };
        let data = if merged.is_tsk() {
            merged.as_tsk().armored().to_vec()?
        } else {
            merged.armored().to_vec()?
        };
        write_private(&path, &data)?;
        Ok(merged)
    }

    pub fn import(&self, data: &[u8]) -> Result<Vec<KeyInfo>> {
        parse_certs(data)?
            .into_iter()
            .map(|c| self.save(c).map(|c| key_info(&c)))
            .collect()
    }

    /// Make one of your keys expire `years_valid` years from now, or never.
    pub fn set_expiration(&self, fingerprint: &str, passphrase: &str, years_valid: Option<u64>) -> Result<Cert> {
        let expires = years_valid.filter(|y| *y > 0).map(|y| SystemTime::now() + years(y));
        self.save(set_expiration(&self.get(fingerprint)?, passphrase, expires)?)
    }

    /// Add a passphrase to one of your keys, or change the one it has.
    pub fn set_passphrase(&self, fingerprint: &str, current: &str, new: &str) -> Result<Cert> {
        self.save(set_passphrase(&self.get(fingerprint)?, current, new)?)
    }

    /// Certify someone's key with one of yours.
    pub fn certify(&self, fingerprint: &str, signer: &str, passphrase: &str, opts: &CertifyOptions) -> Result<Cert> {
        self.save(certify(&self.get(fingerprint)?, &self.get(signer)?, passphrase, opts)?)
    }

    pub fn delete(&self, fingerprint: &str) -> Result<()> {
        let fp: Fingerprint = fingerprint.parse().context("Bad fingerprint")?;
        fs::remove_file(self.path_for(&fp)).context("Deleting key")
    }

    pub fn secret_certs(&self) -> Result<Vec<Cert>> {
        Ok(self.all()?.into_iter().filter(|c| c.is_tsk()).collect())
    }
}

/// Write a file readable only by the current user where the OS supports it.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("asc.tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Encrypt `input` to `recipients`, writing `output`. With `armor` the
/// output is ASCII text (good for email); otherwise compact binary.
pub fn encrypt_stream<R: Read, W: Write + Send + Sync>(
    mut input: R,
    output: W,
    recipients: &[Cert],
    armor: bool,
    file_name: Option<&str>,
) -> Result<()> {
    if recipients.is_empty() {
        bail!("Choose at least one recipient");
    }
    let mut keys = Vec::new();
    for cert in recipients {
        let valid = cert
            .with_policy(POLICY, None)
            .with_context(|| format!("Key {} is not valid", cert.fingerprint()))?;
        let before = keys.len();
        for ka in valid
            .keys()
            .supported()
            .alive()
            .revoked(false)
            .for_storage_encryption()
            .for_transport_encryption()
        {
            keys.push(ka);
        }
        if keys.len() == before {
            bail!(
                "{} has no usable encryption key (expired or revoked?)",
                key_info(cert).primary_user_id
            );
        }
    }

    let mut sink = output;
    let message = Message::new(&mut sink);
    let message = if armor {
        Armorer::new(message).build()?
    } else {
        message
    };
    let message = Encryptor::for_recipients(message, keys).build()?;
    let mut lw = LiteralWriter::new(message);
    if let Some(name) = file_name {
        lw = lw.filename(name)?;
    }
    let mut message = lw.build()?;
    io::copy(&mut input, &mut message)?;
    message.finalize()?;
    Ok(())
}

pub fn encrypt_file(input: &Path, output: &Path, recipients: &[Cert], armor: bool) -> Result<()> {
    if input == output {
        bail!("Output file must differ from the input file");
    }
    let r = BufReader::new(File::open(input).with_context(|| format!("Opening {}", input.display()))?);
    let tmp = output.with_extension("harpocrates-partial");
    let result = (|| {
        let w = BufWriter::new(File::create(&tmp)?);
        let name = input.file_name().and_then(|n| n.to_str());
        encrypt_stream(r, w, recipients, armor, name)
    })();
    match result {
        Ok(()) => {
            fs::rename(&tmp, output)?;
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Try each matching secret key on the PKESK packets until `accept` takes a
/// session key. Returns the certificate that worked.
fn unlock_session(
    secrets: &[Cert],
    passphrase: &Password,
    pkesks: &[PKESK],
    sym_algo: Option<SymmetricAlgorithm>,
    accept: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    wrong_passphrase: &mut bool,
) -> openpgp::Result<Option<Cert>> {
    for cert in secrets {
        for ka in cert
            .keys()
            .secret()
            .with_policy(POLICY, None)
            .supported()
            .for_storage_encryption()
            .for_transport_encryption()
        {
            for pkesk in pkesks {
                let matches = pkesk
                    .recipient()
                    .map(|r| r.aliases(&ka.key().key_handle()))
                    .unwrap_or(true); // anonymous recipient: try it
                if !matches {
                    continue;
                }
                let key = ka.key().clone();
                let key = if key.has_unencrypted_secret() {
                    key
                } else {
                    match key.decrypt_secret(passphrase) {
                        Ok(k) => k,
                        Err(_) => {
                            *wrong_passphrase = true;
                            continue;
                        }
                    }
                };
                let mut pair = key.into_keypair()?;
                if let Some((algo, sk)) = pkesk.decrypt(&mut pair, sym_algo) {
                    if accept(algo, &sk) {
                        return Ok(Some(cert.clone()));
                    }
                }
            }
        }
    }
    Ok(None)
}

fn no_key_error(has_pkesk: bool, has_skesk: bool, wrong: bool, empty_pass: bool) -> anyhow::Error {
    if !has_pkesk && has_skesk {
        anyhow!("This file was encrypted with a shared password, not to a key. Password-only files aren't supported yet.")
    } else if wrong && empty_pass {
        anyhow!("Your key is protected. Enter its passphrase.")
    } else if wrong {
        anyhow!("Wrong passphrase")
    } else {
        anyhow!("None of your secret keys can open this file")
    }
}

struct Helper<'a> {
    secrets: &'a [Cert],
    passphrase: Password,
    passphrase_empty: bool,
    used: Option<Fingerprint>,
}

impl VerificationHelper for Helper<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        Ok(Vec::new())
    }
    fn check(&mut self, _structure: MessageStructure) -> openpgp::Result<()> {
        // Signatures are not verified in this version.
        Ok(())
    }
}

impl DecryptionHelper for Helper<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> openpgp::Result<Option<Cert>> {
        let mut wrong = false;
        match unlock_session(self.secrets, &self.passphrase, pkesks, sym_algo, decrypt, &mut wrong)? {
            Some(cert) => {
                self.used = Some(cert.fingerprint());
                Ok(Some(cert))
            }
            None => Err(no_key_error(!pkesks.is_empty(), !skesks.is_empty(), wrong, self.passphrase_empty)),
        }
    }
}

/// If `data` is a message using GnuPG's OCB packet (tag 20), return its
/// key packets and the packet body.
fn scan_for_ocb(data: &[u8]) -> Result<Option<(Vec<PKESK>, Vec<SKESK>, Vec<u8>)>> {
    use openpgp::parse::{PacketParser, PacketParserResult};
    use openpgp::packet::{Packet, Tag};
    let mut pkesks = Vec::new();
    let mut skesks = Vec::new();
    let mut ppr = match PacketParser::from_bytes(data) {
        Ok(p) => p,
        Err(_) => return Ok(None),
    };
    while let PacketParserResult::Some(mut pp) = ppr {
        let is_ocb = matches!(&pp.packet, Packet::Unknown(u) if u.tag() == Tag::AED);
        if is_ocb {
            let body = pp.buffer_unread_content()?.to_vec();
            return Ok(Some((pkesks, skesks, body)));
        }
        match &pp.packet {
            Packet::PKESK(p) => pkesks.push(p.clone()),
            Packet::SKESK(s) => skesks.push(s.clone()),
            Packet::SEIP(_) => return Ok(None), // standard message
            _ => {}
        }
        ppr = match pp.next() {
            Ok((_, next)) => next,
            Err(_) => return Ok(None),
        };
    }
    Ok(None)
}

/// Write the literal data inside a decrypted inner message.
fn write_literal(inner: &[u8], output: &mut dyn Write) -> Result<()> {
    use openpgp::parse::{PacketParser, PacketParserResult};
    use openpgp::packet::Packet;
    let mut ppr = PacketParser::from_bytes(inner)?;
    let mut found = false;
    while let PacketParserResult::Some(mut pp) = ppr {
        if let Packet::Literal(_) = pp.packet {
            io::copy(&mut pp, output)?;
            found = true;
        }
        ppr = pp.recurse()?.1;
    }
    if !found {
        bail!("No file contents found in the decrypted message");
    }
    Ok(())
}

/// Decrypt `input` using any matching secret key in `secrets`.
pub fn decrypt_stream<R: Read + Send + Sync, W: Write>(
    mut input: R,
    mut output: W,
    secrets: &[Cert],
    passphrase: &str,
) -> Result<Option<Fingerprint>> {
    if secrets.is_empty() {
        bail!("You have no secret keys. Generate or import one first.");
    }
    let mut data = Vec::new();
    input.read_to_end(&mut data)?;
    let pw = Password::from(passphrase);

    // GnuPG 2.3+/Kleopatra "OCB" messages: decrypt the packet ourselves.
    if let Some((pkesks, skesks, body)) = scan_for_ocb(&data)? {
        let mut inner = None;
        let mut damaged = None;
        let mut wrong = false;
        let mut accept = |_algo: Option<SymmetricAlgorithm>, sk: &SessionKey| match librepgp::decrypt_body(&body, sk) {
            Ok(plain) => {
                inner = Some(plain);
                true
            }
            Err(e) => {
                damaged = Some(e);
                false
            }
        };
        let cert = unlock_session(secrets, &pw, &pkesks, None, &mut accept, &mut wrong)?;
        let (Some(cert), Some(inner)) = (cert, inner) else {
            if let Some(e) = damaged {
                return Err(e);
            }
            return Err(no_key_error(!pkesks.is_empty(), !skesks.is_empty(), wrong, passphrase.is_empty()));
        };
        write_literal(&inner, &mut output)?;
        output.flush()?;
        return Ok(Some(cert.fingerprint()));
    }

    let helper = Helper {
        secrets,
        passphrase: pw,
        passphrase_empty: passphrase.is_empty(),
        used: None,
    };
    let mut dec = DecryptorBuilder::from_bytes(&data)?
        .with_policy(POLICY, None, helper)
        .map_err(|e| anyhow!("{e}"))?;
    io::copy(&mut dec, &mut output)?;
    output.flush()?;
    Ok(dec.into_helper().used)
}

pub fn decrypt_file(input: &Path, output: &Path, secrets: &[Cert], passphrase: &str) -> Result<DecryptInfo> {
    if input == output {
        bail!("Output file must differ from the input file");
    }
    let r = BufReader::new(File::open(input).with_context(|| format!("Opening {}", input.display()))?);
    let tmp = output.with_extension("harpocrates-partial");
    let result = (|| {
        let w = BufWriter::new(File::create(&tmp)?);
        decrypt_stream(r, w, secrets, passphrase)
    })();
    match result {
        Ok(used) => {
            fs::rename(&tmp, output)?;
            Ok(DecryptInfo {
                decrypted_with: used.map(|f| f.to_hex()),
                output: output.display().to_string(),
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Check a passphrase against a secret key without decrypting anything.
pub fn check_passphrase(cert: &Cert, passphrase: &str) -> bool {
    let pw = Password::from(passphrase);
    cert.keys()
        .secret()
        .any(|ka| ka.key().has_unencrypted_secret() || ka.key().clone().decrypt_secret(&pw).is_ok())
}

/// Suggest a name for the decrypted file: strip .gpg / .pgp / .asc.
pub fn suggest_decrypted_name(input: &str) -> String {
    for ext in [".gpg", ".pgp", ".asc"] {
        if let Some(stem) = input.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    format!("{input}.decrypted")
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_binary_and_armored() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ks = Keystore::open(dir.path().join("keys"))?;
        let alice = generate("Alice <alice@example.org>", "correct horse", KeyKind::Cv25519, Some(2))?;
        let bob = generate("Bob <bob@example.org>", "battery staple", KeyKind::Cv25519, None)?;
        ks.save(alice.clone())?;
        // Bob is only known by his public key.
        ks.import(armored_public(&bob)?.as_bytes())?;
        assert_eq!(ks.list()?.len(), 2);
        assert_eq!(ks.secret_certs()?.len(), 1);

        let plain = dir.path().join("note.txt");
        fs::write(&plain, b"Do what thou wilt shall be the whole of the Law.")?;

        for armor in [false, true] {
            let enc = dir.path().join(if armor { "note.txt.asc" } else { "note.txt.gpg" });
            let alice_pub = ks.get(&alice.fingerprint().to_hex())?;
            let bob_pub = ks.get(&bob.fingerprint().to_hex())?;
            encrypt_file(&plain, &enc, &[alice_pub, bob_pub], armor)?;
            let bytes = fs::read(&enc)?;
            assert_eq!(armor, bytes.starts_with(b"-----BEGIN PGP MESSAGE-----"));

            // Wrong passphrase is reported as such.
            let out = dir.path().join("out.txt");
            let _ = fs::remove_file(&out);
            let err = decrypt_file(&enc, &out, &ks.secret_certs()?, "nope").unwrap_err();
            assert!(err.to_string().contains("Wrong passphrase"), "{err}");
            assert!(!out.exists());

            let info = decrypt_file(&enc, &out, &ks.secret_certs()?, "correct horse")?;
            assert_eq!(info.decrypted_with, Some(alice.fingerprint().to_hex()));
            assert_eq!(fs::read(&out)?, fs::read(&plain)?);

            // Bob (with his own secret key) can also open it.
            let info = decrypt_file(&enc, &out, &[bob.clone()], "battery staple")?;
            assert_eq!(info.decrypted_with, Some(bob.fingerprint().to_hex()));
        }
        Ok(())
    }

    #[test]
    fn import_public_does_not_drop_secret() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ks = Keystore::open(dir.path())?;
        let me = generate("Me", "pw", KeyKind::Cv25519, None)?;
        ks.save(me.clone())?;
        ks.import(armored_public(&me)?.as_bytes())?;
        let stored = ks.get(&me.fingerprint().to_hex())?;
        assert!(stored.is_tsk());
        assert!(check_passphrase(&stored, "pw"));
        assert!(!check_passphrase(&stored, "wrong"));
        Ok(())
    }

    #[test]
    fn not_a_recipient() -> Result<()> {
        let a = generate("A", "a", KeyKind::Cv25519, None)?;
        let b = generate("B", "b", KeyKind::Cv25519, None)?;
        let mut ct = Vec::new();
        encrypt_stream(&b"secret"[..], &mut ct, &[a.clone()], false, None)?;
        let err = decrypt_stream(&ct[..], Vec::new(), &[b], "b").unwrap_err();
        assert!(err.to_string().contains("None of your secret keys"), "{err}");
        Ok(())
    }

    /// Files made by GnuPG 2.4 / Kleopatra to GnuPG-made keys use the
    /// LibrePGP OCB packet. Fixtures: a key without a passphrase, a key with
    /// passphrase "haspass", and messages encrypted to both by gpg 2.4.4.
    #[test]
    fn gnupg24_ocb_messages() -> Result<()> {
        let nopass = parse_certs(include_bytes!("../tests/fixtures/nopass.sec.asc"))?;
        let haspass = parse_certs(include_bytes!("../tests/fixtures/haspass.sec.asc"))?;
        for msg in [&include_bytes!("../tests/fixtures/ocb-mixed.asc")[..], &include_bytes!("../tests/fixtures/ocb-mixed.gpg")[..]] {
            let mut out = Vec::new();
            decrypt_stream(msg, &mut out, &nopass, "")?;
            assert_eq!(out, b"mixed recipients test\n");
            let mut out = Vec::new();
            decrypt_stream(msg, &mut out, &haspass, "haspass")?;
            assert_eq!(out, b"mixed recipients test\n");
            let e = decrypt_stream(msg, Vec::new(), &haspass, "").unwrap_err();
            assert!(e.to_string().contains("Enter its passphrase"), "{e}");
            let e = decrypt_stream(msg, Vec::new(), &haspass, "nope").unwrap_err();
            assert!(e.to_string().contains("Wrong passphrase"), "{e}");
        }
        // Tampering is detected.
        let mut bad = include_bytes!("../tests/fixtures/ocb-mixed.gpg").to_vec();
        let n = bad.len();
        bad[n - 30] ^= 1;
        let e = decrypt_stream(&bad[..], Vec::new(), &nopass, "").unwrap_err();
        assert!(e.to_string().contains("damaged"), "{e}");
        Ok(())
    }

    fn subkey_expirations(cert: &Cert) -> Vec<Option<u64>> {
        let valid = cert.with_policy(POLICY, None).unwrap();
        valid.keys().subkeys().map(|k| k.key_expiration_time().map(unix)).collect()
    }

    #[test]
    fn change_expiration() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ks = Keystore::open(dir.path())?;
        let me = ks.save(generate("Me <me@example.org>", "pw", KeyKind::Cv25519, Some(1))?)?;
        let fp = me.fingerprint().to_hex();
        let before = key_info(&me).expires.unwrap();

        let e = ks.set_expiration(&fp, "nope", Some(5)).unwrap_err();
        assert!(e.to_string().contains("Wrong passphrase"), "{e}");
        let e = ks.set_expiration(&fp, "", Some(5)).unwrap_err();
        assert!(e.to_string().contains("Enter its passphrase"), "{e}");
        assert_eq!(key_info(&ks.get(&fp)?).expires, Some(before));

        // Changes made right after one another all take effect, and are saved.
        for years in [Some(5), Some(2), None, Some(3)] {
            ks.set_expiration(&fp, "pw", years)?;
            let stored = ks.get(&fp)?;
            let expires = key_info(&stored).expires;
            assert_eq!(expires.is_some(), years.is_some());
            if let (Some(e), Some(y)) = (expires, years) {
                assert!(e.abs_diff(unix(SystemTime::now()) + y * 365 * 86400) < 60);
            }
            assert_eq!(subkey_expirations(&stored), [expires, expires]);
            assert!(stored.is_tsk() && check_passphrase(&stored, "pw") && !check_passphrase(&stored, "nope"));
        }

        // Someone with the old public key gets the new date by importing again.
        let theirs = Keystore::open(dir.path().join("theirs"))?;
        theirs.import(armored_public(&me)?.as_bytes())?;
        let got = theirs.import(armored_public(&ks.get(&fp)?)?.as_bytes())?;
        assert_eq!(got[0].expires, key_info(&ks.get(&fp)?).expires);
        let e = theirs.set_expiration(&fp, "pw", Some(1)).unwrap_err();
        assert!(e.to_string().contains("Only the owner"), "{e}");
        Ok(())
    }

    /// A GnuPG 2.4 key that expired in 2025, with an encryption subkey that was
    /// replaced and left to expire in 2024. See tests/fixtures/README.md.
    #[test]
    fn renew_expired_gnupg_key() -> Result<()> {
        let old = parse_certs(include_bytes!("../tests/fixtures/expired.sec.asc"))?.remove(0);
        let expired = subkey_expirations(&old);
        assert!(!key_info(&old).can_encrypt);

        let expires = SystemTime::now() + years(2);
        let new = set_expiration(&old, "expired", Some(expires))?;
        let info = key_info(&new);
        assert_eq!(info.expires, Some(unix(expires)));
        assert!(info.can_encrypt);
        // Everything is renewed except the replaced subkey (2024-06-01).
        let replaced = Some(1717200000);
        assert!(expired.contains(&replaced));
        let want: Vec<_> = expired.iter().map(|e| if *e == replaced { *e } else { Some(unix(expires)) }).collect();
        assert_eq!(subkey_expirations(&new), want);
        // No signature that would stop GnuPG from changing the date later.
        assert_eq!(new.primary_key().self_signatures().count(), 0);

        let mut ct = Vec::new();
        encrypt_stream(&b"renewed"[..], &mut ct, &[new.clone()], false, None)?;
        let mut out = Vec::new();
        decrypt_stream(&ct[..], &mut out, &[new], "expired")?;
        assert_eq!(out, b"renewed");
        Ok(())
    }

    /// The same key exported with `gpg --export-secret-subkeys`.
    #[test]
    fn offline_primary_key_is_explained() -> Result<()> {
        let c = parse_certs(include_bytes!("../tests/fixtures/expired.subkeys.asc"))?.remove(0);
        let e = set_expiration(&c, "expired", None).unwrap_err();
        assert!(e.to_string().contains("main secret key"), "{e}");
        Ok(())
    }

    #[test]
    fn add_and_change_passphrase() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ks = Keystore::open(dir.path())?;
        // Made by GnuPG without a passphrase, and in the OCB test's recipients.
        let fp = ks.import(include_bytes!("../tests/fixtures/nopass.sec.asc"))?[0].fingerprint.clone();
        assert!(!ks.list()?[0].has_passphrase);
        assert!(ks.set_passphrase(&fp, "", "").is_err());

        let msg = &include_bytes!("../tests/fixtures/ocb-mixed.gpg")[..];
        let mut old = "";
        for new in ["first one", "second one"] {
            ks.set_passphrase(&fp, old, new)?;
            assert!(ks.list()?[0].has_passphrase);
            let stored = ks.get(&fp)?;
            assert!(stored.keys().secret().all(|k| !k.key().has_unencrypted_secret()));
            let e = decrypt_stream(msg, Vec::new(), &[stored.clone()], old).unwrap_err();
            assert!(e.to_string().contains("passphrase"), "{e}");
            let mut out = Vec::new();
            decrypt_stream(msg, &mut out, &[stored], new)?;
            assert_eq!(out, b"mixed recipients test\n");
            old = new;
        }
        let e = ks.set_passphrase(&fp, "nope", "third one").unwrap_err();
        assert!(e.to_string().contains("Wrong passphrase"), "{e}");
        assert!(check_passphrase(&ks.get(&fp)?, "second one"));
        Ok(())
    }

    #[test]
    fn certify_and_certify_again() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ks = Keystore::open(dir.path())?;
        let me = ks.save(generate("Me", "pw", KeyKind::Cv25519, None)?)?.fingerprint().to_hex();
        let bob = generate("Bob <bob@example.org>", "b", KeyKind::Cv25519, Some(1))?;
        ks.import(armored_public(&bob)?.as_bytes())?;
        let bob = bob.fingerprint().to_hex();
        let status = || -> Result<Option<Certification>> {
            let k = ks.list()?.into_iter().find(|k| k.fingerprint == bob).unwrap();
            Ok(k.identities[0].certification.clone())
        };
        let mut opts = CertifyOptions {
            user_ids: vec!["Bob <bob@example.org>".into()],
            years_valid: Some(1),
            share: false,
        };
        assert!(status()?.is_none());
        let e = ks.certify(&bob, &me, "nope", &opts).unwrap_err();
        assert!(e.to_string().contains("Wrong passphrase"), "{e}");
        assert!(ks.certify(&bob, &bob, "b", &opts).is_err());

        ks.certify(&bob, &me, "pw", &opts)?;
        let c = status()?.unwrap();
        assert!(c.by == me && !c.expired && c.expires.is_some());
        // Kept private: not in what we export.
        let exported = parse_certs(armored_public(&ks.get(&bob)?)?.as_bytes())?.remove(0);
        assert_eq!(exported.userids().next().unwrap().certifications().count(), 0);

        // Again, straight away: the new one replaces it, and is shared.
        opts.years_valid = None;
        opts.share = true;
        ks.certify(&bob, &me, "pw", &opts)?;
        assert!(status()?.unwrap().expires.is_none());
        let exported = parse_certs(armored_public(&ks.get(&bob)?)?.as_bytes())?.remove(0);
        assert_eq!(exported.userids().next().unwrap().certifications().count(), 1);

        opts.user_ids = vec!["Mallory".into()];
        assert!(ks.certify(&bob, &me, "pw", &opts).is_err());
        Ok(())
    }

    #[test]
    fn interop_rsa_and_naming() -> Result<()> {
        let r = generate("RSA user", "pw", KeyKind::Rsa4k, None)?;
        let info = key_info(&r);
        assert!(info.algorithm.contains("RSA"), "{}", info.algorithm);
        assert!(info.can_encrypt && info.has_secret);
        assert_eq!(suggest_decrypted_name("a/b.pdf.gpg"), "a/b.pdf");
        assert_eq!(make_user_id("W", "w@x.net")?, "W <w@x.net>");
        Ok(())
    }
}
