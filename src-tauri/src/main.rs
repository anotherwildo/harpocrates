// Hide the console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use harpocrates_core as core;
use serde::Deserialize;
use tauri::{Manager, State};

struct AppState {
    keys_dir: PathBuf,
}

impl AppState {
    fn store(&self) -> Result<core::Keystore, String> {
        core::Keystore::open(&self.keys_dir).map_err(err)
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Run blocking crypto work off the UI thread.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)?
}

#[tauri::command]
async fn list_keys(state: State<'_, AppState>) -> Result<Vec<core::KeyInfo>, String> {
    let ks = state.store()?;
    blocking(move || ks.list().map_err(err)).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewKey {
    name: String,
    email: String,
    passphrase: String,
    kind: core::KeyKind,
    years_valid: Option<u64>,
}

#[tauri::command]
async fn generate_key(state: State<'_, AppState>, req: NewKey) -> Result<core::KeyInfo, String> {
    let ks = state.store()?;
    blocking(move || {
        let uid = core::make_user_id(&req.name, &req.email).map_err(err)?;
        let cert = core::generate(&uid, &req.passphrase, req.kind, req.years_valid).map_err(err)?;
        let cert = ks.save(cert).map_err(err)?;
        Ok(core::key_info(&cert))
    })
    .await
}

#[tauri::command]
async fn import_keys_text(state: State<'_, AppState>, text: String) -> Result<Vec<core::KeyInfo>, String> {
    let ks = state.store()?;
    blocking(move || ks.import(text.as_bytes()).map_err(err)).await
}

#[tauri::command]
async fn import_keys_file(state: State<'_, AppState>, path: String) -> Result<Vec<core::KeyInfo>, String> {
    let ks = state.store()?;
    blocking(move || {
        let data = std::fs::read(&path).map_err(|e| format!("Reading {path}: {e}"))?;
        ks.import(&data).map_err(err)
    })
    .await
}

#[tauri::command]
async fn export_public(state: State<'_, AppState>, fingerprint: String) -> Result<String, String> {
    let ks = state.store()?;
    blocking(move || core::armored_public(&ks.get(&fingerprint).map_err(err)?).map_err(err)).await
}

#[tauri::command]
async fn export_key_file(
    state: State<'_, AppState>,
    fingerprint: String,
    path: String,
    secret: bool,
) -> Result<(), String> {
    let ks = state.store()?;
    blocking(move || {
        let cert = ks.get(&fingerprint).map_err(err)?;
        let text = if secret {
            core::armored_secret(&cert)
        } else {
            core::armored_public(&cert)
        }
        .map_err(err)?;
        std::fs::write(&path, text).map_err(|e| format!("Writing {path}: {e}"))
    })
    .await
}

#[tauri::command]
async fn set_expiration(
    state: State<'_, AppState>,
    fingerprint: String,
    passphrase: String,
    years_valid: Option<u64>,
) -> Result<core::KeyInfo, String> {
    let ks = state.store()?;
    blocking(move || {
        let cert = ks.set_expiration(&fingerprint, &passphrase, years_valid).map_err(err)?;
        Ok(core::key_info(&cert))
    })
    .await
}

#[tauri::command]
async fn set_passphrase(
    state: State<'_, AppState>,
    fingerprint: String,
    current: String,
    new: String,
) -> Result<(), String> {
    let ks = state.store()?;
    blocking(move || ks.set_passphrase(&fingerprint, &current, &new).map(drop).map_err(err)).await
}

#[tauri::command]
async fn certify_key(
    state: State<'_, AppState>,
    fingerprint: String,
    signer: String,
    passphrase: String,
    options: core::CertifyOptions,
) -> Result<(), String> {
    let ks = state.store()?;
    blocking(move || ks.certify(&fingerprint, &signer, &passphrase, &options).map(drop).map_err(err)).await
}

#[tauri::command]
async fn delete_key(state: State<'_, AppState>, fingerprint: String) -> Result<(), String> {
    let ks = state.store()?;
    blocking(move || ks.delete(&fingerprint).map_err(err)).await
}

#[tauri::command]
async fn encrypt_file(
    state: State<'_, AppState>,
    input: String,
    output: String,
    recipients: Vec<String>,
    armor: bool,
) -> Result<(), String> {
    let ks = state.store()?;
    blocking(move || {
        let certs = recipients
            .iter()
            .map(|fp| ks.get(fp))
            .collect::<Result<Vec<_>, _>>()
            .map_err(err)?;
        core::encrypt_file(input.as_ref(), output.as_ref(), &certs, armor).map_err(err)
    })
    .await
}

#[tauri::command]
async fn decrypt_file(
    state: State<'_, AppState>,
    input: String,
    output: String,
    passphrase: String,
) -> Result<core::DecryptInfo, String> {
    let ks = state.store()?;
    blocking(move || {
        let secrets = ks.secret_certs().map_err(err)?;
        core::decrypt_file(input.as_ref(), output.as_ref(), &secrets, &passphrase).map_err(err)
    })
    .await
}

#[tauri::command]
fn suggest_decrypted_name(input: String) -> String {
    core::suggest_decrypted_name(&input)
}

#[tauri::command]
fn keys_dir(state: State<'_, AppState>) -> String {
    state.keys_dir.display().to_string()
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let keys_dir = app.path().app_data_dir()?.join("keys");
            core::Keystore::open(&keys_dir)?;
            app.manage(AppState { keys_dir });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_keys,
            generate_key,
            import_keys_text,
            import_keys_file,
            export_public,
            export_key_file,
            set_expiration,
            set_passphrase,
            certify_key,
            delete_key,
            encrypt_file,
            decrypt_file,
            suggest_decrypted_name,
            keys_dir,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Harpocrates");
}
