# Harpocrates

Create OpenPGP keys and encrypt or decrypt files, with the same interface and workflow on **Linux, Windows and macOS**.

Harpocrates is a small desktop app built with [Tauri](https://tauri.app) (a Rust backend with a web-based interface) and [Sequoia-PGP](https://sequoia-pgp.org). It uses Sequoia's pure-Rust crypto backend, so you **don't need GnuPG installed** and the encryption code is identical on every platform. Its files are standard OpenPGP, so they work with GnuPG, Kleopatra, GPG Suite, Thunderbird and similar tools.

![Harpocrates keyring](docs/screenshot-keys.png)

## What it does

| Tab | What you can do |
|---|---|
| **Keys** | Generate a key pair (Curve25519 or RSA-4096, with an optional expiry). Import keys from a file, by drag-and-drop or by pasting text. Copy or export public keys. Back up a secret key. Extend or change when your key expires, even after it has expired. Add or change its passphrase. Certify other people's keys after checking their fingerprint. Delete keys. |
| **Encrypt** | Drop in a file, tick the recipients, choose binary (`.gpg`) or ASCII armor (`.asc`), then encrypt. Your own key is ticked by default so you can always open what you encrypt. |
| **Decrypt** | Drop in a `.gpg`, `.pgp` or `.asc` file and enter your passphrase. Harpocrates finds the right secret key automatically. |

Your keys are stored as one armored file per key, readable only by you (`0600` on Linux and macOS):

- Linux: `~/.local/share/net.williammaitland.harpocrates/keys/`
- Windows: `%APPDATA%\net.williammaitland.harpocrates\keys\`
- macOS: `~/Library/Application Support/net.williammaitland.harpocrates/keys/`

Secret keys are protected by their passphrase, both on disk and in exported backups. A key imported without a passphrase is marked **No passphrase** until you add one.

## Install on Linux

From Wildo's package repositories (updates come with the rest of your system):

```bash
# Fedora
sudo dnf copr enable anotherwildo/apps && sudo dnf install harpocrates
# Debian 13 / Ubuntu 26.04 (once: add the repository as shown at https://github.com/anotherwildo/packages)
sudo apt install harpocrates
# Arch (once: add the repository as shown at https://github.com/anotherwildo/packages)
sudo pacman -S harpocrates
```

## Run it on Fedora

Install the build dependencies once:

```bash
sudo dnf install webkit2gtk4.1-devel openssl-devel librsvg2-devel libappindicator-gtk3-devel gcc nodejs npm
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # skip if you already have Rust
```

Then, from this folder:

```bash
npm install
npm run dev            # run the app with live reload
npm run build          # build an .rpm/.deb under target/release/bundle/
```

If you only want the installer, use the prebuilt `Harpocrates-0.2.0-1.x86_64.rpm`:

```bash
sudo dnf install ./Harpocrates-0.2.0-1.x86_64.rpm
```

## Windows and macOS builds

You can't easily build Windows or macOS apps from Linux, so the repository builds them for you on GitHub:

1. Push this folder to a GitHub repository.
2. Every push runs the tests on all three systems and builds installers. Download them from the run's **Artifacts** section: `.msi` and `.exe` for Windows, a universal `.dmg` for Intel and Apple Silicon Macs, and `.deb`, `.rpm` and `.AppImage` for Linux.
3. To release a version, raise it in `src-tauri/tauri.conf.json` and `src-tauri/Cargo.toml` and push to `main`. That makes a **draft** release with every installer attached, and later pushes update the draft. To make it public, open **Releases** on GitHub, choose the draft, and click **Publish release**. Publishing creates the version tag, which the Fedora, Debian and Arch packages follow, so don't push the tag yourself. After that, pushes to `main` don't change the release.

**Code signing.** These builds aren't signed with a paid certificate yet, so you'll see a warning the first time you open them:
- **Windows:** SmartScreen says "Windows protected your PC". Click **More info**, then **Run anyway**.
- **macOS:** open it once, then go to **System Settings > Privacy & Security** and click **Open Anyway**. If macOS says the app is damaged (0.1.1 can do this on Apple Silicon), run `xattr -cr /Applications/Harpocrates.app` instead.

To remove these warnings, you need an Apple Developer account (for signing and notarization) and a Windows code-signing certificate. The Mac side is ready: the build uses a free ad-hoc signature for now, and signs and notarizes once the `APPLE_CERT_P12`, `APPLE_CERT_PASSWORD`, `APPLE_SIGN_IDENTITY`, `APPLE_ID`, `APPLE_TEAM_ID` and `APPLE_APP_PASSWORD` repository secrets exist.

## Project layout

```
core/            Rust library: keys, keystore, encrypt/decrypt (+ tests)
  examples/hcli.rs   tiny command-line front end, used for GnuPG interop tests
src-tauri/       desktop app shell (Tauri commands that call core/)
ui/              the interface: index.html, style.css, app.js, bundled fonts
.github/workflows/build.yml   CI for Linux, Windows, macOS
```

`core/` has no GUI code, so you can test it on its own:

```bash
cargo test -p harpocrates-core
```

## Tested

- Unit tests: binary and armored encrypt→decrypt round trips, multiple recipients, a wrong passphrase, a file not addressed to you, and importing a public key without losing the secret one.
- Interoperability with **GnuPG 2.4** in both directions, binary and armored. A GnuPG secret key imported into Harpocrates decrypts correctly.
- **Kleopatra / GnuPG 2.4 "OCB" files.** When every recipient's key was made by GnuPG 2.4, GnuPG and Kleopatra encrypt with a newer GnuPG-only format that most other OpenPGP software can't read. Harpocrates decrypts it (see `core/src/librepgp.rs`), with tests covering recipients with and without passphrases, files that also have a shared password, a 5 MB file, and tampering.
- Keys with no passphrase work: leave the passphrase field empty.
- The real app was run on Linux, including creating a key through the GUI.

## Ideas for later

- Signing and signature verification (sign while encrypting, and show "signed by …" when decrypting)
- Encrypting text from the clipboard, not just files
- Encrypting several files at once, or a whole folder
- Revocation certificates
- Optionally reading and writing the GnuPG keyring
- Looking up keys from a keyserver (keys.openpgp.org, WKD)

## Why "Harpocrates"?

Harpocrates is the Greek name for the child Horus, shown with a finger to his lips as the god of silence and secrets.

## License

LGPL-2.0-or-later, the same license as Sequoia-PGP. The bundled Inter and JetBrains Mono fonts use the SIL Open Font License (see `ui/fonts/`).
