# Harpocrates: OpenPGP keys and file encryption (Tauri app).
# Built on Fedora Copr from a source RPM made by .copr/Makefile. The build
# downloads the Rust crates pinned in Cargo.lock, so it runs with networking on.
# The interface (ui/) is plain HTML and JavaScript, so no Node.js is needed:
# cargo builds it in with Tauri's custom-protocol feature.
%global fallback_version 0.2.0
%global debug_package %{nil}

Name:           harpocrates
Version:        %{?pkg_version}%{!?pkg_version:%{fallback_version}}
Release:        1%{?dist}
Summary:        OpenPGP keys and file encryption, without GnuPG

License:        LGPL-2.0-or-later
URL:            https://github.com/anotherwildo/harpocrates
Source0:        %{name}-%{version}.tar.gz

ExclusiveArch:  x86_64
BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  gcc
BuildRequires:  pkgconfig(webkit2gtk-4.1)
BuildRequires:  pkgconfig(gtk+-3.0)
BuildRequires:  pkgconfig(librsvg-2.0)
BuildRequires:  desktop-file-utils

%description
Harpocrates creates OpenPGP keys (Curve25519 or RSA-4096), imports and exports
them, and encrypts or decrypts files by drag and drop. It is built on
Sequoia-PGP's pure-Rust crypto, so GnuPG isn't needed, and its files are
standard OpenPGP: they work with GnuPG, Kleopatra, GPG Suite and Thunderbird.

%prep
%autosetup -n %{name}-%{version}

%build
export CARGO_HOME=$PWD/.cargo-home
cargo build --release --locked -p harpocrates --features tauri/custom-protocol

%install
install -Dpm 0755 target/release/harpocrates %{buildroot}%{_bindir}/harpocrates
desktop-file-install --dir=%{buildroot}%{_datadir}/applications data/harpocrates.desktop
install -Dpm 0644 src-tauri/icons/32x32.png %{buildroot}%{_datadir}/icons/hicolor/32x32/apps/harpocrates.png
install -Dpm 0644 src-tauri/icons/128x128.png %{buildroot}%{_datadir}/icons/hicolor/128x128/apps/harpocrates.png
install -Dpm 0644 src-tauri/icons/128x128@2x.png %{buildroot}%{_datadir}/icons/hicolor/256x256/apps/harpocrates.png

%check
export CARGO_HOME=$PWD/.cargo-home
cargo test --release --locked -p harpocrates-core

%files
%doc README.md
%{_bindir}/harpocrates
%{_datadir}/applications/harpocrates.desktop
%{_datadir}/icons/hicolor/*/apps/harpocrates.png

%changelog
* Mon Dec 28 2026 anotherwildo - 0.2.0-1
- Change when a key expires, add or change its passphrase, certify public keys

* Thu Dec 24 2026 anotherwildo - 0.1.1-1
- Packaged for Fedora
