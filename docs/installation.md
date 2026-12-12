# Installation Guide

## Option 1 — GitHub Releases (Prebuilt Binaries)

Unduh arsip rilis sesuai platform dari halaman [GitHub Releases](https://github.com/alpaenf/techsoe-sentinel/releases):

- Windows (`x86_64-pc-windows-msvc`) — `.zip`
- Linux (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) — `.tar.gz`
- macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`) — `.tar.gz`

Setiap arsip disertai file `.sha256` untuk verifikasi integritas, serta folder `rules/`, `integrations/`, dan `agents/`.

## Option 2 — Cargo (`crates.io`, setelah publikasi)

```bash
cargo install techsoe-sentinel
```

## Option 3 — Build from Source

Prasyarat: Rust toolchain (`rustc` & `cargo`, pasang via [rustup.rs](https://rustup.rs/)).

```bash
git clone https://github.com/alpaenf/techsoe-sentinel.git
cd techsoe-sentinel
cargo build --release
./target/release/techsoe-sentinel --version
```

## External Security Scanners (Recommended)

TechSoe Sentinel menjalankan scanner eksternal melalui adapters. Jika salah satu scanner belum terpasang, TechSoe Sentinel akan melaporkannya secara eksplisit (`UNAVAILABLE`) dan tidak akan pernah mengeluarkan status `PASS` palsu.

- **Semgrep (SAST):** https://semgrep.dev/docs/getting-started/
- **Gitleaks (Secret Detection):** https://github.com/gitleaks/gitleaks

Path binary kustom juga dapat dikonfigurasi pada `techsoe-sentinel.yaml`:

```yaml
scanners:
  semgrep:
    enabled: true
    binary_path: /custom/path/to/semgrep
  gitleaks:
    enabled: true
    binary_path: /custom/path/to/gitleaks
```
