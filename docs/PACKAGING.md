# Packaging & Distribution Guide

This document explains how `bettermon` (short alias: `btrmon`) packages are built locally, via GitHub Actions, and distributed to Linux repositories and `crates.io`.

## 1. Automated GitHub Releases (`.deb`, `.rpm`, `.tar.gz`, `SHA256SUMS.txt`)

Two workflows are provided under `.github/workflows/`:

- `ci.yml` — Runs `cargo test --locked`, `cargo build --release --locked`, and a CLI JSON smoke test on both `ubuntu-24.04` and `fedora:latest`.
- `release.yml` — Builds and publishes `bettermon_<ver>_amd64.deb`, `bettermon-<ver>-1.fc*.x86_64.rpm`, `bettermon-v<ver>-linux-x86_64.tar.gz`, and `SHA256SUMS.txt` on every `v*` tag push (or manual `workflow_dispatch`).

To cut a new release:

```bash
git tag -a v0.1.1 -m "Release v0.1.1"
git push origin v0.1.1
```

## 2. Local Binary Package Builds

First compile the release binary:

```bash
cargo build --release --locked
```

### Build `.deb` (Ubuntu / Debian)

```bash
./packaging/build-deb.sh 0.1.3 dist
# Install:
sudo apt install ./dist/bettermon_0.1.3_amd64.deb
```

On Debian/Ubuntu, `packaging/build-deb.sh` uses `dpkg-deb --root-owner-group`. On non-Debian build hosts (such as Fedora) where `dpkg-deb` is unavailable, it constructs a standard `!<arch>` Debian `.deb` archive (`debian-binary`, `control.tar.gz`, `data.tar.xz`).

Alternatively, with [`cargo-deb`](https://github.com/kornelski/cargo-deb) (configured in `Cargo.toml` under `[package.metadata.deb]`):

```bash
cargo deb
```

### Build `.rpm` (Fedora / RHEL)

```bash
./packaging/build-rpm.sh 0.1.3 dist
# Install:
sudo dnf install ./dist/bettermon-0.1.3-1.fc*.x86_64.rpm
```

This uses `packaging/bettermon-bin.spec` for fast binary packaging from `target/release/bettermon` (and creates the `btrmon -> bettermon` symlink).

## 3. Source Packaging & Distribution Repositories

### Fedora COPR & Official Fedora

Use the source-build spec [packaging/bettermon.spec](../packaging/bettermon.spec):

1. Create a project on [Fedora COPR](https://copr.fedorainfracloud.org/).
2. Enable builds for active Fedora releases (`fedora-41-x86_64`, `fedora-42-x86_64`, `fedora-rawhide-x86_64`, etc.).
3. Add a package pointing to the Git repository with spec path `packaging/bettermon.spec` and SCM type `git` (optionally enable the GitHub webhook for automatic rebuilds on tag pushes).

For official Fedora inclusion, generate a Rust SIG-compliant spec after publishing to `crates.io`:

```bash
sudo dnf install rust2rpm fedora-review
rust2rpm bettermon
```

### Arch Linux (AUR)

Use [packaging/aur/PKGBUILD](../packaging/aur/PKGBUILD):

```bash
git clone ssh://aur@aur.archlinux.org/bettermon.git aur-bettermon
cp packaging/aur/PKGBUILD aur-bettermon/
cd aur-bettermon
updpkgsums
makepkg --printsrcinfo > .SRCINFO
git add PKGBUILD .SRCINFO
git commit -m "Initial import: bettermon 0.1.0"
git push
```

### Debian & Ubuntu (PPA / Official Debian)

Debian source packaging templates are provided under `packaging/debian/`:

- `control`
- `rules`
- `changelog`
- `copyright`

Copy `packaging/debian` to `debian/` in a release tarball checkout and build with `dpkg-buildpackage -us -uc` (or submit an ITP bug via `reportbug wnpp` for official Debian inclusion using `debcargo`).

### crates.io

```bash
cargo login
cargo publish --dry-run
cargo publish
```
