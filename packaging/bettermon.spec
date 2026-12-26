Name:           bettermon
Version:        0.1.4
Release:        1%{?dist}
Summary:        Three-level Linux network packet, ethtool PHY/MAC, error, and checksum monitor

License:        MIT OR Apache-2.0
URL:            https://github.com/mohamad-javad/bettermon
Source0:        https://github.com/mohamad-javad/bettermon/archive/refs/tags/v%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  clang
BuildRequires:  elfutils-libelf-devel
BuildRequires:  libbpf-devel
BuildRequires:  pkgconf-pkg-config
BuildRequires:  rust >= 1.78
BuildRequires:  zlib-devel

Requires:       libbpf

%description
bettermon (alias: btrmon) monitors Linux network traffic across three
architectural levels: pre-RAM physical/MAC hardware via ethtool Generic Netlink
and SIOCETHTOOL ioctls, driver/ring entry via eBPF XDP, and kernel RAM (sk_buff)
via eBPF TC and tp_btf tracepoints including dynamic BTF skb_drop_reason
attribution and optional high-rate checksum verification/repair.

%prep
%autosetup -p1

%build
cargo build --release --locked

%install
install -Dpm 0755 target/release/bettermon %{buildroot}%{_bindir}/bettermon
ln -s bettermon %{buildroot}%{_bindir}/btrmon

%files
%license LICENSE-MIT LICENSE-APACHE
%doc README.md docs/ARCHITECTURE.md
%{_bindir}/bettermon
%{_bindir}/btrmon

%changelog
* Sat Dec 26 2026 bettermon maintainers - 0.1.4-1
- Add interactive error counter reset (c) and cumulative restore (C) in Errors tab

* Sat Dec 26 2026 bettermon maintainers - 0.1.3-1
- Add Tab 6 (Tuning) for categorized network sysctl and all 9 ethtool groups
- Add built-in inline parameter guides, immutable baseline revert, and boot persistence
- Add --apply-persisted and --revert-all CLI commands
- Include Ubuntu eBPF verifier compatibility fixes, log capture, and fallback loading

* Sat Dec 26 2026 bettermon maintainers - 0.1.2-2
- Fix BPF verifier compatibility on Ubuntu kernels (constant-size skb loads and csum diffs)
- Capture libbpf kernel verifier logs and add progressive per-program fallback loading

* Wed Dec 23 2026 bettermon maintainers - 0.1.2-1
- Rename executable to bettermon with btrmon symlink to avoid conflict with bluez btmon
* Wed Dec 23 2026 bettermon maintainers - 0.1.1-1
- Add live bit/byte rate unit toggle (`u` / `--unit`)
- Add live Approx/Exact number precision mode (`n` / `--format`) across all metrics
- Show per-interface RX and TX packet counts

* Wed Dec 23 2026 bettermon maintainers - 0.1.0-1
- Initial package release
