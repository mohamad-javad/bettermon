%{!?pkg_version:%define pkg_version 0.1.2}
%{!?pkg_release:%define pkg_release 1}
%{!?src_root:%define src_root .}

%global debug_package %{nil}

Name:           bettermon
Version:        %{pkg_version}
Release:        %{pkg_release}%{?dist}
Summary:        Three-level Linux network packet, ethtool PHY/MAC, error, and checksum monitor

License:        MIT OR Apache-2.0
URL:            https://github.com/mohamad-javad/bettermon

Requires:       libbpf
Recommends:     ethtool
Recommends:     iproute

%description
bettermon (alias: btrmon) monitors Linux network traffic across three
architectural levels: pre-RAM physical/MAC hardware via ethtool Generic Netlink
and SIOCETHTOOL ioctls, driver/ring entry via eBPF XDP, and kernel RAM (sk_buff)
via eBPF TC and tp_btf tracepoints including dynamic BTF skb_drop_reason
attribution and optional high-rate checksum verification/repair.

%install
install -Dpm 0755 "%{src_root}/target/release/bettermon" "%{buildroot}%{_bindir}/bettermon"
ln -s bettermon "%{buildroot}%{_bindir}/btrmon"
install -Dpm 0644 "%{src_root}/README.md" "%{buildroot}%{_docdir}/%{name}/README.md"
install -Dpm 0644 "%{src_root}/docs/ARCHITECTURE.md" "%{buildroot}%{_docdir}/%{name}/ARCHITECTURE.md"
install -Dpm 0644 "%{src_root}/LICENSE-MIT" "%{buildroot}%{_licensedir}/%{name}/LICENSE-MIT"
install -Dpm 0644 "%{src_root}/LICENSE-APACHE" "%{buildroot}%{_licensedir}/%{name}/LICENSE-APACHE"

%files
%{_bindir}/bettermon
%{_bindir}/btrmon
%doc %{_docdir}/%{name}/README.md
%doc %{_docdir}/%{name}/ARCHITECTURE.md
%license %{_licensedir}/%{name}/LICENSE-MIT
%license %{_licensedir}/%{name}/LICENSE-APACHE

%changelog
* Wed Dec 23 2026 bettermon maintainers - %{version}-1
- Binary RPM package built from release target
