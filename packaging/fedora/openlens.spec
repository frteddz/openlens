Name:           openlens
Version:        0.1.0
Release:        1%{?dist}
Summary:        Desktop OSINT workspace for public source research

License:        MIT
URL:            https://github.com/teddz/OpenLens
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  pkgconf-pkg-config
BuildRequires:  webkit2gtk4.1-devel
BuildRequires:  gtk3-devel
BuildRequires:  libappindicator-gtk3-devel

Requires:       webkit2gtk4.1
Requires:       gtk3
Requires:       hicolor-icon-theme

%description
OpenLens searches usernames, email addresses and phone numbers across public
sources. It collects profile cards, photos, locations and links, then follows
discovered leads up to three layers deep.

%prep
%autosetup -n %{name}-%{version}

%build
export CARGO_HOME="%{_builddir}/cargo-home"
cargo build --release --locked -p openlens-app

%install
install -Dm755 target/release/openlens-app %{buildroot}%{_bindir}/openlens
install -Dm644 packaging/openlens.desktop %{buildroot}%{_datadir}/applications/openlens.desktop
install -Dm644 Openlens-icon-square-transparent.png %{buildroot}%{_datadir}/icons/hicolor/512x512/apps/openlens.png
install -Dm644 README.md %{buildroot}%{_datadir}/doc/%{name}/README.md
install -Dm644 LICENSE %{buildroot}%{_datadir}/licenses/%{name}/LICENSE

%files
%{_bindir}/openlens
%{_datadir}/applications/openlens.desktop
%{_datadir}/icons/hicolor/512x512/apps/openlens.png
%{_datadir}/doc/%{name}/README.md
%{_datadir}/licenses/%{name}/LICENSE

%changelog
* Fri Dec 11 2026 OpenLens contributors - 0.1.0-1
- Initial Fedora and Bazzite package
