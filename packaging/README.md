# Linux packaging

These files package the existing OpenLens source tree. They install the binary
as `/usr/bin/openlens`, add the menu entry, and install the transparent
OpenLens icon.

Windows 10/11 installers are built by GitHub Actions; see
[windows/README.md](windows/README.md).

## Shared files

- `openlens.desktop` is the canonical desktop entry. It uses `Exec=openlens`
  and `Icon=openlens`.
- The icon source is `Openlens-icon-square-transparent.png` at the repo root.
- The license source is `LICENSE` at the repo root.

Version and URL in both package files are set to `0.1.0` and
`https://github.com/teddz/OpenLens`. Change them if the public repository has
a different name.

## Make a source tarball

Both package files expect a tarball named `openlens-0.1.0.tar.gz` with files
under `openlens-0.1.0/`. From the repo root:

```sh
tar --transform='s|^|openlens-0.1.0/|' \
  -czf /tmp/openlens-0.1.0.tar.gz \
  --exclude=target --exclude=.git .
```

## CachyOS and Arch

```sh
cp /tmp/openlens-0.1.0.tar.gz packaging/cachyos/
cd packaging/cachyos
makepkg -si
```

The PKGBUILD needs `cargo`, `rust`, `pkgconf`, `webkit2gtk-4.1`, `gtk3`, and
`libayatana-appindicator`.

## Fedora

```sh
sudo dnf install rpm-build rust cargo pkgconf-pkg-config \
  webkit2gtk4.1-devel gtk3-devel libappindicator-gtk3-devel
mkdir -p ~/rpmbuild/SOURCES ~/rpmbuild/SPECS
cp /tmp/openlens-0.1.0.tar.gz ~/rpmbuild/SOURCES/
cp packaging/fedora/openlens.spec ~/rpmbuild/SPECS/
rpmbuild -ba ~/rpmbuild/SPECS/openlens.spec
sudo dnf install ~/rpmbuild/RPMS/x86_64/openlens-0.1.0-1.*.rpm
```

## Bazzite

Bazzite uses rpm-ostree. Put the spec and source tarball into a COPR project,
build the RPM there, then layer it:

```sh
rpm-ostree install openlens
```

A reboot applies the layered package. Direct `rpm -Uvh` is not the normal path
on an immutable system.
