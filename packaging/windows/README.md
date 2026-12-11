# OpenLens Windows 10/11 packaging

OpenLens is packaged on GitHub Actions using a real Windows runner. This keeps
Windows-specific tooling out of the Linux workstation and produces a tested
installer plus a portable executable.

## What the workflow builds

- NSIS installer: `target/release/bundle/nsis/*.exe`
- MSI installer: `target/release/bundle/msi/*.msi`
- Portable executable: `target/release/openlens-app.exe`

The workflow runs:

1. Rust workspace tests on Windows.
2. Release build through Tauri.
3. A 20-second GUI smoke test.
4. Artifact upload, even if the smoke test fails.

## Run it

1. Commit and push the repository, including `.github/workflows/windows.yml`
   and `crates/app/icons/icon.ico`.
2. Open **Actions** in GitHub.
3. Select **Windows build**.
4. Click **Run workflow**.
5. Download the `openlens-windows` artifact when the job finishes.

The portable executable is suitable for a quick test. The NSIS installer is the
recommended normal install path.

## Windows checklist

- Start from the Start Menu and verify the OpenLens icon appears.
- Run a username search such as `sindresorhus`.
- Run a domain search such as `example.com`.
- Open **Session → Research** and search for `rdap`.
- Close and reopen the app; history should remain.
- Remove optional API keys if you do not want paid connectors active.
- Do not run investigative searches on people or organizations without lawful
  and authorized purpose.

The Linux-side tests cannot prove Windows-only behavior. The workflow adds a
real Windows smoke test, but you should still verify on Windows 10 and Windows
11 before distribution.
