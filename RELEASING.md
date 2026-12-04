# Releasing ISEKAI-link

One tag `vX.Y.Z` releases everything: the GitHub release with the desktop
apps and the signed Android APK, and the crates on crates.io. Only the GitHub
part runs by itself. **The crates are published by hand**, and the tag does not
check that the manifests carry its version: v0.10.3 and v0.10.4 went out with
the manifests still at 0.10.2, and 0.10.5 (#435) fixed that.

## 1. Bump the version (a PR, merged before tagging)

- `rust/Cargo.toml`: `package.version`, and the `version = "…"` on every
  in-repo entry under `[workspace.dependencies]`.
- `rust/portal-client-ffi/Cargo.toml`: its own `version`. It is a separate
  workspace, so the bump above does not reach it.
- `rust/isekai-sdk/Cargo.toml`: only when its surface changed. It keeps its own
  `0.1.x` line (`docs/p2p_sdk_design.md` §4.3).
- Both lockfiles: `rust/Cargo.lock` and `rust/portal-client-ffi/Cargo.lock`.
  `cargo build --locked` fails on the tag if either is stale.
- Check: `cargo metadata --locked` passes in `rust/` and in
  `rust/portal-client-ffi/`, and `cargo publish --dry-run -p channel-masque`
  succeeds. It is the only crate a dry run can cover, because each of the others
  needs the one before it on crates.io.

## 2. Tag

On `main`, at the merged bump:

```sh
git tag -a vX.Y.Z -m vX.Y.Z
git push origin vX.Y.Z
```

The Android APK takes its version from the tag (`-PportalVersion`), so it is
right even when the manifests are not. That is why the mismatch above went
unnoticed.

## 3. Publish the crates

Needs a crates.io owner (today `masa-koz`). Bottom-up, waiting for each one to
reach the index before the next:

1. `channel-masque`
2. `isekai-p2p-core`
3. `isekai-link-utils`
4. `isekai-p2p`
5. `isekai-sdk`, if its version moved

```sh
cd rust && cargo publish -p <crate>
```

A dev-dependency on another in-repo crate takes a path and no version.
Otherwise publishing asks crates.io for a version that does not exist yet
(#435).

## 4. Check the release

- Every workflow started by the tag passed.
- The release has its 8 assets: `portal-*.zip` and `camera-apps-*.zip` for
  macOS, Ubuntu and Windows, `isekai-portal-android-vX.Y.Z.apk` and its
  `.sha256`.
- The APK: `sha256sum -c` passes, `apksigner verify --print-certs` shows
  `CN=Seera Networks` with certificate SHA-256 `d5fa8a89…33e6`, and
  `aapt dump badging` shows the tag's `versionName`.
- crates.io lists the new versions.

Then tell the team, with what changed for testers.
