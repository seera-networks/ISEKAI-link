# Releasing ISEKAI-link

One tag `vX.Y.Z` releases everything: the GitHub release with the desktop
apps and the signed Android APK, and the crates on crates.io. Only the GitHub
part runs by itself. **The crates are published by hand**, and until #445 the
tag did not check that the manifests carried its version: v0.10.3 and v0.10.4
went out with the manifests still at 0.10.2, and 0.10.5 (#435) caught up. The
`Tag version` workflow now says so when it happens -- step 2 has the detail.

## 1. Bump the version (a PR, merged before tagging)

- `rust/Cargo.toml`: `package.version`, and the `version = "…"` on every
  in-repo entry under `[workspace.dependencies]`.
- `rust/portal-client-ffi/Cargo.toml`: its own `version`. It is a separate
  workspace, so the bump above does not reach it.
- `rust/isekai-sdk/Cargo.toml`: only when its surface changed. It keeps its own
  line, apart from the workspace's (`docs/p2p_sdk_design.md` §4.3): `0.1.x` up
  to v0.10.9, `0.2.x` from v0.11.0.
- Both lockfiles: `rust/Cargo.lock` and `rust/portal-client-ffi/Cargo.lock`.
  **They are caught in different ways, which matters if either check moves.**
  The workspace one is built with `--locked` all over CI. The FFI one is not
  built that way anywhere -- Gradle runs `cargo ndk` without the flag, so a
  stale lock there is silently rewritten -- and what catches it is a step that
  exists only for that: `cargo metadata --locked` in
  `rust/portal-client-ffi`, in `android.yml` (#420) and in
  `android-portal-release.yml` (#426). It has already fired on a real case.
- Check: `cargo metadata --locked` passes in `rust/` and in
  `rust/portal-client-ffi/`, and `cargo publish --dry-run -p channel-masque`
  succeeds. It and `isekai-stats` are the only crates a dry run can cover *at
  this point*, because neither depends on another crate of this repository,
  and each of the others needs the one before it on crates.io at the new
  version.

  **The `Publishable` workflow (#442) asks the same question of all six** on
  every push to `main`, and reports exactly that: between the bump landing and
  step 3 finishing, it says `channel-masque` and `isekai-stats` would publish
  and skips the rest with "a crate it depends on is not published at this
  version yet". Four skips there are the release in progress, not a fault.
  After step 3 it should read `6 would publish, 0 skipped, 0 broken`.

## 2. Tag

On `main`, at the merged bump:

```sh
git tag -a vX.Y.Z -m vX.Y.Z
git push origin vX.Y.Z
```

The Android APK takes its version from the tag (`-PportalVersion`), so it is
right even when the manifests are not. That is why the mismatch above went
unnoticed -- and the **`Tag version`** workflow is what notices it now: it
compares the tag against `rust/Cargo.toml` and
`rust/portal-client-ffi/Cargo.toml` and fails if either disagrees.
`rust/isekai-sdk/Cargo.toml` is deliberately not compared, since it keeps its
own line.

It reports rather than blocks -- the workflows a tag starts run in parallel, so
a red check beside the tag is what this is. Look at it before step 3.

## 3. Publish the crates

Needs a crates.io owner (today `masa-koz`). Bottom-up, waiting for each one to
reach the index before the next:

1. `channel-masque`
2. `isekai-stats` -- the usage counters, which `isekai-p2p` depends on. **New
   in the release after v0.11.0**: its first publish creates the crate on
   crates.io, owned by whoever publishes it, so it has to be a crates.io owner
   of the others too.
3. `isekai-p2p-core`
4. `isekai-link-utils`
5. `isekai-p2p`
6. `isekai-sdk`, if its version moved

```sh
cd rust && cargo publish -p <crate>
```

A dev-dependency on another in-repo crate takes a path and no version.
Otherwise publishing asks crates.io for a version that does not exist yet
(#435).

### A `500` from crates.io does not mean it did not publish

0.10.6 hit this. `cargo publish -p channel-masque` packaged, verified,
compiled, reached `Uploading`, and then:

```
error: failed to publish channel-masque v0.10.6 to registry at https://crates.io
Caused by:
  the remote server responded with an error (status 500 Internal Server Error)
```

**It had published.** The crate was there a minute later, created once, while
the `GET /api/v1/crates/channel-masque/0.10.6` straight after the error still
answered `404` -- the index had not caught up, and reading it that soon says
nothing. crates.io's read API, its sparse index and its status page were all
healthy throughout; only the upload's own response failed.

So when `cargo publish` reports a `5xx`:

1. **Wait a minute.** Not seconds.
2. `curl -o /dev/null -w '%{http_code}' https://crates.io/api/v1/crates/<crate>/<version>` --
   or just look at the crate's page.
3. Retry **only** if it is still absent.

A retry cannot double-publish -- a version exists once and crates.io refuses
the second -- so the risk is not a duplicate. It is reading `404` as "it
failed", publishing the next crate against a version you believe is missing,
and spending the time on a release you think is broken.

## 4. Check the release

- Every workflow started by the tag passed.
- The release has its 15 assets: `portal-*.zip` for macOS, Linux
  (`portal-ubuntu-22.04.zip` and, for arm64, `portal-ubuntu-22.04-arm.zip`) and
  Windows, `camera-apps-*.zip` for macOS, Ubuntu and Windows, ISEKAI Companion
  for the desktop
  (`isekai-companion-ubuntu-22.04.zip`, `isekai-companion-ubuntu-22.04-arm.zip`,
  and `isekai-companion-windows.msi` with its `.sha256`),
  `isekai-localline-android-vX.Y.Z.apk` (ISEKAI LocalLine) and
  `isekai-companion-android-vX.Y.Z.apk` (ISEKAI Companion), each with its
  `.sha256`. (The chat app was
  `isekai-lmchat-android-vX.Y.Z.apk`, package `tools.isekai.lmchat`, up to
  v0.10.9 and
  `isekai-portal-android-vX.Y.Z.apk`, package `tools.isekai.portalclient`, up to
  v0.10.6.)
- Each APK: `sha256sum -c` passes, `apksigner verify --print-certs` shows
  `CN=Seera Networks` with certificate SHA-256 `d5fa8a89…33e6`, and
  `aapt dump badging` shows the tag's `versionName`.
- Companion's installer: `sha256sum -c` passes, and it installs on a Windows that
  has no Visual C++ runtime. **It is not signed**, so Windows warns whoever opens
  it: say so in the release's notes, until there is a certificate for it.
- The macOS zips: unzipped on a Mac, `codesign -dv --verbose=2 bin/portal-server`
  (and `bin/camera-server`) shows `Authority=Developer ID Application: …` and
  `flags=0x10000(runtime)`, and `spctl --assess --type execute -v` answers
  `accepted, source=Notarized Developer ID`. `scripts/sign-macos.sh` does both
  in CI and needs the five `MACOS_SIGNING_*` / `APPLE_NOTARY_*` secrets; without
  them the tag's macOS jobs fail rather than ship unsigned.
- crates.io lists the new versions, and the `Publishable` run on the publishing
  commit reads `6 would publish, 0 skipped, 0 broken`.
- **A new crate works from outside this repository**, which is the one thing
  none of the above covers: in an empty directory, `cargo add isekai-sdk` and
  build something that names a type from it. That is what catches a published
  crate that resolves but cannot be used -- and it is how `0.1.0` and `0.1.1`
  were each checked.

Then tell the team, with what changed for testers.
