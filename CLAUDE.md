# Notes for Claude

- **Releases:** follow @RELEASING.md. Never push a `v*` tag until the version
  bump is merged and `cargo publish --dry-run -p channel-masque` passes. The
  crates are published by hand after the tag, by a crates.io owner.
- **Pull requests:** merged with **Squash and merge** only (the repo allows
  nothing else), and the squash commit message is the PR's title and
  description. So keep the description current: when the change grows or
  shifts, update it before the merge, written as the commit message for
  `main` (what changed, why, how it was tested).
