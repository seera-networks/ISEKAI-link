#!/usr/bin/env bash
# Does the tag's version match the manifests?
#
# **v0.10.3 and v0.10.4 went out with the manifests still at 0.10.2**, and
# nothing noticed: the Android APK takes its version from the tag
# (`-PportalVersion`), so the release looked right, and the crates were never
# published at those numbers at all. #435 caught up as 0.10.5, and
# `RELEASING.md` step 1 is the procedure this checks was followed.
#
# Two versions have to match the tag, and one deliberately must not:
#
#   rust/Cargo.toml                   package.version -- the workspace's
#   rust/portal-client-ffi/Cargo.toml version         -- its own workspace, so
#                                                       the bump above does not
#                                                       reach it and it is
#                                                       edited by hand
#   rust/isekai-sdk/Cargo.toml        version         -- NOT checked. The facade
#                                                       keeps its own 0.1.x
#                                                       line on purpose
#                                                       (docs/p2p_sdk_design.md
#                                                       §4.3)
#
# Compared as strings after the leading `v`, so a pre-release tag would have to
# carry its suffix in the manifests too. There has never been one; if there is,
# this is the line to think about rather than the one to delete.
set -uo pipefail

tag="${1:?usage: check-tag-version.sh vX.Y.Z}"
want="${tag#v}"

cd "$(dirname "$0")/../.." || exit 1

read_version() {
    # The first `version = "..."` of the file's own `[package]`/`[workspace]`
    # table, which is what both of these are. `grep -m1` rather than a TOML
    # parser because the alternative is a dependency for two lines.
    grep -m1 -E '^(package\.)?version = "' "$1" | sed -E 's/.*= "([^"]+)".*/\1/'
}

failed=0
for manifest in rust/Cargo.toml rust/portal-client-ffi/Cargo.toml; do
    got=$(read_version "$manifest")
    if [ -z "$got" ]; then
        # **Not the same thing as a wrong version**, and saying so matters: if
        # `portal-client-ffi` ever joins the parent workspace and takes
        # `version.workspace = true`, like every other member already has, its
        # version becomes correct by inheritance while this grep finds nothing.
        # Blaming a missing bump then would point at the wrong thing entirely.
        echo "::error file=$manifest::$manifest has no literal version line for this check to read. If it now inherits one, this script needs to know that."
        failed=1
    elif [ "$got" = "$want" ]; then
        echo "::notice::$manifest is $got, which is $tag"
    else
        echo "::error file=$manifest::$manifest says $got, but the tag is $tag ($want). RELEASING.md step 1 is the bump this is missing."
        failed=1
    fi
done

# **The eight pins under `[workspace.dependencies]`, which step 1 also bumps.**
# Without this the check passes a release that moved `package.version` and left
# the pins behind -- and that publishes, because a stale `^0.10.5` still
# matches 0.10.6. It is only silent while the bump stays inside one minor: the
# first 0.10 -> 0.11 would publish `isekai-p2p 0.11.0` asking for
# `channel-masque ^0.10.5`, which resolves to the old line, and the crate would
# be built against a transport it never saw.
#
# The entries are this repository's own crates: a `path` that is not under
# `submodules/`. The three forks are pinned by path too -- `msquic-async`,
# `h3-util`, `axum-h3` -- and their versions are upstream's, with no reason to
# be the tag's. Matching on the path rather than on a list of names is what
# keeps a sixth crate from being missed when somebody adds one.
while IFS= read -r line; do
    name=${line%% *}
    pin=$(printf '%s' "$line" | sed -E 's/.*version = "([^"]+)".*/\1/')
    if [ "$pin" = "$want" ]; then
        echo "::notice::[workspace.dependencies] $name is pinned at $pin"
    else
        echo "::error file=rust/Cargo.toml::[workspace.dependencies] $name is pinned at $pin, but the tag is $tag ($want). RELEASING.md step 1 bumps these with package.version."
        failed=1
    fi
done < <(grep -E '^[a-z0-9-]+ = \{ version = "[^"]+", path = "' rust/Cargo.toml |
    grep -v 'path = "\.\./submodules/')

exit $failed
