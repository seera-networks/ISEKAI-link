#!/usr/bin/env bash
# Would the publishable crates still publish?
#
# **The failure this exists for is invisible everywhere else.** `cargo publish`
# strips the `path` from a dependency and keeps the version, so a crate that
# builds here against a submodule's newer code can be published against an older
# release of the same crate from crates.io — and nothing says so until the
# release. #442 was that: a submodule gained `ConnectionEvent::TlsHandshakeInfo`
# without bumping its version, the workspace build was green on every platform,
# and `cargo publish` would have failed on an API that is not in the version the
# published manifest asks for.
#
# So this runs the real thing, verification included, for each publishable crate.
#
# **Three ways a dry run fails, and only one is a problem.**
#
# 1. Right after a version bump the crates ask each other for a version nobody
#    has published yet, and cargo says so while *preparing* the package:
#
#        error: failed to prepare local package for uploading
#          candidate versions found which didn't match: 0.10.5
#          location searched: crates.io index
#
#    That is the publishing order waiting its turn.
#
# 2. The package builds against a sibling whose *published* copy is older than
#    this tree -- which is every cross-crate change, from the moment it lands
#    until the next release publishes the lower crate first:
#
#        error[E0433]: cannot find `handshake` in `isekai_p2p_core`
#        error: failed to verify package tarball
#
#    #448 was that, and it is the same waiting: `RELEASING.md` step 3 publishes
#    `isekai-p2p-core` before `isekai-p2p`, so the release fixes it by doing
#    what it already does. Reporting it as broken would leave `main` red for
#    most of every cycle, which teaches people to stop reading this job.
#
# 3. The package builds against something **outside** this repository that the
#    published manifest asks for and does not have:
#
#        error[E0599]: no variant named `TlsHandshakeInfo` found for enum
#                      `msquic_async::ConnectionEvent`
#
#    #442 was that, and no ordering of our own publishes fixes it. **This is
#    the one that fails the job**, and the one this guard exists for.
#
# The second and third are told apart by whether the compiler names a crate of
# this repository's other than the one being published. The names come from
# `cargo metadata`, so a crate added later is covered without this script being
# edited.
#
# **And the limit, because a guard trusted past its reach is worse than none.**
# While the second condition holds, the third is invisible: rustc stops at the
# sibling's missing item and never reaches the call that would fail against the
# external crate. Reproducing #442's state on a tree that also had #448's
# cross-crate change showed exactly that -- two `cannot find handshake` errors
# and no sign of `TlsHandshakeInfo`, so this script said "skipped" where it
# would have said "broken" a day earlier.
#
# What that leaves is a guard that sees everything **when the siblings are
# current**, which is the tree at a release: the version-bump commit and
# everything pushed after step 3. #442 landed on such a tree and would have
# been caught. Mid-cycle, this job answers the narrower question of whether
# anything is broken *beyond* what the next release already fixes.
set -uo pipefail

# **Colour off, because this script reads its own output.** On a runner cargo
# writes `\e[1m\e[91merror[E0433]\e[0m: …`, so a pattern anchored on `error`
# matches nothing -- which is how the first version of the sibling check passed
# locally, where the output goes to a file uncoloured, and classified every
# sibling failure as broken in CI.
export CARGO_TERM_COLOR=never

cd "$(dirname "$0")/../../rust" || exit 1

# Bottom-up, the order they are published in: a skip early on explains the
# skips after it.
crates=(channel-masque isekai-stats isekai-p2p-core isekai-link-utils isekai-p2p isekai-sdk)
failed=0
skipped=0

# Every crate of this repository, underscored the way rustc spells them in an
# error. `--no-deps` so this is only ours.
siblings=$(cargo metadata --format-version 1 --no-deps |
    python3 -c 'import json,sys; print("\n".join(p["name"].replace("-","_") for p in json.load(sys.stdin)["packages"]))')

# Does the compiler blame a sibling rather than something outside the repo?
blames_a_sibling() {
    local log=$1 publishing=${2//-/_}
    while IFS= read -r name; do
        [ "$name" = "$publishing" ] && continue
        # `error[E…]` anywhere on the line rather than at its start: belt and
        # braces against anything else that might prefix it later.
        grep -E 'error(\[E[0-9]+\])?:' "$log" | grep -q "\b$name\b" && return 0
    done <<<"$siblings"
    return 1
}

for crate in "${crates[@]}"; do
    log=$(mktemp)
    if cargo publish --dry-run -p "$crate" >"$log" 2>&1; then
        echo "::notice::$crate would publish"
    elif grep -q 'failed to prepare local package for uploading' "$log" &&
        grep -q 'location searched: crates.io index' "$log"; then
        # Its own siblings are not on crates.io at this version yet.
        echo "::notice::$crate skipped: a crate it depends on is not published at this version yet"
        skipped=$((skipped + 1))
    elif grep -q 'failed to verify package tarball' "$log" && blames_a_sibling "$log" "$crate"; then
        # A sibling's published copy is older than this tree. Step 3 publishes
        # it first, so the next release is the fix.
        echo "::notice::$crate skipped: it uses something newer than a sibling's published version; the next release publishes that one first"
        grep -oE 'error\[E[0-9]+\]: .*' "$log" | sed 's/^/    /' | head -3
        skipped=$((skipped + 1))
    else
        echo "::error::$crate would NOT publish"
        # The whole log, because the interesting line is a compiler error
        # somewhere inside the verification build rather than at the end.
        sed 's/^/    /' "$log"
        failed=$((failed + 1))
    fi
    rm -f "$log"
done

echo "checked ${#crates[@]}: $((${#crates[@]} - failed - skipped)) would publish, $skipped skipped, $failed broken"
exit $((failed > 0))
