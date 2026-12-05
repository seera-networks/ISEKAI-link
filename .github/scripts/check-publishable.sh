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
# **Two ways a dry run fails, and only one is a problem.** Right after a version
# bump the crates ask each other for a version nobody has published yet, and
# cargo says so while *preparing* the package:
#
#     error: failed to prepare local package for uploading
#       candidate versions found which didn't match: 0.10.5
#       location searched: crates.io index
#
# That is the publishing order waiting its turn, not a fault, so it is reported
# and skipped. A crate that packages and then fails to build is the other kind:
#
#     error: failed to verify package tarball
#
# and that is what fails this job.
set -uo pipefail

cd "$(dirname "$0")/../../rust" || exit 1

# Bottom-up, the order they are published in: a skip early on explains the
# skips after it.
crates=(channel-masque isekai-p2p-core isekai-link-utils isekai-p2p isekai-sdk)
failed=0
skipped=0

for crate in "${crates[@]}"; do
    log=$(mktemp)
    if cargo publish --dry-run -p "$crate" >"$log" 2>&1; then
        echo "::notice::$crate would publish"
    elif grep -q 'failed to prepare local package for uploading' "$log" &&
        grep -q 'location searched: crates.io index' "$log"; then
        # Its own siblings are not on crates.io at this version yet.
        echo "::notice::$crate skipped: a crate it depends on is not published at this version yet"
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
