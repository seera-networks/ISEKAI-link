#!/usr/bin/env bash
#
# Sign a macOS bundle with the company's Developer ID and notarize it.
#
#   scripts/sign-macos.sh <bundle-dir>
#
# `<bundle-dir>` is what `bundle-apps.sh` made: `bin/` and `lib/` beside the
# launchers. Run it after that script and before the bundle is archived.
#
# **Why.** `bundle-apps.sh` signs ad hoc, which is enough to run on the machine
# that built it and not enough for anyone who downloads it: the browser marks
# the zip as quarantined, and Gatekeeper refuses a quarantined binary that is
# neither signed with a Developer ID nor notarized ("cannot be opened because
# the developer cannot be verified"). Every tester then has to clear the flag
# by hand. Signed and notarized, it just runs.
#
# **What is signed.** Every Mach-O under `lib/` first, then `bin/`, because a
# signature covers what is nested inside it and the libraries are what the
# binaries load. Each one gets the hardened runtime (`--options runtime`) and a
# secure timestamp, both of which notarization requires. With the hardened
# runtime the loader only accepts libraries signed by the same team, which is
# why the libraries are re-signed here rather than left with `bundle-apps.sh`'s
# ad-hoc signature.
#
# **Entitlements.** The hardened runtime turns off whatever a binary does not
# ask for, the camera included. A binary that needs one carries
# `packaging/macos/<app>.entitlements`, found by name like the systemd units
# are, so `camera-server` gets the camera and nothing else asks for anything.
#
# **Notarization ticket.** A ticket cannot be stapled to a bare binary or a zip,
# only to an app, a disk image or an installer package. So none is stapled:
# Gatekeeper looks the signature up with Apple the first time the binary runs,
# which needs the network once. The archive submitted here is only the carrier;
# Apple records each binary by its code hash, so the zip a release job builds
# from the same signed files passes too.
#
# Inputs, from the environment (GitHub secrets in CI):
#
#   MACOS_SIGNING_CERT_P12        the Developer ID Application certificate and
#                                 its private key, as a base64 .p12
#   MACOS_SIGNING_CERT_PASSWORD   the .p12's password
#   APPLE_NOTARY_KEY_P8           App Store Connect API key (.p8 text)
#   APPLE_NOTARY_KEY_ID           its key ID
#   APPLE_NOTARY_ISSUER_ID        the issuer ID shown above the key list
#
# **Missing secrets.** On a `v*` tag this fails: a release is what people
# download, and an unsigned one is the problem this exists to remove. Anywhere
# else it says so and leaves the bundle as it is, so a fork or a manual run
# without the secrets still builds.
set -euo pipefail

usage='usage: sign-macos.sh <bundle-dir>'
stage=${1:?${usage}}
[ -d "${stage}/bin" ] || { echo "${stage}/bin not found: run bundle-apps.sh first" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || { echo "sign-macos.sh runs on macOS only" >&2; exit 1; }
entitlements_dir="$(cd "$(dirname "$0")/.." && pwd)/packaging/macos"

required=(MACOS_SIGNING_CERT_P12 MACOS_SIGNING_CERT_PASSWORD
          APPLE_NOTARY_KEY_P8 APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID)
absent=()
for var in "${required[@]}"; do
    [ -n "${!var:-}" ] || absent+=("${var}")
done
if [ ${#absent[@]} -gt 0 ]; then
    case "${GITHUB_REF:-}" in
    refs/tags/v*)
        echo "::error::cannot sign the macOS release: ${absent[*]} not set" >&2
        exit 1
        ;;
    esac
    echo "::warning::macOS bundle left unsigned (ad hoc): ${absent[*]} not set"
    exit 0
fi

work=$(mktemp -d)
keychain="${work}/signing.keychain-db"
keychain_password=$(uuidgen)
# The keychain holds the private key, so it goes on every exit, and the search
# list is put back the way it was found.
original_keychains=$(security list-keychains -d user | tr -d '"')
cleanup() {
    # shellcheck disable=SC2086 # one keychain path per word, none with spaces
    security list-keychains -d user -s ${original_keychains} >/dev/null 2>&1 || true
    security delete-keychain "${keychain}" >/dev/null 2>&1 || true
    rm -rf "${work}"
}
trap cleanup EXIT

# ------------------------------------------------------------- Keychain
printf '%s' "${MACOS_SIGNING_CERT_P12}" | base64 --decode > "${work}/cert.p12"
security create-keychain -p "${keychain_password}" "${keychain}"
# No auto-lock: a slow notarization must not find the key locked halfway.
security set-keychain-settings "${keychain}"
security unlock-keychain -p "${keychain_password}" "${keychain}"
security import "${work}/cert.p12" -k "${keychain}" \
    -P "${MACOS_SIGNING_CERT_PASSWORD}" -T /usr/bin/codesign >/dev/null
rm -f "${work}/cert.p12"
# Without this, codesign stops at a dialog asking to use the key, which on a
# runner nobody will ever click.
security set-key-partition-list -S apple-tool:,apple: -s \
    -k "${keychain_password}" "${keychain}" >/dev/null
# shellcheck disable=SC2086
security list-keychains -d user -s "${keychain}" ${original_keychains}

# Found rather than configured: the certificate names the team, so nothing else
# has to repeat it.
identity=$(security find-identity -v -p codesigning "${keychain}" \
    | awk -F'"' '/Developer ID Application/{print $2; exit}')
[ -n "${identity}" ] || { echo "no Developer ID Application identity in the .p12" >&2; exit 1; }
echo "signing as: ${identity}"

# ---------------------------------------------------------------- Sign
sign() {
    local f=$1 args=(--force --options runtime --timestamp --sign "${identity}" --keychain "${keychain}")
    local ent
    ent="${entitlements_dir}/$(basename "${f}").entitlements"
    if [ -f "${ent}" ]; then
        args+=(--entitlements "${ent}")
        echo "  $(basename "${f}") (with $(basename "${ent}"))"
    fi
    codesign "${args[@]}" "${f}"
}

echo "signing libraries:"
shopt -s nullglob
for f in "${stage}"/lib/*.dylib; do
    sign "${f}"
done
echo "signing binaries:"
for f in "${stage}"/bin/*; do
    sign "${f}"
done

# Strict, so a library left with its ad-hoc signature fails here rather than as
# "code signature invalid" on someone's Mac.
for f in "${stage}"/lib/*.dylib "${stage}"/bin/*; do
    codesign --verify --strict --verbose=1 "${f}"
done

# ------------------------------------------------------------- Notarize
printf '%s' "${APPLE_NOTARY_KEY_P8}" > "${work}/notary.p8"
carrier="${work}/$(basename "${stage}").zip"
ditto -c -k --keepParent "${stage}" "${carrier}"

# **An hour, not the few minutes it usually takes.** The team's first
# submissions (2026-12-07) took 28 minutes for portal and over 30 for the
# camera apps, and a wait that runs out fails the job while Apple goes on and
# accepts the files anyway. The jobs' own timeouts leave room for it.
echo "submitting to Apple for notarization (usually minutes, up to an hour)"
notary=(--key "${work}/notary.p8" --key-id "${APPLE_NOTARY_KEY_ID}" --issuer "${APPLE_NOTARY_ISSUER_ID}")
result=$(xcrun notarytool submit "${carrier}" "${notary[@]}" --wait --timeout 60m --output-format json)
echo "${result}"
id=$(printf '%s' "${result}" | plutil -extract id raw -o - - 2>/dev/null || true)
status=$(printf '%s' "${result}" | plutil -extract status raw -o - - 2>/dev/null || true)
if [ "${status}" != Accepted ]; then
    # The log is where Apple says which file and why; the status alone does not.
    [ -n "${id}" ] && xcrun notarytool log "${id}" "${notary[@]}" || true
    echo "notarization was not accepted (status: ${status:-unknown})" >&2
    exit 1
fi

# What a downloader's Mac will decide, asked of the files themselves.
# `--type execute` only judges apps and answers "does not seem to be an app"
# for a command-line tool however it is signed; `open` with the primary
# signature is the form that reads a bare binary's notarization.
for f in "${stage}"/bin/*; do
    spctl --assess --type open --context context:primary-signature --verbose=2 "${f}" 2>&1 || true
done
echo "signed and notarized: ${stage}"
