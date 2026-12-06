#!/usr/bin/env bash
# Tests packaging/install/openvibes-agent-install's own steps (#154): it
# carries exactly the OpenVIBES packages key, picks the one package for its
# system from SHA256SUMS, and takes a package only with a good signature by
# the pinned key. The whole install runs in the platform's integration test.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
I=$ROOT/packaging/install/openvibes-agent-install
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $1"; exit 1; }

# The key it carries is the packages key, byte for byte.
diff <(sh "$I" --packages-key) "$ROOT/packaging/rpm/openvibes-packages.gpg" >/dev/null ||
    fail "the installer's key differs from packaging/rpm/openvibes-packages.gpg"

# One package per family and architecture.
z=0000000000000000000000000000000000000000000000000000000000000000
cat > "$T/SUMS" <<SUMS
$z  openvibes-agent-0.3.1-1.fc44.x86_64.rpm
$z  openvibes-agent_0.3.1-1_amd64.deb
$z  openvibes-agent_0.3.1-1_amd64.deb.sig
$z  openvibes-agent-0.3.1-1-x86_64.pkg.tar.zst
$z  openvibes-agent-0.3.1-1-x86_64.pkg.tar.zst.sig
$z  openvibes-agent-0.3.1-x64.msi
$z  openvibes-agent-install
SUMS
[[ $(sh "$I" --pick "$T/SUMS" rpm x86_64) == openvibes-agent-0.3.1-1.fc44.x86_64.rpm ]] || fail "rpm pick"
[[ $(sh "$I" --pick "$T/SUMS" deb x86_64) == openvibes-agent_0.3.1-1_amd64.deb ]] || fail "deb pick"
[[ $(sh "$I" --pick "$T/SUMS" arch x86_64) == openvibes-agent-0.3.1-1-x86_64.pkg.tar.zst ]] || fail "arch pick"
! sh "$I" --pick "$T/SUMS" rpm aarch64 >/dev/null || fail "an aarch64 pick from x86_64 packages"
echo "$z  openvibes-agent-0.2.0-1.fc44.x86_64.rpm" >> "$T/SUMS"
! sh "$I" --pick "$T/SUMS" rpm x86_64 >/dev/null || fail "two RPMs, one picked"

# Signatures: the pinned key's only.
export GNUPGHOME=$T/gnupg; mkdir -m 0700 "$GNUPGHOME"
key() { # NAME → fingerprint; public key in $T/NAME.pub
    gpg --batch --quiet --passphrase '' --quick-gen-key "$1 <$1@example.invalid>" rsa2048 sign 1d 2>/dev/null
    fpr=$(gpg --with-colons --list-secret-keys "$1@example.invalid" | awk -F: '$1=="fpr"{print $10; exit}')
    gpg --armor --export "$fpr" > "$T/$1.pub"; echo "$fpr"
}
GOOD=$(key good); OTHER=$(key other)
printf 'package bytes' > "$T/pkg"
gpg --batch --quiet -u "$GOOD" --detach-sign -o "$T/good.sig" "$T/pkg"
gpg --batch --quiet -u "$OTHER" --detach-sign -o "$T/other.sig" "$T/pkg"
signed() { OPENVIBES_PACKAGES_KEY=$T/good.pub OPENVIBES_KEY_FINGERPRINT=$GOOD GNUPGHOME= sh "$I" --signed "$@"; }
signed "$T/pkg" "$T/good.sig" || fail "a good signature was refused"
! signed "$T/pkg" "$T/other.sig" || fail "a signature by another key passed"
printf 'changed bytes' > "$T/pkg"
! signed "$T/pkg" "$T/good.sig" || fail "a changed package passed"
echo "test-agent-install: all checks passed"
