#!/bin/sh
# Runs inside a debian:bullseye / debian:bookworm container (see build-deb.sh).
# Installs build dependencies, builds the binary package and copies the
# resulting .deb (and the bare plugin .so) to /out.
set -eux

export DEBIAN_FRONTEND=noninteractive

PKGS="build-essential debhelper dh-autoreconf autoconf automake libtool dovecot-dev libjson-c-dev"

# Stale mirror indexes on oldstable/LTS make apt reference package versions
# that no longer exist in the pool (404), and updates/security suites can be
# skewed against the release suite (exact-version deps on libc6-dev etc.).
BASE_SUITE=$(. /etc/os-release && echo "$VERSION_CODENAME")

# EOL releases: live mirrors of the base suite become inconsistent once the
# release is archived; archive.debian.org carries a frozen, self-consistent
# copy (its security suite still receives ELTS updates).
case "$BASE_SUITE" in
    buster|bullseye)
        cat > /etc/apt/sources.list <<EOF
deb http://archive.debian.org/debian $BASE_SUITE main
deb http://archive.debian.org/debian-security $BASE_SUITE-security main
EOF
        rm -f /etc/apt/sources.list.d/*.sources
        echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99archive
        ;;
esac

drop_extra_suites() {
    if [ -f /etc/apt/sources.list ]; then
        sed -i -e '/security/d' -e "/${BASE_SUITE}-updates/d" /etc/apt/sources.list
    fi
    for f in /etc/apt/sources.list.d/*.sources; do
        [ -f "$f" ] || continue
        if grep -q "security\|${BASE_SUITE}-updates" "$f"; then
            awk 'BEGIN { RS = ""; ORS = "\n\n" } $0 !~ /security/ { print }' "$f" > "$f.new" \
                && cat "$f.new" > "$f" && rm -f "$f.new"
            sed -i "s/ ${BASE_SUITE}-updates//" "$f"
        fi
    done
}

apt-get update
if ! apt-get install -y --no-install-recommends $PKGS; then
    drop_extra_suites
    apt-get update
    apt-get install -y --no-install-recommends $PKGS
fi

rm -rf /build
cp -a /src /build
cd /build
rm -rf .git dist

# one source package builds for several distributions; make the binary
# package version carry the target distribution so artifacts never clash
sed -i '1s/(\([^)+]*\))/(\1+'"$BASE_SUITE"')/' debian/changelog

dpkg-buildpackage -us -uc -b

cp ../dovecot-elastic_*.deb /out/
cp src/.libs/lib21_fts_elastic_plugin.so \
    "/out/lib21_fts_elastic_plugin.so.$(. /etc/os-release && echo "$VERSION_CODENAME").$(dpkg --print-architecture)"
chown -R "$OWNER" /out || true
