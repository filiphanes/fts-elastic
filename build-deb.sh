#!/bin/sh
# Build dovecot-elastic .deb packages for Debian 11 (bullseye) and
# Debian 12 (bookworm) using Docker.
#
# The plugin is a Dovecot loadable module: it must be built against the
# same Dovecot minor series that will load it. Debian 11 ships Dovecot
# 2.3.13, Debian 12 ships 2.3.19, so one binary package per distribution
# is produced. Artifacts (one .deb per distro plus a bare .so for manual
# "copy the file" installs) are written to ./dist/.
#
# The target architecture defaults to linux/amd64 (typical mail server);
# override with PLATFORM=linux/arm64 ./build-deb.sh
#
# Usage: ./build-deb.sh [bullseye|bookworm|all]   (default: all)
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PLATFORM=${PLATFORM:-linux/amd64}
mkdir -p "$ROOT/dist"

run_build() {
    distro=$1
    echo "=== building $distro ($PLATFORM) ==="
    docker run --rm -i \
        --platform "$PLATFORM" \
        -e "OWNER=$(id -u):$(id -g)" \
        -v "$ROOT:/src:ro" \
        -v "$ROOT/dist:/out" \
        "debian:$distro" /bin/sh -e /src/debian/docker-build.sh
}

case "${1:-all}" in
    all)
        run_build bullseye
        run_build bookworm
        ;;
    bullseye|bookworm)
        run_build "$1"
        ;;
    *)
        echo "usage: $0 [bullseye|bookworm|all]" >&2
        exit 1
        ;;
esac

echo "done, see $ROOT/dist/"
ls -l "$ROOT/dist/"
