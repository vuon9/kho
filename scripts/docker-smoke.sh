#!/bin/sh
# Runs the Linux system package providers inside real Debian and Fedora
# containers, against the tools' own output rather than a table.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

(cd "$root" && GOOS=linux GOARCH="$(go env GOARCH)" go build -o "$work/kho" .)

run() {
	image=$1
	shift
	docker run --rm --network none -v "$work/kho:/kho:ro" "$image" /kho "$@"
}

run debian:bookworm-slim list > "$work/debian.json"
grep -q '"source": "dpkg"' "$work/debian.json" || {
	echo "debian: kho list did not read dpkg" >&2
	exit 1
}
if grep -q '"source": "dnf"' "$work/debian.json"; then
	echo "debian: kho list offered dnf" >&2
	exit 1
fi

run fedora:latest list > "$work/fedora.json"
grep -q '"source": "dnf"' "$work/fedora.json" || {
	echo "fedora: kho list did not read dnf" >&2
	exit 1
}
if grep -q '"source": "dpkg"' "$work/fedora.json"; then
	echo "fedora: kho list offered dpkg" >&2
	exit 1
fi

run fedora:latest check --json > "$work/fedora-check.json"
grep -q '"reason": "dnf has no security advisories here' "$work/fedora-check.json" || {
	echo "fedora: check did not name the coverage gap without advisories" >&2
	exit 1
}

# Online, so dnf can read Fedora's own advisories.
docker run --rm -v "$work/kho:/kho:ro" fedora:latest /kho check --json > "$work/fedora-online.json" || [ $? -eq 3 ]
if grep -q '"reason": "dnf has no security advisories here' "$work/fedora-online.json"; then
	echo "fedora: check did not read Fedora's advisories" >&2
	exit 1
fi
