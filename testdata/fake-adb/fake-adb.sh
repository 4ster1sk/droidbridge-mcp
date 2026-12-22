#!/bin/sh
# Reusable fake adb launcher. Prefers a compiled sibling binary, otherwise
# builds the Go helper in this directory into $HOME/.fake-adb-bin.
set -eu

dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -x "$dir/fake-adb" ]; then
	exec "$dir/fake-adb" "$@"
fi

home=${HOME:-/tmp}
mkdir -p "$home"
cached="$home/.fake-adb-bin"
if [ ! -x "$cached" ] || [ "$dir/main.go" -nt "$cached" ]; then
	go_bin=""
	for candidate in /usr/local/go/bin/go /usr/lib/go/bin/go /usr/bin/go /opt/go/bin/go /opt/hostedtoolcache/go/*/x64/bin/go; do
		if [ -x "$candidate" ]; then
			go_bin=$candidate
			break
		fi
	done
	if [ -z "$go_bin" ]; then
		go_bin=$(command -v go 2>/dev/null || true)
	fi
	if [ -z "$go_bin" ]; then
		echo "fake-adb: go toolchain not found" >&2
		exit 127
	fi
	tmp="$cached.$$"
	(cd "$dir" && "$go_bin" build -o "$tmp" .) >/dev/null 2>&1
	mv -f "$tmp" "$cached"
fi
exec "$cached" "$@"
