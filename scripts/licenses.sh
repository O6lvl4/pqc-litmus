#!/usr/bin/env bash
# Prints the license texts of everything that is built into the pqc-litmus
# executable: this repository, Go itself, and the modules the command imports.
# The release workflow puts the output into each archive as
# pqc-litmus-licenses.txt. GOOS and GOARCH choose which executable it is for.
#
#   $ scripts/licenses.sh > pqc-litmus-licenses.txt
set -euo pipefail
cd "$(dirname "$0")/.."

rule="================================================================================"
section() {
  printf '%s\n%s\n%s\n\n' "$rule" "$1" "$rule"
  cat "$2"
  printf '\n\n'
}

# Every module that has a package in the build, with the folder it was read from.
modules=$(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/pqc-litmus | sort -u)
[ -n "$modules" ] || { echo "no modules were listed" >&2; exit 1; }

printf 'The pqc-litmus executable contains the software listed below.\nEach part is followed by its license.\n\n\n'
section "pqc-litmus (https://github.com/O6lvl4/pqc-litmus)" LICENSE
section "Go $(go env GOVERSION | sed 's/^go//'), its standard library and runtime (https://go.dev)" "$(go env GOROOT)/LICENSE"
while read -r path version dir; do
  section "$path $version" "$dir/LICENSE"
done <<< "$modules"
