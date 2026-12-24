#!/usr/bin/env bash
# Installs the ciphey package in the directory $1 (a wheel, or an sdist, which pip then builds)
# into a new venv of the `python` on PATH, and runs the tests with it.
set -euo pipefail
dist=$(cd "$1" && pwd)
tests=$(cd "$(dirname "$0")" && pwd)
venv=$(mktemp -d)/venv
python -m venv "$venv"
bin=$venv/bin
[[ -d $bin ]] || bin=$venv/Scripts
"$bin/python" --version
"$bin/python" -m pip install --quiet --disable-pip-version-check "$dist"/ciphey-*
"$bin/python" -m pip list --disable-pip-version-check
# Outside the checkout, so that `ciphey` is the installed package
cd "$(dirname "$venv")"
"$bin/python" "$tests/test_ciphey.py" --verbose
