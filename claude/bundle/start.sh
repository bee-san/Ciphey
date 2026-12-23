#!/bin/sh
# Starts the ciphey-mcp binary for this system. A bundle's manifest can choose a command by
# operating system but not by processor. Windows has one binary, so it doesn't need this.
case "$(uname -s)-$(uname -m)" in
Darwin-arm64) system=macos-aarch64 ;;
Darwin-x86_64) system=macos-x86_64 ;;
Linux-aarch64) system=linux-aarch64 ;;
Linux-x86_64) system=linux-x86_64 ;;
*)
  echo "ciphey-mcp: this bundle has no binary for $(uname -s) on $(uname -m)" >&2
  exit 1
  ;;
esac
exec "${0%/*}/ciphey-mcp-$system" "$@"
