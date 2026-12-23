# Ciphey for Claude

Three ways to install [`ciphey-mcp`](../README.md#use-ciphey-from-ai-assistants), Ciphey's MCP server, in Claude. It always runs on the user's computer.

| Folder | What it is | For |
| --- | --- | --- |
| `bundle/` | Builds `ciphey.mcpb`: the server for Linux, macOS and Windows in one file | Claude Desktop |
| `plugin/` | A plugin that downloads that file. The marketplace that lists it is [`.claude-plugin/marketplace.json`](../.claude-plugin/marketplace.json) | Claude Code |
| `directory-plugin/` | A plugin that starts a `ciphey-mcp` that is already installed | Anthropic's directory |

The directory gets its own plugin because of [its rules](https://claude.com/docs/plugins/pre-submission-checklist): no `.mcpb` files, no file over 5 MiB, and nothing that downloads a program. [docs/mcp-directory-submission.md](../docs/mcp-directory-submission.md) has the texts for the listing and the steps to submit it.

## Releases

The [Release Builds](../.github/workflows/release-builds.yml) workflow builds `ciphey-mcp` for every system, packs the bundle, installs it on each of them and calls all its tools, then uploads it all to the GitHub release. The [Release](../.github/workflows/release.yml) workflow calls it when a version tag is pushed. Start it by hand without a tag for a trial run: it stops before the upload and keeps the files as the run's artifacts.

With each new version of Ciphey, raise `version` and the address in `plugin/.claude-plugin/plugin.json`: Claude Code only downloads a bundle again when its address changes. `tests/claude_plugin.rs` fails until they match. `directory-plugin/` has a version of its own, to raise when something in that folder changes.

## Building the bundle by hand

With Node.js 22 or later, and the five binaries that `build.mjs` lists in `claude/bundle/binaries/`:

```sh
cd claude/bundle
npm ci --ignore-scripts
npm run bundle   # writes ciphey.mcpb
npm run check
```

Check the plugins with Claude Code:

```sh
claude plugin validate .
claude plugin validate claude/directory-plugin --strict --profile directory
```
