# Set up Ciphey's MCP server

`ciphey-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server, so an AI assistant can identify and decode text with Ciphey. It runs on your computer.

If your AI can run commands (Claude Code, Codex, Kiro and friends), paste this to it:

```text
Install the Ciphey MCP server for me:
https://github.com/bee-san/Ciphey/blob/master/docs/mcp.md
```

Otherwise, find your app below:

- [Claude Desktop](#claude-desktop)
- [Claude Code](#claude-code)
- [Codex](#codex)
- [Kiro](#kiro)
- [Other clients](#other-clients)
- [Install `ciphey-mcp`](#install-ciphey-mcp), which all but the first two need
- [Check that it works](#check-that-it-works)

## Steps for an AI assistant

1. Work out which app you are running in, and follow only its section below. If you can't tell, ask the user.
2. If you can't run commands or edit files on the user's computer, say so, and give them the steps to do themselves. In Claude Desktop that is one download.
3. If the section needs `ciphey-mcp`, [install it](#install-ciphey-mcp) first and use the full path of the program.
4. Add Ciphey for this user, for all projects, unless they asked for one project. Keep every other MCP server that is already set up.
5. Run the [check](#check-that-it-works).
6. Tell the user what you installed and where, and that they have to start a new session (or restart the app) before the tools show up.

No step needs `sudo`, an account or an API key.

## Claude Desktop

Download [`ciphey.mcpb`](https://github.com/bee-san/Ciphey/releases/latest/download/ciphey.mcpb) and open it with Claude Desktop, or drag it into the window. It has everything in it, for macOS and Windows.

To use a `ciphey-mcp` you [installed yourself](#install-ciphey-mcp), open Settings → Developer → Edit Config, add it to `claude_desktop_config.json`, then restart Claude Desktop. Use the full path printed by `which ciphey-mcp` (`where ciphey-mcp` on Windows, for example `C:\\Users\\you\\.cargo\\bin\\ciphey-mcp.exe`), because Claude Desktop may not see your shell's `PATH`.

```json
{
  "mcpServers": {
    "ciphey": {
      "command": "/Users/you/.cargo/bin/ciphey-mcp"
    }
  }
}
```

## Claude Code

The plugin has everything in it, for Linux, macOS and Windows. In a shell:

```sh
claude plugin marketplace add bee-san/Ciphey
claude plugin install ciphey@ciphey
```

Or, typed into Claude Code itself:

```
/plugin install ciphey --marketplace bee-san/Ciphey
```

It also has a [skill](../claude/plugin/skills/ciphey/SKILL.md) that tells Claude when to use Ciphey and how to read its answers.

To use a `ciphey-mcp` you [installed yourself](#install-ciphey-mcp) instead of the plugin:

```sh
claude mcp add --scope user ciphey -- "$HOME/.local/bin/ciphey-mcp"
```

## Codex

[Install `ciphey-mcp`](#install-ciphey-mcp), then:

```sh
codex mcp add ciphey -- "$HOME/.local/bin/ciphey-mcp"
```

That adds lines like these to `~/.codex/config.toml`, which the Codex CLI, its IDE extension and the ChatGPT desktop app share.

```toml
[mcp_servers.ciphey]
command = "/home/you/.local/bin/ciphey-mcp"
```

## Kiro

[Install `ciphey-mcp`](#install-ciphey-mcp), then:

```sh
kiro-cli mcp add --name ciphey --command "$HOME/.local/bin/ciphey-mcp"
```

Or add the entry [below](#other-clients) to `~/.kiro/settings/mcp.json` (all projects) or `.kiro/settings/mcp.json` (one project).

## Other clients

[Install `ciphey-mcp`](#install-ciphey-mcp). Most MCP clients take the same `mcpServers` entry: a stdio server started by `ciphey-mcp` with no arguments. Use the full path, because an app may not see your shell's `PATH`.

```json
{
  "mcpServers": {
    "ciphey": {
      "command": "/home/you/.local/bin/ciphey-mcp",
      "args": []
    }
  }
}
```

Clients that install servers from the [MCP registry](https://registry.modelcontextprotocol.io) find Ciphey as `io.github.bee-san/ciphey`.

The skill of the Claude Code plugin works in every agent that supports [Agent Skills](https://agentskills.io). This adds it to the project you are in (Node.js 22 or later):

```sh
npx skills add bee-san/Ciphey
```

## Install `ciphey-mcp`

The [latest release](https://github.com/bee-san/Ciphey/releases/latest) has it for these systems, each with a `.sha256` checksum:

| System | File |
| --- | --- |
| Linux, x86_64 | `ciphey-mcp-linux-x86_64.tar.gz` |
| Linux, ARM64 | `ciphey-mcp-linux-aarch64.tar.gz` |
| macOS, Apple silicon | `ciphey-mcp-macos-aarch64.tar.gz` |
| macOS, Intel | `ciphey-mcp-macos-x86_64.tar.gz` |
| Windows, x86_64 | `ciphey-mcp-windows-x86_64.zip` |

On Linux and macOS, this downloads the right one, checks it and puts it in `~/.local/bin`:

```sh
os=linux; sum="sha256sum -c"
[ "$(uname -s)" = Darwin ] && os=macos sum="shasum -a 256 -c"
arch=x86_64
case "$(uname -m)" in arm64|aarch64) arch=aarch64 ;; esac
file="ciphey-mcp-$os-$arch.tar.gz"
cd "$(mktemp -d)" &&
curl -fsSLO "https://github.com/bee-san/Ciphey/releases/latest/download/$file" &&
curl -fsSLO "https://github.com/bee-san/Ciphey/releases/latest/download/$file.sha256" &&
$sum "$file.sha256" &&
tar xzf "$file" ciphey-mcp &&
mkdir -p "$HOME/.local/bin" &&
mv ciphey-mcp "$HOME/.local/bin/" &&
"$HOME/.local/bin/ciphey-mcp" --version
```

On Windows, download the `.zip`, unpack it and keep `ciphey-mcp.exe` somewhere it can stay, such as `%LOCALAPPDATA%\Programs\ciphey`. That full path is the command.

Or build it with Cargo, which puts it in `~/.cargo/bin`. It's behind the `mcp` feature, so the normal `ciphey` build doesn't include it:

```sh
cargo install ciphey --features mcp --bin ciphey-mcp
```

## Check that it works

First, the list of your client's servers should have `ciphey`: `claude mcp list` in Claude Code, `codex mcp list` in Codex, `kiro-cli mcp list` in Kiro.

Then start a new session and ask:

```text
Use Ciphey to decode aGVsbG8gdGhlcmUgZ2VuZXJhbA==
```

The answer is `hello there general`, by Base64.

If the tools are there but nothing answers, check that `ciphey-mcp --version` prints a version, and that the client has its full path.

## Good to know

- What it can do: [the tools and their answers](mcp-tools.md). `guard` needs Ciphey 0.14 or later.
- Some models refuse some decoding requests, with Ciphey or without. In [our agent benchmark](agent-benchmark.md#refusals), 28% of 4,476 sessions with three Claude models ended in a refusal by the provider's safeguards. [The website](https://bee-san.github.io/Ciphey/) has no model in between, so paste the text there instead.
- Chats on a website, such as claude.ai, can't start a program on your computer, so this doesn't work there.
- Privacy: `ciphey-mcp` makes no network connections, writes no files and collects nothing. Your assistant's provider still sees your chat. The full [privacy policy](https://bee-san.github.io/Ciphey/privacy.html) covers the rest.
