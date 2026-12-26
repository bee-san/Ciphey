# Ciphey's docs

## Using it

- [Install](install.md): pip, Cargo, prebuilt binaries, from source, Discord
- [Command line](command-line.md): options, cribs, JSON for scripts
- [Python](python.md): the `ciphey` package on PyPI, and coming from Ciphey 5
- [Rust library](library.md), and its [API on docs.rs](https://docs.rs/ciphey)
- [MCP server](mcp.md): set it up in Claude, Codex, Kiro and other clients. [Its tools and their answers](mcp-tools.md)
- [What it can read](decoders.md): all 136 decoders, and the formats it recognises
- [Guard](guard.md): check a message for hidden instructions, secrets and commands before an AI model reads it
- [Good to know](limits.md): what it gets wrong, and what helps

## How it works

- [Overview](ares_overview.md) and [architecture](ares_architecture.md)
- [The A* search](astar.md)
- [Plaintext detection](plaintext-detection.md): every checker and threshold, the quadgram model, the benchmark and its numbers
- [Invisible characters](invisible_characters.md)
- [WebAssembly](wasm.md): what the library does differently there, and how to test it

## How good is it?

- [Speed](benchmarks.md), with a [comparison with Python Ciphey 5.14](benchmarks.md#against-python-ciphey-514)
- [End-to-end benchmark](benchmark-e2e.md): accuracy and speed on a frozen corpus of 376 inputs, compared with Ciphey 0.12.0, Python Ciphey and CyberChef Magic, and the quick check decoder PRs run
- [Agent benchmark](agent-benchmark.md): how many of those inputs language models read by themselves and with Ciphey's MCP tools

## The project

- [Contributing](CONTRIBUTING.md)
- [Credits, AI use and licence](credits.md)
- [Privacy policy](https://bee-san.github.io/Ciphey/privacy.html)
- [Packaging Ciphey](package-managers.md) for a package manager, and [submitting it to Claude's directory](mcp-directory-submission.md)
- [Introducing Ares](https://skerritt.blog/introducing-ares/), the blog post about the Rust rewrite (it was called Ares before it became Ciphey)
- [Ciphey 2 documentation](https://broadleaf-angora-7db.notion.site/Ciphey2-32d5eea5d38b40c5b95a9442b4425710) on Notion
- [Discord](https://characterdictionary.tokyo/discord)
