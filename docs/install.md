# Install Ciphey

```bash
pip install ciphey      # the ciphey command, and a Python module
cargo install ciphey    # or with Rust
```

On PyPI, Ciphey 6 replaces the Ciphey 5 that was written in Python: [what changed](python.md#coming-from-ciphey-5).

## Prebuilt binaries

Prebuilt binaries for Linux (x86_64), macOS (Intel and Apple silicon) and Windows (x86_64 and ARM64/aarch64) are on the [releases page](https://github.com/bee-san/Ciphey/releases/latest), each with a `.sha256` checksum.

## From source

To build from source, you need a Rust toolchain:

```bash
git clone https://github.com/bee-san/Ciphey
cd Ciphey
cargo build --release    # the binary is target/release/ciphey
```

## Nothing to install

- [The website](https://bee-san.github.io/Ciphey/) runs Ciphey in your browser.
- The Discord bot: join the [Discord server](https://characterdictionary.tokyo/discord), go to `#bots` and type `$ciphey <your text>`. You can also reply to a message with `$ciphey`. `/help` lists what else the bot can do.

## For your AI

[Set up the MCP server](mcp.md).
