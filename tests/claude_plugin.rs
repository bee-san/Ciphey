//! Claude Code downloads the MCP server from the address in `claude/plugin`, and only does so
//! again when that address changes. So it names a version, which has to be raised with
//! Ciphey's. (Not in the crate, like `claude/` itself.)

use serde_json::{from_str, Value};

#[test]
fn the_claude_code_plugin_installs_this_version() {
    let manifest = include_str!("../claude/plugin/.claude-plugin/plugin.json");
    let manifest: Value = from_str(manifest).expect("plugin.json is JSON");
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(manifest["version"], version);
    assert_eq!(
        manifest["mcpServers"],
        format!("https://github.com/bee-san/Ciphey/releases/download/v{version}/ciphey.mcpb")
    );
}
