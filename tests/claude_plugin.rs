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

/// The skill is in both plugins, as a file in each: the directory takes no symbolic links.
#[test]
fn both_plugins_have_the_same_skill_and_it_names_every_tool() {
    let skill = include_str!("../claude/plugin/skills/ciphey/SKILL.md");
    let directory = include_str!("../claude/directory-plugin/skills/ciphey/SKILL.md");
    assert_eq!(skill, directory);

    let bundle: Value = from_str(include_str!("../claude/bundle/manifest.json")).unwrap();
    for tool in bundle["tools"].as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        assert!(skill.contains(&format!("`{name}`")), "{name}");
    }
}
