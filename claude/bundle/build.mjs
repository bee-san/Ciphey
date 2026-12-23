// Builds ciphey.mcpb: the ciphey-mcp binary of every system, the manifest and the icon.
// Put the files listed in BINARIES into binaries/, next to this script; ciphey.mcpb is written
// next to it too. The version comes from Cargo.toml.

import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { packExtension } from "@anthropic-ai/mcpb/cli";

const BINARIES = [
  "ciphey-mcp-linux-aarch64",
  "ciphey-mcp-linux-x86_64",
  "ciphey-mcp-macos-aarch64",
  "ciphey-mcp-macos-x86_64",
  "ciphey-mcp-windows-x86_64.exe",
];
const LICENCES = ["LICENSE", "NOTICE", "src/bin/ciphey-mcp/fonts/DejaVuSansMono-LICENSE.txt", "src/bin/ciphey-mcp/fonts/NotoSans-LICENSE.txt"];

const here = import.meta.dirname;
const repository = resolve(here, "../..");
const version = /^version = "(.+)"$/m.exec(readFileSync(join(repository, "Cargo.toml"), "utf8"))[1];

const stage = mkdtempSync(join(tmpdir(), "ciphey-mcpb-"));
try {
  const manifest = JSON.parse(readFileSync(join(here, "manifest.json"), "utf8"));
  writeFileSync(join(stage, "manifest.json"), JSON.stringify({ ...manifest, version }, null, 2));
  copyFileSync(join(here, "../directory-plugin/logo.png"), join(stage, "icon.png"));
  for (const path of LICENCES) copyFileSync(join(repository, path), join(stage, path.split("/").at(-1)));

  const server = join(stage, "server");
  mkdirSync(server);
  copyFileSync(join(here, "start.sh"), join(server, "start.sh"));
  for (const name of BINARIES) copyFileSync(join(here, "binaries", name), join(server, name));
  // The bundle keeps these modes. CI's artifacts lose them.
  for (const name of ["start.sh", ...BINARIES]) chmodSync(join(server, name), 0o755);

  // The official tool's `mcpb pack`: it validates the manifest first
  if (!(await packExtension({ extensionPath: stage, outputPath: join(here, "ciphey.mcpb") }))) process.exitCode = 1;
} finally {
  rmSync(stage, { recursive: true, force: true });
}
