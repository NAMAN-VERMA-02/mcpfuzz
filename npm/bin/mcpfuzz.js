#!/usr/bin/env node
// Starts the mcpfuzz binary for this computer. Nothing is downloaded and there is no install script.
const { spawnSync } = require("node:child_process");
const { existsSync } = require("node:fs");
const { join } = require("node:path");

const platform = `${process.platform}-${process.arch}`;
const binary = join(__dirname, platform, process.platform === "win32" ? "mcpfuzz.exe" : "mcpfuzz");
if (!existsSync(binary)) {
  console.error(`mcpfuzz: no binary for ${platform}. With Go installed: go install github.com/NAMAN-VERMA-02/mcpfuzz/cmd/mcpfuzz@latest`);
  process.exit(3);
}
const { status, error } = spawnSync(binary, process.argv.slice(2), { stdio: "inherit" });
if (error) console.error(`mcpfuzz: ${error.message}`);
process.exit(status ?? 3);
