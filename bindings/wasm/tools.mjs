// Fetches the two build tools at fixed versions into `target/tools`, so that a build does not
// depend on what is installed.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const ROOT = new URL("../..", import.meta.url).pathname;
const TOOLS = join(ROOT, "target", "tools");

const BINARYEN = "version_134.a";
/** SHA-256 of the archives, by system. */
const ARCHIVES = {
  "arm64-linux": ["aarch64-linux", "9dee1c7735f4aaff2a18bd62b6087147f49dff66e709de436ffa7560a208c4df"],
  "x64-linux": ["x86_64-linux", "1d36402f83ccef82f7d53ed5cc4a1f55b73b4e9e141e469397cdcdc33d46f6dd"],
};

export const run = (command, args, options = {}) =>
  execFileSync(command, args, { cwd: ROOT, stdio: "inherit", ...options });

/** `wasm-bindgen` has to be the very version that the crate was compiled with. */
export function wasmBindgen() {
  const lock = readFileSync(join(ROOT, "Cargo.lock"), "utf8");
  const [, version] = /name = "wasm-bindgen"\nversion = "([^"]+)"/.exec(lock) ?? [];
  const path = join(TOOLS, "bin", "wasm-bindgen");
  const isCurrent =
    existsSync(path) && execFileSync(path, ["--version"], { encoding: "utf8" }).includes(version);
  if (!isCurrent) {
    const root = ["--root", TOOLS, "--force"];
    run("cargo", ["install", "wasm-bindgen-cli", "--locked", "--version", version, ...root]);
  }
  return path;
}

export async function wasmOpt() {
  const directory = join(TOOLS, `binaryen-${BINARYEN}`);
  const path = join(directory, "bin", "wasm-opt");
  if (existsSync(path)) return path;
  const system = `${process.arch}-${process.platform}`;
  const [name, sha256] = ARCHIVES[system] ?? [];
  if (name === undefined) throw new Error(`No wasm-opt for ${system} is pinned`);
  const file = `binaryen-${BINARYEN}-${name}.tar.gz`;
  const url = `https://github.com/WebAssembly/binaryen/releases/download/${BINARYEN}/${file}`;
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  const archive = Buffer.from(await response.arrayBuffer());
  const actual = createHash("sha256").update(archive).digest("hex");
  if (actual !== sha256) throw new Error(`${file} has the checksum ${actual}`);
  mkdirSync(TOOLS, { recursive: true });
  writeFileSync(join(TOOLS, file), archive);
  run("tar", ["xzf", join(TOOLS, file), "-C", TOOLS]);
  return path;
}
