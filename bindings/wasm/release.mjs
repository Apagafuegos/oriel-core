// Packs `dist` for a GitHub release: `node release.mjs --tag v0.1.1 --out <directory>`.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { ROOT, run } from "./tools.mjs";

const { tag, out } = parseArgs({
  options: { tag: { type: "string" }, out: { type: "string" } },
}).values;
if (tag === undefined || out === undefined) throw new Error("--tag and --out are required");

const { name, version } = JSON.parse(readFileSync(join(import.meta.dirname, "package.json"), "utf8"));
const workspace = /\[workspace\.package\]\nversion = "([^"]+)"/.exec(
  readFileSync(join(ROOT, "Cargo.toml"), "utf8"),
)?.[1];
if (tag !== `v${version}` || version !== workspace) {
  throw new Error(`${tag} does not match the package (${version}) and the workspace (${workspace})`);
}

const directory = resolve(out);
mkdirSync(directory, { recursive: true });
run("npm", ["pack", "--pack-destination", directory], { cwd: import.meta.dirname });
const file = `${name.replace("@", "").replace("/", "-")}-${version}.tgz`;
const sha256 = createHash("sha256").update(readFileSync(join(directory, file))).digest("hex");
writeFileSync(join(directory, "SHA256SUMS"), `${sha256}  ${file}\n`);
