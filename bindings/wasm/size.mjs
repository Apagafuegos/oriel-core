// The budget of the specification, for the file as a browser would download it.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

const LIMIT = 900_000;

const file = readFileSync(join(import.meta.dirname, "dist", "oriel_wasm_bg.wasm"));
const size = gzipSync(file, { level: 9 }).length;
console.log(`${size} of ${LIMIT} bytes with gzip, ${file.length} without`);
if (size > LIMIT) process.exit(1);
