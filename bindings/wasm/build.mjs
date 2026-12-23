// Compiles `oriel-wasm` and writes the optimized package to `dist`.

import { rmSync } from "node:fs";
import { join } from "node:path";
import { ROOT, run, wasmBindgen, wasmOpt } from "./tools.mjs";

const TARGET = "wasm32-unknown-unknown";
const DIST = join(import.meta.dirname, "dist");
/** Its own directory, because the flags differ from those of `cargo check`. */
const BUILD = join(ROOT, "target", "wasm");

const [bindgen, opt] = [wasmBindgen(), await wasmOpt()];
run("cargo", ["build", "--release", "--locked", "-p", "oriel-wasm", "--target", TARGET], {
  env: {
    ...process.env,
    CARGO_TARGET_DIR: BUILD,
    CARGO_PROFILE_RELEASE_LTO: "fat",
    // The names of enabled features have to reach `wasm-opt`, which removes the rest.
    CARGO_PROFILE_RELEASE_STRIP: "none",
    // Paths of the machine that builds would otherwise end up in panic messages.
    RUSTFLAGS: `-C target-feature=+simd128 --remap-path-prefix=${ROOT}=/oriel-core/ --remap-path-prefix=${process.env.CARGO_HOME ?? join(process.env.HOME, ".cargo")}=/cargo`,
  },
});
rmSync(DIST, { recursive: true, force: true });
const compiled = join(BUILD, TARGET, "release", "oriel_wasm.wasm");
run(bindgen, ["--target", "web", "--remove-name-section", "--out-dir", DIST, compiled]);
const wasm = join(DIST, "oriel_wasm_bg.wasm");
run(opt, ["-Oz", "--strip-debug", "--strip-producers", wasm, "-o", wasm]);
