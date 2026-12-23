import { execFileSync, spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { initSync } from "@oriel/core-wasm";

const ROOT = new URL("../../../", import.meta.url).pathname;

initSync({ module: readFileSync(new URL("../dist/oriel_wasm_bg.wasm", import.meta.url)) });

export const vectors = JSON.parse(
  readFileSync(`${ROOT}test-vectors/canonical_v1.json`, "utf8"),
);

/**
 * Starts the native side of the protocols (`examples/peer.rs`). Returns a function that sends a
 * command and resolves with the byte arrays of the answer.
 */
export function startPeer(test) {
  execFileSync("cargo", ["build", "--quiet", "--locked", "-p", "oriel-wasm", "--example", "peer"], {
    cwd: ROOT,
    stdio: "inherit",
  });
  const target = process.env.CARGO_TARGET_DIR ?? `${ROOT}target`;
  const peer = spawn(`${target}/debug/examples/peer`, { stdio: ["pipe", "pipe", "inherit"] });
  const lines = createInterface({ input: peer.stdout })[Symbol.asyncIterator]();
  test.after(() => peer.kill());
  return async (command, ...inputs) => {
    peer.stdin.write(`${[command, ...inputs.map((it) => Buffer.from(it).toString("hex"))].join(" ")}\n`);
    const { value, done } = await lines.next();
    if (done) throw new Error(`The peer stopped at ${command}`);
    return value.split(" ").map((word) => new Uint8Array(Buffer.from(word, "hex")));
  };
}
