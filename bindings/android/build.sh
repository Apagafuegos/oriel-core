#!/usr/bin/env bash
# Builds the library for phones and emulators, and the Kotlin file that belongs to it.
#   build.sh           both processor types, needs ANDROID_NDK_ROOT on an x86-64 machine
#   build.sh --kotlin  only the Kotlin file
set -euo pipefail
cd "$(dirname "$0")/../.."

out=bindings/android/build/core
min_sdk=29
rm -rf "$out"

# The names of the interface come from an unstripped library, so not from a release build.
cargo build --locked -p oriel-uniffi
cargo run --locked -q -p oriel-uniffi --features bindgen --bin uniffi-bindgen -- \
  generate --library target/debug/liboriel_uniffi.so --language kotlin --no-format --out-dir "$out/kotlin"
[[ "${1:-}" == --kotlin ]] && exit

: "${ANDROID_NDK_ROOT:?}"
tools="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin"
export PATH="$tools:$PATH" AR="$tools/llvm-ar" RANLIB="$tools/llvm-ranlib"

build() {
  local target=$1 abi=$2
  local cc="$tools/$target$min_sdk-clang" name=${target//-/_}
  local linker="CARGO_TARGET_${name^^}_LINKER"
  env "CC_$name=$cc" "$linker=$cc" \
    cargo build --locked --release -p oriel-uniffi --lib --target "$target"
  install -D "target/$target/release/liboriel_uniffi.so" "$out/jni/$abi/liboriel_uniffi.so"
}
build aarch64-linux-android arm64-v8a
build x86_64-linux-android x86_64
