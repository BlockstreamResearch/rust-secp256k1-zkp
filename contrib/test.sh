#!/bin/sh -ex

NO_STD_FEATURES="alloc hashes lowmemory rand serde"
FEATURES="$NO_STD_FEATURES global-context"

cargo --version
rustc --version

# Make all cargo invocations verbose
export CARGO_TERM_VERBOSE=true

# Pin dependencies as required if we are using MSRV toolchain.
if cargo --version | grep "1\.56"; then
    cargo update -p cc --precise 1.0.94
fi

# Defaults / sanity checks
cargo build --all
cargo test --all

if [ "$DO_FEATURE_MATRIX" = true ]; then
    cargo build --all --no-default-features
    cargo test --all --no-default-features
    cargo build --all --no-default-features --features="$NO_STD_FEATURES"
    cargo test --all --no-default-features --features="$NO_STD_FEATURES"

    # All features
    cargo build --all --no-default-features --features="$FEATURES"
    cargo test --all --features="$FEATURES"
    # Single features
    for feature in ${FEATURES}
    do
        cargo build --all --no-default-features --features="$feature"
        [ "$feature" = global-context ] || cargo test --all --no-default-features --features="$feature"
        [ "$feature" = alloc ] || cargo test --all --features="$feature"
    done

    # Other combos
    RUSTDOCFLAGS='--cfg=secp256k1_fuzz' RUSTFLAGS='--cfg=secp256k1_fuzz' cargo test --all
    RUSTDOCFLAGS='--cfg=secp256k1_fuzz' RUSTFLAGS='--cfg=secp256k1_fuzz' cargo test --all --features="$FEATURES"
    cargo test --all --features="rand serde"

    cargo test --all --all-features
    RUSTDOCFLAGS='--cfg=secp256k1_fuzz' RUSTFLAGS='--cfg=secp256k1_fuzz' cargo test --all --all-features
fi

# Docs
if [ "$DO_DOCS" = true ]; then
    cargo doc --all --no-default-features
    cargo doc --all --features="$FEATURES"
fi

# Address Sanitizer
if [ "$DO_ASAN" = true ]; then
    clang --version
    cargo clean
    CC='clang -fsanitize=address -fno-omit-frame-pointer'                                        \
    RUSTFLAGS='-Zsanitizer=address -Clinker=clang -Cforce-frame-pointers=yes'                    \
    ASAN_OPTIONS='detect_leaks=1 detect_invalid_pointer_pairs=1 detect_stack_use_after_return=1' \
    cargo test --lib --all --features="$FEATURES" -Zbuild-std --target x86_64-unknown-linux-gnu
fi

# Lint if told to
if [ "$DO_LINT" = true ]
then
    (
        cargo fmt --all -- --check
    )
fi

exit 0
