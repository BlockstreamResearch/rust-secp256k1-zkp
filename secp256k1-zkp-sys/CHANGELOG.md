# 0.10.2 - 2026-12-03

- Fix `no_std` builds: only enable `secp256k1-sys/std` when the `std` feature is enabled

# 0.10.1 - 2024-10-24

- Fix compilation on target wasm32-unknown-unknown

# 0.10.0 - 2024-07-09

- Update upstream to 6152622613fdf1c5af6f31f74c427c4e9ee120ce

# 0.9.1 - 2023-01-03

- Many changes; restart CHANGELOG.

# 0.2.0 - 2021-01-06

- Completely replaced with https://github.com/comit-network/rust-secp256k1-zkp/ which has
  bindings for generators, pedersen commitments and range proofs

# 0.1.0 - 2019-06-03

- Initial release with bindings to Schnorr signatures
