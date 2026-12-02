# Signed transaction fixtures

Each fixture has three hex lines: canonical EIP-1559 signed transaction bytes,
Keccak transaction hash, recovered sender address. The chain ID is 31337.

Generated and independently recovered by Python eth-account 0.14.0 using
`python3 mempool/tests/fixtures/generate.py <test-output-directory>`. Generation is deterministic and
performs no network calls. The Rust tests consume the checked-in bytes without
requiring Python. Scalar keys 1, 2, and 3 are public test inputs embedded in the
generator; transaction keys and accounts are solely for the local chain.

Foundry `cast decode-transaction` independently matched all three recorded
hashes and sender addresses during fixture verification.
