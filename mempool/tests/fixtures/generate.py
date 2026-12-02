"""Regenerate local-only EIP-1559 fixtures with eth-account 0.14.0.

The public scalar keys below are deterministic test inputs for local chains. This script performs
no RPC or transaction submission.
"""
import argparse
from pathlib import Path
from eth_account import Account

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output_directory", type=Path)
output_directory = parser.parse_args().output_directory
output_directory.mkdir(parents=True, exist_ok=True)

for index, name in enumerate(("a", "b", "c"), start=1):
    account = Account.from_key(index.to_bytes(32, "big"))
    transaction = {
        "type": 2,
        "chainId": 31337,
        "nonce": 0,
        "maxPriorityFeePerGas": 1_000_000_000,
        "maxFeePerGas": 2_000_000_000,
        "gas": 21_000,
        "to": "0x1111111111111111111111111111111111111111",
        "value": index * 1000,
        "data": b"",
        "accessList": [],
    }
    signed = Account.sign_transaction(transaction, account.key)
    assert Account.recover_transaction(signed.raw_transaction) == account.address
    (output_directory / f"{name}.txt").write_text(
        f"{signed.raw_transaction.hex()}\n{signed.hash.hex()}\n"
        f"{account.address[2:].lower()}\n"
    )
