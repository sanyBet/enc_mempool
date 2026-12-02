#!/usr/bin/env python3
"""Run the local fork commitment/reveal/execute experiment; report JSON to stdout."""
import argparse
import json
from pathlib import Path
import subprocess
import urllib.parse
import urllib.request

from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
CHAIN_ID = 31337
FORK_NUMBER = 22_000_000
FORK_HASH = "0xfc429da12e414c0e8348fd9bb760b1a118b4dcf73419f021d4ccc2c3b793e05c"


def calldata(signature, types=(), values=()):
    return "0x" + (keccak(text=signature)[:4] + encode(types, values)).hex()


class RPC:
    def __init__(self, url):
        parsed = urllib.parse.urlparse(url)
        if parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("scenario requires a local RPC")
        self.url = url
        self.sequence = 0

    def call(self, method, *params):
        self.sequence += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.sequence,
                           "method": method, "params": params}).encode()
        request = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.load(response)
        if "error" in result:
            raise RuntimeError(f"{method}: {result['error']}")
        return result["result"]

    def read(self, address, signature, output_types, input_types=(), values=()):
        data = self.call("eth_call", {"to": address,
                                    "data": calldata(signature, input_types, values)}, "latest")
        return decode(output_types, bytes.fromhex(data[2:]))


def compiled_bytecode():
    contract = Path(__file__).resolve().parents[1] / "contracts" / "Commitment.sol"
    request = {"language": "Solidity", "sources": {"Commitment.sol": {"content": contract.read_text()}},
               "settings": {"evmVersion": "cancun", "outputSelection": {"*": {"*": ["evm.bytecode.object"]}}}}
    output = subprocess.run(["solc", "--standard-json"], input=json.dumps(request),
                            capture_output=True, text=True, check=True)
    parsed = json.loads(output.stdout)
    errors = [error for error in parsed.get("errors", []) if error["severity"] == "error"]
    if errors:
        raise RuntimeError(errors)
    return parsed["contracts"]["Commitment.sol"]["Commitment"]["evm"]["bytecode"]["object"]


def signed_transaction(rpc, account, data, to=None, value=0, gas=200000):
    tx = {"type": 2, "chainId": CHAIN_ID,
          "nonce": int(rpc.call("eth_getTransactionCount", account.address, "latest"), 16),
          "maxPriorityFeePerGas": 1_000_000_000, "maxFeePerGas": 100_000_000_000,
          "gas": gas, "data": data, "value": value, "accessList": []}
    if to:
        tx["to"] = to
    return bytes(Account.sign_transaction(tx, account.key).raw_transaction)


def mine_transaction(rpc, raw):
    tx_hash = rpc.call("eth_sendRawTransaction", "0x" + raw.hex())
    rpc.call("evm_mine")
    receipt = rpc.call("eth_getTransactionReceipt", tx_hash)
    assert receipt is not None and int(receipt["status"], 16) == 1, receipt
    return receipt


def state(rpc, contract):
    return {"count": rpc.read(contract, "executionCount()", ["uint256"])[0],
            "rolling": rpc.read(contract, "rollingHash()", ["bytes32"])[0].hex(),
            "weth": rpc.read(WETH, "balanceOf(address)", ["uint256"], ["address"], [contract])[0]}


def audit(rpc, block_number, parent_hash, ordered_raw, senders, markers, amounts, before, contract):
    hashes = ["0x" + keccak(raw).hex() for raw in ordered_raw]
    block = rpc.call("eth_getBlockByNumber", hex(block_number), False)
    assert block["parentHash"] == parent_hash
    assert block["transactions"] == hashes, "block transaction order differs from commitment"
    receipts = []
    rolling = bytes.fromhex(before["rolling"])
    for index, (tx_hash, sender, marker, amount) in enumerate(zip(hashes, senders, markers, amounts)):
        receipt = rpc.call("eth_getTransactionReceipt", tx_hash)
        assert receipt["blockHash"] == block["hash"] and receipt["transactionHash"] == tx_hash
        assert int(receipt["status"], 16) == 1
        assert int(receipt["blockNumber"], 16) == block_number
        assert int(receipt["transactionIndex"], 16) == index
        assert receipt["from"].lower() == sender.lower()
        expected_event = "0x" + keccak(text="Executed(uint256,address,uint256)").hex()
        events = [log for log in receipt["logs"] if log["address"].lower() == contract.lower()
                  and log["topics"][0].lower() == expected_event]
        assert len(events) == 1
        assert decode(["uint256", "address", "uint256"], bytes.fromhex(events[0]["data"][2:])) == (
            marker, sender.lower(), amount)
        deposits = [log for log in receipt["logs"] if log["address"].lower() == WETH.lower()
                    and log["topics"][0] == "0x" + keccak(text="Deposit(address,uint256)").hex()]
        assert len(deposits) == 1
        assert deposits[0]["topics"][1][-40:].lower() == contract[2:].lower()
        assert int(deposits[0]["data"], 16) == amount
        rolling = keccak(rolling + bytes.fromhex(sender[2:]) + marker.to_bytes(32, "big"))
        receipts.append({"hash": tx_hash, "block": block_number, "index": index,
                         "status": int(receipt["status"], 16), "sender": sender, "marker": marker,
                         "weth_deposit_wei": amount, "raw_receipt": receipt})
    after = state(rpc, contract)
    assert after["count"] == before["count"] + 2
    assert after["weth"] == before["weth"] + sum(amounts)
    assert after["rolling"] == rolling.hex()
    return {"block_hash": block["hash"], "receipts": receipts, "before": before, "after": after}


def main():
    if not __debug__:
        raise RuntimeError("scenario requires Python assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", required=True)
    parser.add_argument("--bridge", required=True, type=Path)
    parser.add_argument("--member", required=True, type=Path)
    args = parser.parse_args()
    rpc = RPC(args.rpc)
    assert int(rpc.call("eth_chainId"), 16) == CHAIN_ID
    base = rpc.call("eth_getBlockByNumber", "latest", False)
    assert int(base["number"], 16) == FORK_NUMBER and base["hash"] == FORK_HASH, "unexpected fork origin"
    rpc.call("evm_setAutomine", False)
    code = rpc.call("eth_getCode", WETH, "latest")
    assert code != "0x", "fork is missing Ethereum mainnet WETH"
    accounts = [Account.from_key(keccak(text=f"enc-mempool/round3/local-only/{name}"))
                for name in ("a", "b", "c")]
    owner = Account.from_key(keccak(text="enc-mempool/round3/local-only/owner"))
    for account in accounts + [owner]:
        rpc.call("anvil_setBalance", account.address, hex(10**20))
    deployed = mine_transaction(rpc, signed_transaction(rpc, owner, "0x" + compiled_bytecode(), gas=1500000))
    contract = to_checksum_address(deployed["contractAddress"])
    amounts = [10**15, 2*10**15, 3*10**15]
    raws = [signed_transaction(rpc, account, calldata("execute(uint256)", ["uint256"], [i+1]),
                               contract, amounts[i]) for i, account in enumerate(accounts)]
    b_nonce = int(rpc.call("eth_getTransactionCount", accounts[1].address, "latest"), 16)
    bridge = subprocess.Popen([str(args.bridge.resolve()), str(args.member.resolve())],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        bridge.stdin.write(" ".join(raw.hex() for raw in raws) + "\n")
        bridge.stdin.flush()
        tokens = bridge.stdout.readline().split()
        assert len(tokens) == 3 and all(len(token) == 64 for token in tokens), tokens
        selected = [bytes.fromhex(tokens[2]), bytes.fromhex(tokens[0])]
        for raw in raws:
            assert rpc.call("eth_getTransactionByHash", "0x" + keccak(raw).hex()) is None
        committed = mine_transaction(rpc, signed_transaction(rpc, owner,
            calldata("commit(bytes32,bytes32)", ["bytes32", "bytes32"], selected), contract))
        n = int(committed["blockNumber"], 16)
        commit_block = rpc.call("eth_getBlockByNumber", hex(n), False)
        assert commit_block["hash"] == committed["blockHash"]
        assert commit_block["transactions"] == [committed["transactionHash"]]
        observed = rpc.read(contract, "orderedCommitment()", ["bytes32", "bytes32"])
        assert list(observed) == selected
        assert rpc.read(contract, "committedAt()", ["uint256"])[0] == n
        event = "0x" + keccak(text="Committed(bytes32,bytes32)").hex()
        logs = [log for log in committed["logs"] if log["topics"][0] == event]
        assert len(logs) == 1 and decode(["bytes32", "bytes32"], bytes.fromhex(logs[0]["data"][2:])) == observed
        before = state(rpc, contract)
        assert before["count"] == 0 and before["weth"] == 0
        snapshot = rpc.call("evm_snapshot")
        bridge.stdin.write(" ".join(item.hex() for item in observed) + "\n")
        bridge.stdin.flush()
        recovered = [bytes.fromhex(raw) for raw in bridge.stdout.readline().split()]
        assert recovered == [raws[2], raws[0]], "recovered bytes differ from submitted signatures"
        bridge.stdin.close()
        assert bridge.wait(timeout=30) == 0
        for raw in reversed(recovered):
            rpc.call("eth_sendRawTransaction", "0x" + raw.hex())
        rpc.call("evm_mine")
        # Independently validate the reversed branch, including state, before rejecting its order.
        negative = audit(rpc, n+1, committed["blockHash"], list(reversed(recovered)),
                         [accounts[0].address, accounts[2].address],
                         [1, 3], [amounts[0], amounts[2]], before, contract)
        try:
            audit(rpc, n+1, committed["blockHash"], recovered, [accounts[2].address, accounts[0].address],
                  [3, 1], [amounts[2], amounts[0]], before, contract)
        except AssertionError as error:
            rejection = str(error)
        else:
            raise AssertionError("reversed execution was not detected")
        assert rpc.call("evm_revert", snapshot)
        assert state(rpc, contract) == before
        for raw in recovered:
            rpc.call("eth_sendRawTransaction", "0x" + raw.hex())
        rpc.call("evm_mine")
        positive = audit(rpc, n+1, committed["blockHash"], recovered, [accounts[2].address, accounts[0].address],
                         [3, 1], [amounts[2], amounts[0]], before, contract)
        b_hash = "0x" + keccak(raws[1]).hex()
        assert rpc.call("eth_getTransactionByHash", b_hash) is None
        assert int(rpc.call("eth_getTransactionCount", accounts[1].address, "latest"), 16) == b_nonce
        assert negative["after"]["rolling"] != positive["after"]["rolling"]
        negative["audit_error"] = rejection
        print(json.dumps({"fork_base": {"number": int(base["number"],16), "hash":base["hash"],
              "weth_code_hash": "0x"+keccak(bytes.fromhex(code[2:])).hex()},
              "contract": contract, "commit_block": n, "commit_tx": committed["transactionHash"],
              "commit_receipt": committed,
              "commit_block_hash": committed["blockHash"],
              "envelopes_by_label": dict(zip(["A", "B", "C"], tokens)),
              "ordered_envelopes": [item.hex() for item in observed],
              "revealed_after_commit": True, "unselected_b_absent": True,
              "unselected_b": {"hash": b_hash, "sender": accounts[1].address, "nonce_before": b_nonce,
                               "nonce_after": int(rpc.call("eth_getTransactionCount", accounts[1].address, "latest"), 16)},
              "positive": positive, "negative_replay": negative}, indent=2))
    finally:
        if bridge.poll() is None:
            if not bridge.stdin.closed:
                bridge.stdin.close()
            bridge.wait(timeout=30)


if __name__ == "__main__":
    main()
