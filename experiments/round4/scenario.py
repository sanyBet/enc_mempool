#!/usr/bin/env python3
"""Measure authenticated reveal and local fork execution; emit complete JSON evidence."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time

from eth_abi import decode
from eth_account import Account
from eth_utils import keccak, to_checksum_address

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("round3", ROOT / "fork/tests/scenario.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
RPC, calldata, sign, mine, state = base.RPC, base.calldata, base.signed_transaction, base.mine_transaction, base.state


def millis(start):
    return (time.perf_counter() - start) * 1000


def compile_contract():
    text = (Path(__file__).parent / "Commitment.sol").read_text()
    request = {"language": "Solidity", "sources": {"Commitment.sol": {"content": text}},
               "settings": {"evmVersion": "cancun", "outputSelection": {"*": {"*": ["evm.bytecode.object"]}}}}
    proc = subprocess.run(["solc", "--standard-json"], input=json.dumps(request), text=True,
                          capture_output=True, check=True)
    data = json.loads(proc.stdout)
    errors = [error for error in data.get("errors", []) if error["severity"] == "error"]
    assert not errors, errors
    return data["contracts"]["Commitment.sol"]["Commitment4"]["evm"]["bytecode"]["object"]


class Bridge:
    def __init__(self, binary, member, l, t, b):
        started = time.perf_counter()
        self.proc = subprocess.Popen([str(binary.resolve()), str(member.resolve()), str(l), str(t), str(b)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.startup = self.read()
        assert self.startup["ready"]
        self.startup["wall_startup_ms"] = millis(started)

    def read(self):
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"bridge exited with status {self.proc.poll()}")
        result = json.loads(line)
        if "error" in result:
            raise RuntimeError(result["error"])
        return result

    def call(self, **command):
        self.proc.stdin.write(json.dumps(command) + "\n")
        self.proc.stdin.flush()
        return self.read()

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait(timeout=30)
        assert self.proc.returncode == 0


def commit(rpc, owner, contract, tokens):
    receipt = mine(rpc, sign(rpc, owner, calldata("commit(bytes32[])", ["bytes32[]"],
                         [[bytes.fromhex(x) for x in tokens]]), contract, gas=1200000))
    height = int(receipt["blockNumber"], 16)
    block = rpc.call("eth_getBlockByNumber", hex(height), False)
    assert block["hash"] == receipt["blockHash"]
    assert block["transactions"] == [receipt["transactionHash"]]
    observed = rpc.read(contract, "orderedCommitment()", ["bytes32[]"])[0]
    assert list(observed) == [bytes.fromhex(x) for x in tokens]
    assert rpc.read(contract, "committedAt()", ["uint256"])[0] == height
    event_topic = "0x" + keccak(text="Committed(bytes32[])").hex()
    logs = [log for log in receipt["logs"] if log["address"].lower() == contract.lower()
            and log["topics"][0] == event_topic]
    assert len(logs) == 1
    assert list(decode(["bytes32[]"], bytes.fromhex(logs[0]["data"][2:]))[0]) == list(observed)
    return receipt, [x.hex() for x in observed]


def execute_and_audit(rpc, contract, receipt, recovered, indexes, accounts, amounts, before):
    for raw in recovered:
        assert rpc.call("eth_sendRawTransaction", "0x" + raw.hex()) == "0x" + keccak(raw).hex()
    rpc.call("evm_mine")
    height = int(receipt["blockNumber"], 16) + 1
    block = rpc.call("eth_getBlockByNumber", hex(height), False)
    assert block["parentHash"] == receipt["blockHash"]
    hashes = ["0x" + keccak(raw).hex() for raw in recovered]
    assert block["transactions"] == hashes
    rolling = bytes.fromhex(before["rolling"])
    receipts = []
    for position, i in enumerate(indexes):
        tx = rpc.call("eth_getTransactionReceipt", hashes[position])
        assert tx["status"] == "0x1" and tx["blockHash"] == block["hash"]
        assert int(tx["transactionIndex"], 16) == position and int(tx["blockNumber"], 16) == height
        assert tx["from"].lower() == accounts[i].address.lower()
        events = [log for log in tx["logs"] if log["address"].lower() == contract.lower()
                  and log["topics"][0] == "0x" + keccak(text="Executed(uint256,address,uint256)").hex()]
        assert len(events) == 1
        assert decode(["uint256", "address", "uint256"], bytes.fromhex(events[0]["data"][2:])) == (
            i + 1, accounts[i].address.lower(), amounts[i])
        deposits = [log for log in tx["logs"] if log["address"].lower() == base.WETH.lower()
                    and log["topics"][0] == "0x" + keccak(text="Deposit(address,uint256)").hex()]
        assert len(deposits) == 1 and int(deposits[0]["data"], 16) == amounts[i]
        assert deposits[0]["topics"][1][-40:].lower() == contract[2:].lower()
        rolling = keccak(rolling + bytes.fromhex(accounts[i].address[2:]) + (i + 1).to_bytes(32, "big"))
        receipts.append(tx)
    after = state(rpc, contract)
    assert after["count"] == before["count"] + len(indexes)
    assert after["weth"] == before["weth"] + sum(amounts[i] for i in indexes)
    assert after["rolling"] == rolling.hex()
    return {"block": height, "block_hash": block["hash"], "receipts": receipts,
            "before": before, "after": after, "execution_gas": sum(int(tx["gasUsed"], 16) for tx in receipts)}


def raw_batch(rpc, contract, accounts, amounts, count):
    return [sign(rpc, accounts[i], calldata("execute(uint256)", ["uint256"], [i+1]), contract, amounts[i])
            for i in range(count)]


def main():
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", required=True)
    parser.add_argument("--bridge", required=True, type=Path)
    parser.add_argument("--member", required=True, type=Path)
    parser.add_argument("--samples", type=int, default=5)
    args = parser.parse_args()
    assert args.samples > 0
    rpc = RPC(args.rpc)
    origin = rpc.call("eth_getBlockByNumber", "latest", False)
    assert int(origin["number"], 16) == base.FORK_NUMBER and origin["hash"] == base.FORK_HASH
    assert int(rpc.call("eth_chainId"), 16) == base.CHAIN_ID
    rpc.call("evm_setAutomine", False)
    owner = Account.from_key(keccak(text="enc-mempool/round4/owner"))
    accounts = [Account.from_key(keccak(text=f"enc-mempool/round4/local/{i}")) for i in range(17)]
    amounts = [(i+1)*10**12 for i in range(17)]
    for account in accounts + [owner]:
        rpc.call("anvil_setBalance", account.address, hex(10**20))
    deployed = mine(rpc, sign(rpc, owner, "0x" + compile_contract(), gas=2000000))
    contract = to_checksum_address(deployed["contractAddress"])
    checkpoint = rpc.call("evm_snapshot")
    results, registrations = [], []
    label = 0
    for l, t in [(3, 2), (7, 2), (7, 5)]:
        bridge = Bridge(args.bridge, args.member, l, t, 16)
        registrations.append({"L": l, "T": t, "B": 16, **bridge.startup})
        try:
            for count in [2, 8, 16]:
                for sample in range(args.samples):
                    label += 1
                    assert rpc.call("evm_revert", checkpoint)
                    checkpoint = rpc.call("evm_snapshot")
                    excluded_nonce = int(rpc.call("eth_getTransactionCount", accounts[count].address, "latest"), 16)
                    started = time.perf_counter()
                    raws = raw_batch(rpc, contract, accounts, amounts, count+1)
                    signing_ms = millis(started)
                    stage = time.perf_counter()
                    sealed = bridge.call(op="seal", batch=label, raw=[raw.hex() for raw in raws])
                    seal_wall_ms = millis(stage)
                    indexes = list(reversed(range(count)))
                    requested = [sealed["tokens"][i] for i in indexes]
                    commit_started = time.perf_counter()
                    receipt, observed = commit(rpc, owner, contract, requested)
                    observed_at = time.perf_counter()
                    commit_ms = (observed_at - commit_started) * 1000
                    before = state(rpc, contract)
                    reveal_started = time.perf_counter()
                    opened = bridge.call(op="open", tokens=observed)
                    reveal_wall_ms = millis(reveal_started)
                    released_at = time.perf_counter()
                    commit_to_reveal_ms = (released_at - commit_started) * 1000
                    assert opened["quorum"] and opened["verified"]
                    assert opened["raw"] == [raws[i].hex() for i in indexes]
                    assert opened["unselected_unchanged"] and opened["retained_count"] == 1
                    pending = rpc.call("txpool_status")
                    assert int(pending["pending"], 16) == 0 and int(pending["queued"], 16) == 0
                    execution_started = time.perf_counter()
                    recovered = [bytes.fromhex(raw) for raw in opened["raw"]]
                    execution = execute_and_audit(rpc, contract, receipt, recovered, indexes, accounts, amounts, before)
                    execution_ms = millis(execution_started)
                    total_ms = millis(started)
                    excluded = "0x" + keccak(raws[count]).hex()
                    assert excluded not in [r["transactionHash"] for r in execution["receipts"]]
                    assert int(rpc.call("eth_getTransactionCount", accounts[count].address, "latest"), 16) == excluded_nonce
                    results.append({"L": l, "T": t, "B": 16, "K": count, "sample": sample,
                                    "batch_label": label, "signing_ms": signing_ms, "seal_wall_ms": seal_wall_ms,
                                    "commit_observation_ms": commit_ms, "reveal_wall_ms": reveal_wall_ms,
                                    "execution_and_audit_ms": execution_ms, "total_ms": total_ms,
                                    "commit_to_reveal_ms": commit_to_reveal_ms,
                                    "observed_to_reveal_ms": (released_at - observed_at) * 1000,
                                    "crypto": {key: value for key, value in opened.items() if key != "raw"},
                                    "wallet_crypto": {key: value for key, value in sealed.items() if key != "tokens"},
                                    "commit_receipt": receipt, "execution": execution,
                                    "unselected_hash": excluded, "unselected_nonce": excluded_nonce})
                    print(f"measured L={l} T={t} K={count} sample={sample+1}/{args.samples}", file=sys.stderr)
        finally:
            bridge.close()

    assert rpc.call("evm_revert", checkpoint)
    checkpoint = rpc.call("evm_snapshot")
    branches = {}
    for case, l, old_released in [("post_reveal",3,True), ("pre_reveal",3,False),
                                  ("post_reveal_disjoint_quorum",7,True)]:
        assert rpc.call("evm_revert", checkpoint)
        checkpoint = rpc.call("evm_snapshot")
        bridge = Bridge(args.bridge, args.member, l, 2, 16)
        try:
            raws = raw_batch(rpc, contract, accounts, amounts, 3)
            sealed = bridge.call(op="seal", batch=9999, raw=[raw.hex() for raw in raws])
            precommit = rpc.call("evm_snapshot")
            old_receipt, observed = commit(rpc, owner, contract, [sealed["tokens"][2], sealed["tokens"][0]])
            old_plaintext = []
            if old_released:
                opened = bridge.call(op="open", tokens=observed)
                assert opened["quorum"] and opened["raw"] == [raws[2].hex(), raws[0].hex()]
                old_plaintext = opened["raw"]
            assert rpc.call("evm_revert", precommit)
            new_receipt, replacement = commit(rpc, owner, contract, [sealed["tokens"][1], sealed["tokens"][0]])
            assert old_receipt["blockHash"] != new_receipt["blockHash"]
            assert old_receipt["blockNumber"] == new_receipt["blockNumber"]
            assert rpc.call("eth_getTransactionReceipt", old_receipt["transactionHash"]) is None
            probe = bridge.call(op="probe", tokens=replacement, members=list(range(1,l+1)))
            assert probe["accepted"] == list(range(3 if old_released else 1,l+1))
            assert [entry["member"] for entry in probe["rejected"]] == ([1,2] if old_released else [])
            enough = len(probe["accepted"]) >= 2
            assert probe["quorum"] == enough and probe["verified"]
            assert probe["raw"] == ([raws[1].hex(), raws[0].hex()] if enough else [])
            retry = None
            if old_released:
                retry = bridge.call(op="probe", tokens=observed, members=[1,2])
                assert retry["accepted"] == [1,2] and retry["quorum"] and retry["raw"] == old_plaintext
                retry = {key:value for key,value in retry.items() if key != "raw"}
            before = state(rpc, contract)
            execution = None
            if enough:
                recovered = [bytes.fromhex(raw) for raw in probe["raw"]]
                execution = execute_and_audit(rpc, contract, new_receipt, recovered, [1,0], accounts, amounts, before)
            else:
                assert before["count"] == 0 and before["weth"] == 0
                for raw in raws:
                    assert rpc.call("eth_getTransactionByHash", "0x"+keccak(raw).hex()) is None
            branches[case] = {"L":l,"T":2,"discarded_commit_receipt":old_receipt,
                              "replacement_commit_receipt":new_receipt,
                              "discarded_plaintext_hashes":["0x"+keccak(bytes.fromhex(raw)).hex() for raw in old_plaintext],
                              "alternate_probe":{key:value for key,value in probe.items() if key != "raw"},
                              "original_retry":retry, "state":state(rpc, contract), "execution":execution,
                              "no_transactions_executed":not enough}
        finally:
            bridge.close()
    reorg = branches.pop("post_reveal")
    reorg["comparison_cases"] = branches
    print(json.dumps({"origin": {"number":base.FORK_NUMBER,"hash":base.FORK_HASH},
                      "contract":contract,"registrations":registrations,"samples":results,"reorg":reorg}, indent=2))


if __name__ == "__main__":
    main()
