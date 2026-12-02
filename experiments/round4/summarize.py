"""Validate a run and print median stage durations from the individual measurements."""
import json
from collections import defaultdict
from statistics import median
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def main(path):
    with open(path) as source:
        run = json.load(source)
    groups = defaultdict(list)
    cold = defaultdict(list)
    for sample in run["cold_starts"]:
        cold[sample["L"],sample["T"]].append(sample)
    for row in run["chain"]["samples"]:
        l, t, k = row["L"], row["T"], row["K"]
        crypto = row["crypto"]
        require(row["B"] == 16 and crypto["retained_count"] == 1 and crypto["quorum"] and crypto["verified"], "invalid opening")
        require(crypto["share_bytes"] == 224*t and row["wallet_crypto"]["ciphertext_bytes"] == 864*(k+1), "encoded sizes differ")
        commit, execution = row["commit_receipt"], row["execution"]
        receipts = execution["receipts"]
        require(len(receipts) == k and int(commit["blockNumber"],16)+1 == execution["block"], "block adjacency/count differs")
        require(all(int(r["transactionIndex"],16) == i and r["status"] == "0x1" and r["blockHash"] == execution["block_hash"] for i,r in enumerate(receipts)), "invalid receipt")
        hashes = [r["transactionHash"] for r in receipts]
        require(row["unselected_hash"] not in hashes and execution["after"]["count"] == k, "selection differs")
        groups[l,t,k].append(row)
    configs = [(3,2),(7,2),(7,5)]
    expected = {(l,t,k) for l,t in configs for k in (2,8,16)}
    require(set(groups) == expected and set(cold) == set(configs), "incomplete matrix")
    for (l,t,k),rows in groups.items():
        require(sorted(x["sample"] for x in rows)==list(range(len(cold[l,t]))), "missing replicate")
    reorg = run["chain"]["reorg"]
    require(reorg["discarded_commit_receipt"]["blockNumber"] == reorg["replacement_commit_receipt"]["blockNumber"] and reorg["discarded_commit_receipt"]["blockHash"] != reorg["replacement_commit_receipt"]["blockHash"], "missing replacement block")
    require(reorg["alternate_probe"]["accepted"] == [3] and not reorg["alternate_probe"]["quorum"] and reorg["original_retry"]["quorum"] and reorg["no_transactions_executed"], "reorg mismatch")
    early = reorg["comparison_cases"]["pre_reveal"]
    disjoint = reorg["comparison_cases"]["post_reveal_disjoint_quorum"]
    require(not early["discarded_plaintext_hashes"] and early["alternate_probe"]["accepted"] == [1,2,3] and early["state"]["count"] == 2, "pre-release reorg mismatch")
    require(len(disjoint["discarded_plaintext_hashes"])==2 and disjoint["alternate_probe"]["accepted"]==[3,4,5,6,7] and disjoint["state"]["count"]==2, "disjoint quorum mismatch")
    faults = run["process_faults"]
    require(faults["dropout"]["raw_bytes_restored"] and faults["below_quorum"]["prepare_error"] and faults["restart"]["new_key"] and not faults["restart"]["valid_under_old_key"] and faults["rotation"]["raw_bytes_restored"], "fault outcome mismatch")
    print("### 同机端到端测量（毫秒）\n")
    print("| 委员 L | 门限 T | 入选 K | 签名 | 加密入池 | 提交并读回承诺 | 承诺读回至恢复 | 执行与回执审计 | 端到端中位数 | 端到端最大值 |")
    print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for (l,t,k),rows in sorted(groups.items()):
        values = [median(x[key] for x in rows) for key in ["signing_ms","seal_wall_ms","commit_observation_ms","observed_to_reveal_ms","execution_and_audit_ms","total_ms"]]
        print(f"| {l} | {t} | {k} | " + " | ".join(f"{v:.1f}" for v in [*values,max(x["total_ms"] for x in rows)]) + " |")
    print("\n### 冷启动与注册材料\n")
    print("| L | T | 从启动到可用，中位数 ms | Setup ms | 全体委员注册 ms | 聚合预处理 ms | 公共参数 B | 全体 hints B | 聚合解密材料 B |")
    print("|---:|---:|---:|---:|---:|---:|---:|---:|")
    for (l,t),rows in sorted(cold.items()):
        values=[median(x[key] for x in rows) for key in ["ready_ms","setup_ms","registration_ms","preprocess_ms"]]
        print(f"| {l} | {t} | " + " | ".join(f"{v:.2f}" for v in values) + " | " + " | ".join(str(rows[0][key]) for key in ["pp_bytes","hints_bytes","ak_bytes"]) + " |")
    print("\n### 稳态揭密分项（毫秒，中位数）\n")
    print("| L | T | K | 串行收集份额 | 单独验证 | prepare（含验证） | 解密、认证与恢复交易 | 裸份额合计 B |")
    print("|---:|---:|---:|---:|---:|---:|---:|---:|")
    for (l,t,k),rows in sorted(groups.items()):
        values=[median(x["crypto"][key] for x in rows) for key in ["share_ms","verification_ms","prepare_ms","decrypt_ms"]]
        print(f"| {l} | {t} | {k} | " + " | ".join(f"{v:.2f}" for v in values) + f" | {rows[0]['crypto']['share_bytes']} |")


if __name__ == "__main__":
    main(sys.argv[1])
