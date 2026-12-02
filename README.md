# Ethereum 加密内存池实验

本项目用阈值批量身份基加密保护待执行的 Ethereum 签名交易。目标是在本地固定高度的主网 fork 上验证完整流程：用户提交密文，排序方先承诺有序列表，委员会只揭密入选集合，执行节点按承诺顺序出块。密码学构造采用 Gong、Waters、Wee、Wu 的 [Construction 5.5](https://opencryptology.org/2025/2103/versions/20260428T172000Z.pdf#page=25)。

## 端到端流程

一笔交易从提交到执行经过五步，每步对应一个已验收的组件。

| 步骤 | 动作 | 组件 |
|---|---|---|
| 1 · 封装 | 钱包检查 EIP-1559 签名交易，用 HKDF + ChaCha20-Poly1305 加密原始字节，再用 Construction 5.5 把 GT 秘密封装到交易身份与批标签。 | `mempool/` 调用 `cryptography/` |
| 2 · 入池 | 密文池校验上下文、重算身份、拒绝重复身份；池中只有密文信封。 | `mempool/` |
| 3 · 承诺 | 排序方在块 n 向承诺合约写入入选信封摘要的有序列表。 | `fork/contracts/` |
| 4 · 揭密 | 委员读回链上承诺后，对该集合计算摘要并出份额；同标签换集合即拒绝。凑齐 T 份后恢复原始签名交易，整批成功才出池。 | `mempool/`、`fork/src/` |
| 5 · 执行与审计 | 块 n+1 按承诺顺序纳入原始交易，以回执索引、事件和顺序敏感的滚动哈希核对实际执行。 | `fork/` |

## 当前进度

| 轮次 | 状态 | 验收依据 |
|---|---|---|
| 1 · 独立密码库 | 已验收 | Rust + BLS12-381 实现八个算法。独立指数模型、三个 2-of-3 子集和跨进程解密均已验证。[验收记录](cryptography/README.md) |
| 2 · 签名交易与密文池 | 已验收 | 提交 A、B、C，选择 C、A。任意两个委员协助恢复 C、A 的原始签名字节，核对交易哈希和发送者；B 留在池中。[第 2 轮验收与复跑](mempool/README.md) |
| 3 · 主网 fork 执行 | 已验收 | 块 n 承诺 C → A，委员观察承诺后发份额。以块 n+1 的回执、交易索引和状态变化验证实际执行；反序出块时审计检测到偏离。[第 3 轮记录与复跑](fork/README.md) |
| 4 · 成本与故障实验 | 已验收 | 固定高度 fork 上完成 45 次批次、15 次冷启动；实测委员退出、重启换届及三种承诺块替换场景。[第 4 轮成本与故障结果](experiments/round4/README.md) |

## 主要结论

以下数值来自 Apple M1 Pro、Release 模式、本地串行实现，不代表主网规模的截止时间。

| 方面 | 结论 | 来源 |
|---|---|---|
| 正确性 | 八个算法与论文公式逐项吻合；任意门限子集恢复同一明文，篡改、越界、不足门限和非法编码均在对应接口被拒绝。 | [第 1 轮](cryptography/README.md) |
| 选择性揭密 | 落选交易 B 的密文在池中保持不变，链上查不到其交易哈希，发送者 nonce 不变。 | [第 2 轮](mempool/README.md)、[第 3 轮](fork/README.md) |
| 排序审计 | 反序执行的交易同样成功，但回执索引和滚动哈希偏离承诺，审计器报错。 | [第 3 轮](fork/README.md) |
| 端到端成本 | 2-of-3 入选 16 笔中位数 422.0 ms；2-of-7、5-of-7 分别为 522.0 ms、612.8 ms。份额载荷由门限 T 决定（T=2 为 448 字节，T=5 为 1,120 字节），与人数 L 无关；辅助注册材料随 L 增长。 | [第 4 轮](experiments/round4/README.md) |
| 重组风险 | 旧分支已揭密的明文在回滚后仍然有效。L=7、T=2 时，互不重合的门限组合能为同一标签各揭密一个集合；L=3 时替代集合失去活性。 | [第 4 轮](experiments/round4/README.md) |

## 尚未覆盖

分布式参数仪式（当前单进程 Setup）、委员份额记录的跨重启持久化、故障自动发现与切换、共识层强制排序、跨机网络时延、恶意委员，以及应用层封装的独立安全审计。

## 目录规划

按组件归档；轮次表示验收顺序。同一个组件跨轮迭代时继续使用原目录。标为“规划”的目录随首个实际文件创建。

| 目录 | 状态 | 放置内容 |
|---|---|---|
| `cryptography/` | 已有 | 独立密码库。群运算在 `src/`，密码学参考模型与回归测试在本 crate 内，基准入口在 `examples/`，第一轮归档数据在 `measurements/`。 |
| `mempool/` | 已有 | 签名交易信封、密文池、委员进程与揭密流程；对应组件测试放在 `mempool/tests/`。通过库接口调用 `batch-ibe`。 |
| `fork/` | 已有 | 本地 Anvil fork 的启动与出块控制、排序承诺合约及回执核验。合约源码放在 `fork/contracts/`，整条链路的验收用例放在 `fork/tests/`。 |
| `experiments/` | 已有 | 跨组件性能与故障实验。按实验名建子目录，放运行入口、公开参数和复跑说明；选定的原始测量按运行编号归档。 |
| `docs/` | 已有 | 项目待办、后续跨组件设计和轮次验收摘要。[现有待办与第一轮验收口径](docs/todo.md) |

## 复跑

从项目根目录运行。第 1、2 轮只需 Cargo；第 3、4 轮另需 Anvil、solc，以及装有 eth-account、eth-abi、eth-utils 的 Python 3，并通过只读上游读取主网块 22,000,000 的历史状态（可用 `--upstream` 指定）。复跑输出写入各组件的 `target/test-output/`，与归档证据分开。

```sh
# Round 1: cryptography library
cargo test --manifest-path cryptography/Cargo.toml --locked --release --all-targets

# Round 2: signed-transaction envelopes and ciphertext pool
cargo test --manifest-path mempool/Cargo.toml --locked --release --all-targets

# Round 3: commit-then-execute on a mainnet fork
mkdir -p fork/target/test-output
python3 fork/run.py > fork/target/test-output/round3.json
cargo test --manifest-path fork/Cargo.toml --locked --release

# Round 4: cost and fault experiments
mkdir -p experiments/round4/target/test-output
python3 experiments/round4/run.py --samples 5 > experiments/round4/target/test-output/run.json
python3 experiments/round4/summarize.py experiments/round4/target/test-output/run.json
```

各轮的基准命令、负例清单与原始数据见对应组件 README。新增文件的归属和验证规则见[项目协作约定](AGENTS.md)。
