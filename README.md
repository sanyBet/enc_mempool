# Ethereum 加密内存池实验

本项目用阈值批量身份基加密保护待执行的 Ethereum 签名交易。目标是在本地固定高度的主网 fork 上验证完整流程：用户提交密文，排序方先承诺有序列表，委员会只揭密入选集合，执行节点按承诺顺序出块。密码学构造采用 Gong、Waters、Wee、Wu 的 [Construction 5.5](https://opencryptology.org/2025/2103/versions/20260428T172000Z.pdf#page=25)。

## 当前进度

| 轮次 | 状态 | 验收依据 |
|---|---|---|
| 1 · 独立密码库 | 已验收 | Rust + BLS12-381 实现八个算法。独立指数模型、三个 2-of-3 子集和跨进程解密均已验证。[验收记录](cryptography/README.md) |
| 2 · 签名交易与密文池 | 已验收 | 提交 A、B、C，选择 C、A。任意两个委员协助恢复 C、A 的原始签名字节，核对交易哈希和发送者；B 留在池中。[第 2 轮验收与复跑](mempool/README.md) |
| 3 · 主网 fork 执行 | 已验收 | 块 n 承诺 C → A，委员观察承诺后发份额。以块 n+1 的回执、交易索引和状态变化验证实际执行；反序出块时审计检测到偏离。[第 3 轮记录与复跑](fork/README.md) |
| 4 · 成本与故障实验 | 已验收 | 固定高度 fork 上完成 45 次批次、15 次冷启动；实测委员退出、重启换届及三种承诺块替换场景。[第 4 轮成本与故障结果](experiments/round4/README.md) |

## 目录规划

按组件归档；轮次表示验收顺序。同一个组件跨轮迭代时继续使用原目录。标为“规划”的目录随首个实际文件创建。

| 目录 | 状态 | 放置内容 |
|---|---|---|
| `cryptography/` | 已有 | 独立密码库。群运算在 `src/`，密码学参考模型与回归测试在本 crate 内，基准入口在 `examples/`，第一轮归档数据在 `measurements/`。 |
| `mempool/` | 已有 | 签名交易信封、密文池、委员进程与揭密流程；对应组件测试放在 `mempool/tests/`。通过库接口调用 `batch-ibe`。 |
| `fork/` | 已有 | 本地 Anvil fork 的启动与出块控制、排序承诺合约及回执核验。合约源码放在 `fork/contracts/`，整条链路的验收用例放在 `fork/tests/`。 |
| `experiments/` | 已有 | 跨组件性能与故障实验。按实验名建子目录，放运行入口、公开参数和复跑说明；选定的原始测量按运行编号归档。 |
| `docs/` | 已有 | 项目待办、后续跨组件设计和轮次验收摘要。[现有待办与第一轮验收口径](docs/todo.md) |

## 复跑第一轮

从项目根目录运行：

```sh
cargo test --manifest-path cryptography/Cargo.toml --locked --release --all-targets
```

算法接口、基准命令及原始 CSV 见[密码库说明](cryptography/README.md)。新增文件的归属和验证规则见[项目协作约定](AGENTS.md)。
