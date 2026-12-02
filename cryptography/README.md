# Construction 5.5 · Rust 密码库

本目录用于项目中的密码实现与相应测试。第一轮实现固定门限 batched IBE，使用 Rust、arkworks 0.5 与 BLS12-381。消息属于 GT，身份和标签属于 Fr。论文版本取 2026-04-28 的 PDF 镜像。[原文第 25–27 页及 Corollary 5.9](https://opencryptology.org/2025/2103/versions/20260428T172000Z.pdf#page=25)

## 接口与公式

独立 Rust 项目可通过 Cargo 的本地路径依赖引用包 `batch-ibe`，通过 `use batch_ibe::*;` 调用。可运行示例见 [examples/bench.rs](examples/bench.rs)。

| 论文算法 | 库接口与输入输出 | 对照点 |
|---|---|---|
| Setup | `setup(L,T,B) → PublicParams` | 式 (5.2) 的双群幂表、门限多项式与交叉项。委员编号为 1 到 L，幂表列编号为 0 到 B。 |
| KeyGen | `keygen(pp) → (PublicKey, Hint, Secret)` | 每位委员独立生成秘密与公开注册材料。辅助材料跳过指数 L+1。 |
| Preprocess | `preprocess(pp, hints) → (EncryptionKey, AggregationKey)` | 式 (5.3)。hints 按委员编号排列；每行按使用时的反向指数 L+1−ℓ 存储 G1 幂。 |
| Encrypt | `encrypt(ek, message, id, tag) → Ciphertext` | 五个分量的群依次为 G1、G2、G1、G2、GT。公钥可以缓存。 |
| Digest | `digest(pp, ids) → G2` | 构造以各身份为根的首一多项式，在公共幂表上求值。集合允许空集；重复身份和超容量输入返回错误。 |
| CompKeyShare | `comp_key_share(secret, digest, tag) → Share` | 份额含非零标量 y 及两个 G2 点；公开随机化入口使用操作系统随机源。 |
| VerifyKeyShare | `verify_key_share(pk, digest, tag, share) → bool` | 三个配对合并为一次 multi-pairing，将结果与公钥中的 GT 元素比较。 |
| Decrypt | `prepare(pp, ak, public_keys, ids, tag, indexed_shares) → Batch`，随后 `decrypt(batch, id, ct) → GT` | 先验证恰好 T 个不同编号的份额，在零点插值并缓存集合公共项。逐密文按双线性整理式 (5.4)，以四对元素的 multi-pairing 恢复消息。 |

公共接口采用 `encode` 和指定类型的 `decode` 交换压缩规范编码。解码检查元素有效性、完整消费输入，并再编码比对。单份密文和份额均为固定宽度。带集合和表的材料采用 arkworks 带长度的编码，适用于本实验的已认证配置、受控文件；调用方应核验可变长材料来源和资源预算，再解码。

## 验收复跑

在本目录执行以下命令。Cargo.lock 固定依赖版本。macOS 的 time -l 输出整个进程的最大驻留集，Linux 可用 /usr/bin/time -v。复跑数据可写入 target/test-output，与归档测量分开。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release --all-targets
cargo build --locked --release --example bench
mkdir -p target/test-output
/usr/bin/time -l target/release/examples/bench 3 2 4 2 5 > target/test-output/b4.csv 2> target/test-output/b4.time
/usr/bin/time -l target/release/examples/bench 3 2 32 32 5 > target/test-output/b32.csv 2> target/test-output/b32.time
```

- [独立指数模型](src/reference_tests.rs) 在模 101 的小域检查带数值锚点的例子。第二个测试在 BLS12-381 标量域固定输入，分别建立真实群对象与指数期望值，逐项核对公共参数、委员公钥和 hints、聚合密钥与幂表、摘要、三分量份额及五分量密文，并检查三种门限子集的恢复值。
- [接口验收](tests/acceptance.rs) 覆盖 2-of-3 的三个子集、单委员、T=1、T=L、单笔与满批。负例包括不同标签和集合、集合外身份、重复与越界编号、不足门限、篡改份额、零 y、重复身份、无效参数和超容量。编码测试覆盖截断、尾随字节、非规范标量和 G1 子群外点。父进程向新进程提供公共材料、密文和份额，由父进程核对恢复消息的字节。
- [测量程序](examples/bench.rs) 每轮重新初始化和独立建钥，使用固定身份列表、标签和 GT 明文。报告中的随机密钥和密文由系统生成。每阶段分别计时，编码长度单独记录。prepare 已包含份额验证，累加端到端时间时应避免重复计算。
- 本轮测试确认实现与指定公式和接口行为相符。论文 Theorem 5.8 的静态安全结论依赖注册密钥模型及其假设。调用方负责把委员编号绑定到经认证的公钥和注册材料；委员服务负责保证同一标签最多签发一份新份额。初始化在单进程生成参数，未部署分布式参数仪式。GT 密文层自身不提供应用消息认证。跨机通信、Ethereum 交易和生产侧信道审计均在本轮范围之外。

## 第一轮实测

Apple M1 Pro，arm64，32 GiB 内存，Rust 1.91.0-nightly (51ff89506)，Release 模式。每组单进程、单计算线程，独立采样 5 次。下表是中位数，单位毫秒。两组都是 3 名委员、门限 2。

| 阶段 | B=4，入选 2 笔 | B=32，入选 32 笔 |
|---|---:|---:|
| setup | 24.685 | 133.903 |
| keygen_all | 47.591 | 250.659 |
| preprocess | 0.059 | 0.229 |
| encrypt_all | 3.638 | 58.850 |
| digest | 0.545 | 10.283 |
| shares_threshold | 2.827 | 2.802 |
| verify_threshold | 3.499 | 3.560 |
| prepare_including_verify | 5.505 | 34.728 |
| decrypt_all | 8.543 | 278.782 |

| 编码或进程指标 | B=4 | B=32 |
|---|---:|---:|
| 公共参数（字节） | 6152 | 33032 |
| 全体委员辅助材料（字节） | 8808 | 49128 |
| 聚合解密材料（字节） | 2504 | 14600 |
| 单笔密文（字节） | 864 | 864 |
| 单份解密份额（字节） | 224 | 224 |
| 整个测量进程最大 RSS（字节） | 3112960 | 3751936 |

原始记录：[B=4 CSV](measurements/b4.csv)、[B=4 内存](measurements/b4.time)、[B=32 CSV](measurements/b32.csv)、[B=32 内存](measurements/b32.time)。decrypt_all 仅计完成 prepare 后恢复全部 GT 消息的时间。测量不含网络传输和 Ethereum 交易执行。

已从仅含 Cargo 清单、锁文件、源码、测试和示例的临时目录重新编译，复跑全量 Release 测试及一组基准。2 个公式测试、6 个集成验收用例通过，另有 1 个子进程辅助入口。格式和 Clippy 检查通过。
