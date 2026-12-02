# 第 2 轮 · 已签名交易的选择性揭密

本组件在本地接受 Ethereum EIP-1559 签名交易。钱包加密原始交易字节，池中保存密文信封，三个委员进程各自建钥。获得任意两份有效份额后，调用方可按给定列表恢复入选交易。固定输入来自三个不同测试账户，chain ID 为 31337。[签名样本与生成方法](tests/fixtures/README.md)

## 数据流

1. 钱包通过 `seal` 检查交易类型、规范编码、链 ID 和签名。每笔采样独立 GT 秘密及 96 位 nonce。从该秘密的规范编码用 HKDF-SHA256 导出 32 字节密钥，再用 ChaCha20-Poly1305 加密整笔签名交易。
2. 公开上下文由链 ID、委员会版本和批号组成，各占 8 字节大端编码。它同时进入 KDF、AEAD 附加数据和 IBE 标签。交易身份由带独立域前缀的 SHA-256 对上下文、nonce 和密文正文求哈希，再映射到 Fr。Construction 5.5 将 GT 秘密封装至该身份与批标签。
3. `Pool::submit` 检查上下文、重算身份、验证封装编码并拒绝重复身份。排序方提供入选身份列表。每个委员通过本地管道接收列表，自行计算集合摘要，同标签同集合重试返回原份额，换集合则拒绝。服务仅具备进程生命周期内的记录。
4. `prepare` 验证份额；`open_selected` 按请求顺序恢复每笔 GT 秘密、验证 AEAD 并解析签名交易。整批成功才从池中移除。任意一笔失败，池中所有条目均保留。

## 验收复跑

在项目根目录按顺序运行：

```sh
cargo test --manifest-path mempool/Cargo.toml --locked --release --test round_two single_signed_transaction -- --exact
cargo test --manifest-path mempool/Cargo.toml --locked --release --test round_two three_submissions_two_selected -- --exact
cargo test --manifest-path mempool/Cargo.toml --locked --release --all-targets
```

单笔用例先确认一份份额不足，再逐字节比较恢复结果，并独立比较 Keccak 交易哈希及签名恢复地址。三笔用例先按 A、B、C 提交，以 C、A 为入选顺序。三种门限组合复用同一批密文和份额，分别核对 C、A 结果以及池中 B 的完整信封。负例覆盖集合外揭密、份额重试、元数据或正文被改、封装被调换和批内失败的原子性。[集成用例](tests/round_two.rs) · [交易解析](src/transaction.rs)

本轮以本地控制器指定的列表作为选择依据，进程通过受控的本地标准输入输出通信。入选列表的链上承诺、主网 fork 执行和交易回执属于第 3 轮。此处的落选测试验证接口在指定份额下拒绝 B；应用封装尚未进行独立安全审计。

**本次验收结果**：先单独运行单笔用例，再运行三笔选择用例，均通过。全量 Release 测试共 5 项通过；格式与 Clippy 检查通过。三笔签名交易各为 113 字节。
