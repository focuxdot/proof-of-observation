# proof-of-observation

> 用密码学证明一条 API 响应确实是真的 —— 终端用户可自行验证，**无需信任转发它的 relay**。

[English](README.md)

`proof-of-observation` 是一个可复现构建的 **AWS Nitro Enclave**。它位于 relay 的出口侧，把
“相信我，这条响应是真的”变成客户端可以**自己检查**的证明。

```text
        你                 relay（不可信）          AWS Nitro Enclave    ───▶  上游 API
         |   请求              |                   （由 PCR0 度量）
         | -------------------> | ---------------->  (1) 在 enclave 内终结上游 TLS、验证证书
         |                      |                    (2) 流式转发响应并计算哈希（不缓冲全文）
         |  响应 + tee-proof   |                    (3) 签名 tee-exchange-v2 声明（Ed25519）
         | <------------------- | <---------------   (4) attestation：把 {签名公钥, PCR0} 绑定到 AWS 根
         v                                             签名私钥永不离开 enclave
   在本地验证，只信 AWS 根：
     (1) attestation 链到 AWS Nitro 根      (3) 收到的字节哈希等于被签名的声明
     (2) PCR0 == 你复现构建出的值            (4) 签名公钥由 attestation 背书；nonce 新鲜
```

## 工作原理

每条请求中，enclave 会：

1. **在 enclave 内终结上游 TLS 连接** —— 使用编入受度量镜像的 CA bundle 验证上游证书；
2. **边流式返回响应、边计算哈希** —— 不缓冲完整响应体；
3. **签名一份 `tee-exchange-v2` 字段分解声明**（Ed25519），把路由事实
   （host / path / method / status / content-type）与请求体、响应体哈希绑定在一起。
   `tee-exchange-v3` 声明还会解开响应的 `Content-Encoding`，并签上模型 ID 和回答文字的哈希
   （按每次请求传入、同样签进声明的规则提取），响应其他部分被改过时这两项也能单独核对。
   `tee-exchange-v4` 声明覆盖 WebSocket 长连接上的一轮对话。
   `tee-exchange-v5` / `-v6` 是在 v3 / v4 上再签几个从 enclave 发给上游的请求里读出的字段（例如思考强度），
   中转改写过请求后，用户仍能把自己设的值和实际发给上游的值对照；
4. 附带一份 **NSM attestation**，把签名公钥和 enclave 的 **PCR0** 绑定到 AWS Nitro 根。

签名密钥在启动时生成，并且**永不离开 enclave**。

客户端可以在浏览器或 CLI 中端到端、离线验证：

- attestation **链到 AWS Nitro 根**（这个根由你从 AWS 官方文档 pin）；
- enclave 的 **PCR0 匹配**你从本源码复现构建出的值；
- 你收到的响应字节 **hash 到** enclave 签名覆盖的值；
- 签名公钥被 attestation **绑定**，且 **nonce 新鲜**（防重放）。

全部通过后，就能证明响应来自声明中的上游，且没有被篡改 —— 即使你不信任 relay 本身。

## 它不保证什么

它提供的是**完整性 / 真实性**保证，**不是机密性**保证：relay 仍会短暂经手明文
（只是不会持久化）。如果你的威胁模型要求运营方连流量内容都不能读取，本方案不覆盖。
见 [`docs/TEE.md` §2](docs/TEE.md)。

## 为什么可以信任 PCR0

整个方案的承重墙是：客户端比对的 PCR0 必须能从公开源代码**独立复算**，而不是运营方单方面声称的数字。
enclave 的完整受度量 TCB 位于 [`enclave/`](enclave)；在固定工具链下双构会得到**逐字节一致**的 PCR0。

**当前生产发布版的规范 PCR0：**

```
2f5cbc68404cada34ee9ca4ae588135d2f8f21b7ade1ccc0f574e1515fc82029a5e53cf3320d45294ce75629460fe047
```

该生产值对应受度量源码 revision
`c6a3f4473aca9b6fb70476c6fce785f82c19d856`。2026-12-29 在 aarch64 构建机以
Docker 29.1.3 + nitro-cli 1.4.5 无缓存双构，两次均得到上面的值。本版启用 `rustls-webpki`
的 `aws-lc-rs-unstable` 特性（同一解析版本 `=0.103.13`），并为画像 `#19`（Grok Build
1.0.122）加入 `GrokGeneration::PqHybridMlDsa`，在 `signature_algorithms` 末尾追加
ML-DSA-44/65/87 以对齐 rustls 0.23.46。其余受度量源（含 tee-exchange-v3、384 路 worker
池、vendored `btls-sys` 中的 TLS 1.3 ML-DSA 签名算法、100MiB 单帧请求体上限、1860 秒
受度量 I/O 兜底、Grok 1.0.24 配置）与 revision `4392b83e` 一致。此前生产值
`2c1d3706…a4d3d824`（revision `4392b83e`）、`0d41dc03…41d77`（revision `0a4b41a9`）、
`d6c4f4ff…138cc`（revision `4c90cbd2`）、`4643d6b6…22d2a`（revision `da29634a`）、
`437cbab8…1dec2`（revision `03fe2a3e`）及 `b1ec0580…f880` 作为历史值保留。完整流程见
[`docs/tee-reproducible-build.md`](docs/tee-reproducible-build.md)。

**2026-12-29 核验的生产状态：**运行中的飞地使用上面的规范值。

## 协议规范

规范性的、实现无关的协议文本是
[**`docs/proof-of-observation-protocol-v1.md`**](docs/proof-of-observation-protocol-v1.md)
—— 其中定义了 canonical signing statement、attestation Evidence profile、wire format 和验证流程，
并使用 RFC 2119 关键词描述互操作要求。**该文档是权威规范**；本 README 只是总览，仓库代码是其中一个符合规范的实现。

## 仓库结构

| 路径 | 内容 |
|---|---|
| [`enclave/`](enclave) | 受度量的 Rust enclave —— PCR0 度量的关键 TCB |
| [`verifier/`](verifier) | Proof verifier（TypeScript / JS）+ golden test vectors |
| [`docs/proof-of-observation-protocol-v1.md`](docs/proof-of-observation-protocol-v1.md) | **规范协议文本**（RFC 2119） |
| [`docs/`](docs) | 架构、设计 rationale、可复现构建流程 |
| [`docs/tee-verify.html`](docs/tee-verify.html) — [**在线打开 ↗**](https://focuxdot.github.io/proof-of-observation/tee-verify.html) | 自包含的**浏览器验证器** —— 粘贴响应即可本地验证 |
| [`docs/tee-attestation-demo.html`](docs/tee-attestation-demo.html) — [**在线打开 ↗**](https://focuxdot.github.io/proof-of-observation/tee-attestation-demo.html) | **自证原理**交互演示页 |

## 验证一条响应

流式响应末尾会带一条 SSE 注释 `: tee-proof {json}`(SSE 客户端会忽略注释行;2026-11 之前的响应是 `event: tee.proof`,验证器同样支持);非流式 proof mode 可保存完整
`multipart/mixed` 响应(第一段是 raw response bytes,第二段是 proof)。如果终端保存到的是
raw response body 后面直接接 proof part 和 closing boundary,也可以直接验证。慢速 SSE
响应在首个上游事件前或完整 SSE 记录之间可能包含传输层
`: wokey-transport-keepalive-v1` 注释；验证器只会在签名响应哈希能够证明完整剥离结果时
忽略位于记录边界的精确匹配记录。存成文件的 SSE 如果被保存工具把 LF 改成了 CRLF(Windows 上
PowerShell 的 `>` 重定向、记事本另存等),验证器只在还原为 LF 后与签名响应哈希一致时才还原，并提示换行被改过。
文件被存成 UTF-16(Windows PowerShell 5.1 的 `>`)或开头带 UTF-8 BOM 时，验证器先转回 UTF-8 再解析并提示，
是否通过仍由签名响应哈希决定；PowerShell 5.1 可能已改坏响应里的中文等非 ASCII 字节，这种情况会验证失败。
请用 `curl -o`(Windows 用 `curl.exe -o`)直接写文件。保存响应材料后运行：

```bash
# CLI
npx tsx verifier/tee-verify-stream.ts captured-response --pcr0 <canonical-PCR0>
```

也可以打开**[在线浏览器验证器 ↗](https://focuxdot.github.io/proof-of-observation/tee-verify.html)**
(源码:[`docs/tee-verify.html`](docs/tee-verify.html)，在线页面与该文件逐字节一致)，粘贴流式 SSE 或非流式 proof 响应；
终端保存的 body+proof 尾段也兼容。
验证完全在你的机器上完成。完整 walkthrough 见 [`docs/TEE.md` §3](docs/TEE.md)。

## 复现 PCR0

```bash
cd enclave
bash reproducible-build.sh        # double --no-cache build → two byte-identical PCR0s
```

复现当前生产值时，先 checkout `19122df6e69d4256e84eb5cf5c875ec4a197bab3`，再把结果与
[`docs/tee-reproducible-build.md`](docs/tee-reproducible-build.md) 的 canonical value 以及运行中 enclave 的
attestation 比对。后续发布版只有在最终源码双构和线上 attestation 切换完成后，才同时更新文档值和 revision。

> 需要 `aarch64` 主机、Docker 和 AWS Nitro CLI（固定版本见文档）。

## License

本项目按你的选择使用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可证。
第三方 attribution 见 [`NOTICE`](NOTICE)。
