# 自证验证侧 + golden 向量(v2 字段分解 / v3 模型 ID 与回答文字 / v4 WebSocket 上的一轮 / v5、v6 请求里的字段)

> 总纲见 [`../docs/TEE.md`](../docs/TEE.md);签名设计见 [`../docs/tee-signing-v2-design.md`](../docs/tee-signing-v2-design.md)。
>
> 真飞地核是 Rust([`../enclave/`](../enclave),装进 Nitro EIF、真 NSM attestation COSE/ECDSA-P384)。
> 本目录是**验证侧**:签名承重墙、共享验证核、客户端验证器、golden 向量。

## 文件

| 文件 | 角色 |
|---|---|
| `signing.ts` | v2 至 v6 声明 `buildV2Statement` … `buildV6Statement` 与 v3 提取 `extractV3`(承重墙;与飞地 Rust `statement.rs` / `extract.rs` 逐字节一致);v5/v6 的请求字段由飞地读(`request_fields.rs`),这里只校验写法 `validRequestFields` |
| `tee-verify-core.ts` | 共享验证核:按版本重建声明验签 + body 哈希核对 + 读 host;v3 另按认可规则(`ACCEPTED_EXTRACT_RULES`)核对模型 ID 与回答文字;v4 再核对消息规则(`ACCEPTED_TURN_RULES`),不认可即失败;v5/v6 按认可规则(`ACCEPTED_REQUEST_FIELD_RULES`,逐条认可)报出飞地从请求里读到的值,读不出即失败;各验证器共用、零漂移 |
| `verify-attestation-cose.mjs` | 真 Nitro attestation(COSE_Sign1 / ECDSA-P384 / X.509 链到 AWS 根)验证器 |
| `tee-verify-stream.ts` | CLI 抓包抽查(response-only):SSE / multipart → 验 v2 至 v6 proof + **读出签名覆盖的 host** |
| `verify-real-bundle.ts` | CLI 整 bundle 离线验(full 档):多一项请求绑定 |
| `tee-verify-proxy.ts` | 本地校验代理:把客户端 baseURL 指过来,每调透明验 |
| `signing-vectors.{gen,test}.ts` + `../enclave/signing-vectors.json` | golden 向量(`cases_v2` … `cases_v6`) |
| `test-cose-browser.mjs` | 浏览器 COSE 验证逻辑对齐自查 |

## 验证(客户端)

```bash
# 抓一段完整响应(SSE 或 multipart/mixed)→ 验
npx tsx tee-verify-stream.ts captured-response --pcr0 <规范 PCR0>
#   → 链到 AWS 根 + PCR0==公布值 + 公钥绑定 + nonce 绑定 + 声明验签 + 读出签名覆盖的 host
```
支持两种 capture:

- 流式 SSE:保存完整上游 SSE 字节,末尾包含 `: tee-proof {json}` 注释行(2026-11 之前的响应为 `event: tee.proof`,同样支持)。
- 非流式 proof mode:保存完整 `multipart/mixed` body,第一段是 raw response bytes,第二段是 proof；也支持终端保存的 raw body + proof 尾段。

或浏览器:开 [`../docs/tee-verify.html`](../docs/tee-verify.html) 贴流式 SSE 或非流式 proof 响应；终端保存的 body+proof 尾段也兼容。规范 PCR0 见
[`../docs/tee-reproducible-build.md`](../docs/tee-reproducible-build.md)。

## golden 向量(承重墙防漂移)

`../enclave/signing-vectors.json` 的 `cases_v2` … `cases_v6` 是**三处共同答案卡**:飞地 Rust(`../enclave/src/statement.rs` 的
`#[cfg(test)] mod golden`)、TS(`signing-vectors.test.ts`)、浏览器(`tee-verify-html-v2-align.test.ts` / `tee-verify-html-v3-align.test.ts`)
各自重算都必须 == 它,任一处把声明布局或 v3 提取语义改歪即红。**只在有意改布局或提取语义时**重跑
`npx tsx signing-vectors.gen.ts`(破坏性 → 验证器需重发 + PCR0 变)。
