// 真硬件客户端 verifier 的**纯核心**(让自证成立的那一半,可复用)—— v2 字段分解版。
//
// 设计见 docs/tee-signing-v2-design.md。与 mock 的 verifier.ts 不同:这里走真路径 ——
// attestation 是 COSE/P-384 链到 AWS 根(verify-attestation-cose.mjs),响应签名是 Ed25519
// 覆盖「字段分解声明」(signing.ts buildV2Statement)。verify-real-bundle.ts / 客户端 CLI /
// 校验代理 / tee-verify.html 都对齐本逻辑,杜绝漂移。
//
// 用户拿到 (收到的完整响应 + proof[,可选:自己发的请求体]) 后独立校验:
//   ① attestation 链到 AWS 根 + 证书有效期 + PCR0 == 审计公布值(跑的是审计镜像)
//   ② proof 签名公钥 == attestation 背书的公钥
//   ③ nonce 绑定:att 内嵌 nonce == proof 顶层 nonce(均被签名覆盖;relay 端 nonce,一致性核对)
//   ④ 上游 host:**直接读**签名覆盖的 upstream_host(给了 expectedHost 则比对,否则展示由你判断)
//   ⑤ 响应签名:用绑定公钥对「重建的声明」验签 + 收到的字节哈希 == 签名覆盖的 response_body_sha256
//   ⑥ 请求绑定(给了 requestBody 才做):你发的 body 哈希 == 签名覆盖的 request_body_sha256
//   ⑦ v3 模型 ID / 回答文字(proof 带了才做):签名里的规则 == 本验证器对该 host+path 认可的规则,
//      再用同一规则从你收到的响应里重算,== 签名覆盖的 response_model / response_text_sha256
//   ⑧ v4(WebSocket 连接上的一轮):签名里「哪些消息属于回答」和「接在哪条回答后面」的规则 == 本验证器认可的规则,
//      否则网关可以挑一条漏掉部分消息的规则,而整包哈希照样对得上。⑤⑦ 不变:用户收到的就是被签名的那份字节
//   ⑨ v5 / v6 请求参数(proof 带了才做):飞地从它发给上游的请求体里按规则读出的值(例如思考强度),签名覆盖。
//      网关改写过请求后 ⑥ 对不上,这一项不受影响:只读签名里的值,规则须是本验证器对该 host+path 认可的
// 全过 = 不是黑箱。任一不过 = 当场识破。
//
// 网关改过响应(例如 Claude 响应里的消息 ID)时整包哈希对不上,⑤ 不过;但 ⑦ 只看模型 ID 和回答文字,
// 它们和签名、attestation 一起通过时 `answerOk` 为 true:你看到的模型 ID 和回答文字就是上游原样。
//
// 两档:full(给了 requestBody)= 多一项请求绑定(答的就是你这条请求);response-only = 只验响应未篡改 + 读 host。

import { createPublicKey, verify as edVerify } from 'node:crypto';
import {
  buildV2Statement, buildV3Statement, buildV4Statement, buildV5Statement, buildV6Statement, extractV3, sha256,
  validRequestFields, type RequestField,
} from './signing.ts';
// @ts-expect-error 纯 JS 零依赖模块
import { verifyAttestationDoc as realVerifyAttestationDoc } from './verify-attestation-cose.mjs';

// v2 proof 线格式(docs/tee-signing-v2-design.md §5)。前 9 字段(nonce…response_body_sha256)即签名载荷。
export interface TeeProofWire {
  v?: number; // 2 | 3 | 4 | 5 | 6
  alg?: string;
  public_key: string; // base64 SPKI
  nonce: string; // base64
  upstream_host: string;
  upstream_path: string;
  http_method: string;
  http_status: number;
  resp_content_type: string;
  request_body_sha256: string; // hex
  response_body_sha256: string; // hex
  signature: string; // base64 Ed25519(覆盖重建声明)
  attestation: string; // base64 COSE_Sign1 文档
  pcr0?: string;
  // v3:规则原文和飞地按规则取到的值(可为空串);签名覆盖。
  model_rule?: string;
  response_model?: string;
  text_rule?: string;
  response_text_sha256?: string;
  // v4:哪些消息属于回答、怎样算结束;请求里哪个字段指出接在哪条回答后面,以及它的值(空 = 请求自带全部内容)。
  message_rule?: string;
  context_rule?: string;
  request_context?: string;
  // v5 / v6:飞地从发给上游的请求体里按规则读到的值,签名覆盖。
  request_fields?: RequestField[];
}

/**
 * 本验证器认可的提取规则(按签名覆盖的 host + path)。proof 里的规则必须逐字等于这里的,模型 ID 和回答文字才算验过;
 * 否则网关可以换一条规则、取一个误导性的字段。新增厂商只改这张表(和网关),不动飞地。
 */
export const ACCEPTED_EXTRACT_RULES: Record<string, Record<string, { model: string; text: string }>> = {
  'api.anthropic.com': {
    '/v1/messages': {
      model: '[/type=message_start]/message/model',
      text: '[/type=content_block_delta][/delta/type=text_delta]/delta/text',
    },
  },
  'chatgpt.com': {
    '/backend-api/codex/responses': {
      model: '[/type=response.created]/response/model',
      text: '[/type=response.output_text.delta]/delta',
    },
  },
};

/** v4 的两条规则,同样按 host + path 逐字核对。语法见 enclave/src/ws_turn.rs。 */
export const ACCEPTED_TURN_RULES: Record<string, Record<string, { message: string; context: string }>> = {
  'chatgpt.com': {
    '/backend-api/codex/responses': {
      message: 'event=/type;send=response.*,error;skip=response.metadata;end=response.completed,response.failed,response.incomplete,error',
      context: '/previous_response_id',
    },
  },
};

/**
 * 本验证器认可的请求字段规则(按签名覆盖的 host + path)。每条单独认可:一条规则只是请求体里的一个位置,
 * 含义不依赖同一份声明里的其他规则,所以网关少签或多签几条不影响已认可的那些。不在表里的规则,值不算核对过。
 */
export const ACCEPTED_REQUEST_FIELD_RULES: Record<string, Record<string, string[]>> = {
  'api.anthropic.com': {
    '/v1/messages': [
      '/output_config/effort',
      '/messages/*/output_config/effort',
      '/thinking/type',
      '/thinking/budget_tokens',
      '/max_tokens',
    ],
  },
};

export function acceptedExtractRules(host: string, path: string): { model: string; text: string } | undefined {
  return ACCEPTED_EXTRACT_RULES[host.toLowerCase()]?.[path.split('?')[0] ?? path];
}

// verify-attestation-cose.mjs verifyAttestationDoc 的返回形状(只取核验用得到的字段)。
export interface AttestationVerdict {
  ok: boolean;
  sigOk: boolean;
  chainOk: boolean;
  rootSelf: boolean;
  rootPinned: boolean;
  timeValid: boolean;
  leafNotAfter?: string;
  moduleId?: string;
  pcr0?: string | null;
  publicKey?: string | null;
  nonce?: string | null;
  rootFingerprint?: string;
}

export type AttestationVerifier = (doc: Buffer, opts?: { now?: number }) => AttestationVerdict;

export interface TeeVerifyInput {
  expectedPcr0: string; // hex,审计公布、可由 reproducible-build 复算
  responseBody: Buffer; // 上游原始响应体(已剥流末 proof + 经签名哈希证明的传输 keepalive)
  proof: TeeProofWire;
  // 可选(full 档):你**自己发的请求体**,用来核对请求绑定(⑥)。
  requestBody?: Buffer;
  // 可选:核对签名覆盖的 upstream_host;不给则只展示由你判断(④)。
  expectedHost?: string;
  now?: number; // 证书有效期判定基准(测试可注)
}

export interface TeeCheck {
  name: string;
  ok: boolean;
  detail: string;
}

export interface TeeVerifyResult {
  ok: boolean;
  // v3:远程证明、签名、模型 ID、回答文字都通过(整包哈希和请求绑定不计)。v2 或没覆盖时为 false。
  answerOk: boolean;
  mode: 'full' | 'response-only';
  checks: TeeCheck[];
  attestation: {
    moduleId?: string;
    pcr0?: string | null;
    publicKey?: string | null;
    nonce?: string | null;
  };
  // 签名覆盖的来源事实,供展示(验签过即可信)。
  provenance: {
    upstreamHost: string;
    upstreamPath: string;
    httpMethod: string;
    httpStatus: number;
    respContentType: string;
  };
  // v3 签名覆盖的模型 ID(验过才可信,见 checks 里的「模型 ID」项)。
  answer?: {
    model: string;
    modelVerified: boolean;
    textVerified: boolean;
  };
  // v5 / v6 签名覆盖的请求字段。verified = 声明验签通过、规则被认可、值读得出。
  request?: { fields: VerifiedRequestField[] };
}

export interface VerifiedRequestField extends RequestField {
  verified: boolean;
}

const b64 = (s: string): Buffer => Buffer.from(s, 'base64');

/**
 * 纯核验:无 I/O、无 console、无 process.exit。`deps.verifyAttestationDoc` 默认走真
 * COSE 实现;单测可注入桩以独立验证签名/摘要/nonce/host 半边(无需伪造真 Nitro 文档)。
 */
export function verifyTeeExchange(
  input: TeeVerifyInput,
  deps: { verifyAttestationDoc?: AttestationVerifier } = {},
): TeeVerifyResult {
  const verifyAttestationDoc = deps.verifyAttestationDoc ?? (realVerifyAttestationDoc as AttestationVerifier);
  const t = input.proof;
  const full = input.requestBody !== undefined;
  const mode: TeeVerifyResult['mode'] = full ? 'full' : 'response-only';
  const checks: TeeCheck[] = [];

  // ① attestation:COSE/P-384 链到 AWS 根 + 有效期 + PCR0 == 审计值。异常不抛 —— 收成失败检查项。
  let att: AttestationVerdict | undefined;
  try {
    att = verifyAttestationDoc(b64(t.attestation), { now: input.now });
  } catch (err) {
    att = undefined;
    checks.push({ name: '远程证明', ok: false, detail: `attestation 解析/验证异常:${(err as Error).message}` });
  }
  if (att) {
    const chainOk = att.sigOk && att.chainOk && att.rootSelf && att.rootPinned;
    checks.push({ name: '远程证明', ok: chainOk, detail: chainOk ? `COSE/P-384 链到 AWS 根(指纹 ${att.rootFingerprint?.slice(0, 11)}…)` : 'attestation 链校验失败' });
    checks.push({ name: '证书有效期', ok: !!att.timeValid, detail: att.timeValid ? `链上证书均在有效期内(叶 notAfter ${att.leafNotAfter})` : `证书过期/未生效(叶 notAfter ${att.leafNotAfter})——无法确认新鲜` });
    const pcr0Ok = att.pcr0 === input.expectedPcr0;
    checks.push({ name: 'PCR0 比对', ok: pcr0Ok, detail: pcr0Ok ? 'PCR0 == 审计值(跑的是审计镜像)' : `PCR0 不符: ${String(att.pcr0).slice(0, 12)}… ≠ ${input.expectedPcr0.slice(0, 12)}…` });
    // ② 签名公钥被 attestation 背书
    const bound = !!att.publicKey && att.publicKey === t.public_key;
    checks.push({ name: '公钥绑定', ok: bound, detail: bound ? '签名公钥 == attestation 背书的公钥' : '签名公钥与 attestation 不符(换了把没被认证的钥匙)' });
    // ③ nonce 绑定:att 内嵌 nonce == proof 顶层 nonce(均被签名覆盖)。relay 端 nonce,一致性核对。
    const nonceOk = att.nonce === t.nonce;
    checks.push({ name: 'nonce 绑定', ok: nonceOk, detail: nonceOk ? 'att 内嵌 nonce == proof 顶层 nonce(均被签名覆盖)' : `nonce 不符:proof=${String(t.nonce).slice(0, 10)}… att=${String(att.nonce).slice(0, 10)}…(拼接/伪造)` });
  }

  // ④ 上游 host:签名覆盖、直接读。给了 expectedHost 则比对,否则展示由你判断。
  if (input.expectedHost) {
    const hostOk = t.upstream_host.toLowerCase() === input.expectedHost.toLowerCase();
    checks.push({ name: '上游 host', ok: hostOk, detail: hostOk ? `签名覆盖的上游 host == ${input.expectedHost}(path ${t.upstream_path})` : `上游 host = ${t.upstream_host},≠ 期望的 ${input.expectedHost}` });
  } else {
    checks.push({ name: '上游 host', ok: true, detail: `签名覆盖的上游 host = ${t.upstream_host}(path ${t.upstream_path};请自行核对是否官方端点)` });
  }

  // ⑤ 响应签名:对「重建声明」验签 + 收到字节哈希核对。
  const signature = verifySignatureCheck(t, input.responseBody);
  checks.push(signature.check);

  // ⑥ 请求绑定(full 档):你发的 body 哈希 == 签名覆盖的 request_body_sha256。
  if (full) {
    const reqOk = sha256(input.requestBody!).toString('hex') === t.request_body_sha256;
    checks.push({ name: '请求绑定', ok: reqOk, detail: reqOk ? '你发的请求体哈希 == 签名覆盖值(答的就是你这条请求)' : '你的请求体哈希 ≠ 签名覆盖值(请求被改 / 不是这条)' });
  }

  // ⑦ v3 模型 ID / 回答文字。
  const answer = typeof t.v === 'number' && t.v >= 3 && t.v <= 6 ? answerChecks(t, input.responseBody, signature.sigValid) : undefined;
  if (answer) checks.push(...answer.checks);
  if (isTurn(t)) checks.push(turnCheck(t, signature.sigValid));
  // ⑨ v5 / v6 请求参数。
  const request = hasRequestFields(t) ? requestFieldsCheck(t, signature.sigValid) : undefined;
  if (request) checks.push(request.check);

  const ok = checks.length > 0 && checks.every((c) => c.ok);
  const answerOk = Boolean(answer?.summary?.modelVerified && answer.summary.textVerified)
    && checks.every((c) => c.ok || c.name === '响应签名' || c.name === '请求绑定');
  return {
    ok,
    answerOk,
    mode,
    checks,
    attestation: { moduleId: att?.moduleId, pcr0: att?.pcr0, publicKey: att?.publicKey, nonce: att?.nonce },
    provenance: {
      upstreamHost: t.upstream_host,
      upstreamPath: t.upstream_path,
      httpMethod: t.http_method,
      httpStatus: t.http_status,
      respContentType: t.resp_content_type,
    },
    ...(answer?.summary ? { answer: answer.summary } : {}),
    ...(request?.fields ? { request: { fields: request.fields } } : {}),
  };
}

// v4 / v6:WebSocket 连接上的一轮。v5 / v6:带请求字段。
const isTurn = (t: TeeProofWire): boolean => t.v === 4 || t.v === 6;
const hasRequestFields = (t: TeeProofWire): boolean => t.v === 5 || t.v === 6;

function signedStatement(t: TeeProofWire): Buffer {
  const fields = {
    nonceB64: t.nonce,
    upstreamHost: t.upstream_host,
    upstreamPath: t.upstream_path,
    httpMethod: t.http_method,
    httpStatus: t.http_status,
    respContentType: t.resp_content_type,
    requestBodySha256Hex: t.request_body_sha256,
    responseBodySha256Hex: t.response_body_sha256,
  };
  if (typeof t.v !== 'number' || t.v < 3 || t.v > 6) return buildV2Statement(fields);
  const extracted = {
    modelRule: t.model_rule ?? '',
    responseModel: t.response_model ?? '',
    textRule: t.text_rule ?? '',
    responseTextSha256Hex: t.response_text_sha256 ?? '',
  };
  const turn = {
    messageRule: t.message_rule ?? '',
    contextRule: t.context_rule ?? '',
    requestContext: t.request_context ?? '',
  };
  // 写法不合法的请求字段不进声明:验签必然不过,不会把带换行的值拼成别的行。
  const requestFields = validRequestFields(t.request_fields) ? t.request_fields : [];
  if (t.v === 3) return buildV3Statement(fields, extracted);
  if (t.v === 4) return buildV4Statement(fields, extracted, turn);
  if (t.v === 5) return buildV5Statement(fields, extracted, requestFields);
  return buildV6Statement(fields, extracted, turn, requestFields);
}

// 重建声明(用 proof 自报的字段值)→ 用绑定公钥验签;再核对收到的字节哈希 == 签名覆盖的响应体哈希。
function verifySignatureCheck(t: TeeProofWire, responseBody: Buffer): { check: TeeCheck; sigValid: boolean } {
  try {
    if (hasRequestFields(t) && !validRequestFields(t.request_fields)) {
      return { sigValid: false, check: { name: '响应签名', ok: false, detail: '证明里的请求字段写法不合法(不是可信环境会签出来的形式)' } };
    }
    const statement = signedStatement(t);
    const pub = createPublicKey({ key: b64(t.public_key), format: 'der', type: 'spki' });
    const sigOk = edVerify(null, statement, pub, b64(t.signature));
    if (!sigOk) return { sigValid: false, check: { name: '响应签名', ok: false, detail: '验签失败:声明与签名不符(被改过)' } };
    const bodyOk = sha256(responseBody).toString('hex') === t.response_body_sha256;
    if (!bodyOk) {
      return { sigValid: true, check: { name: '响应签名', ok: false, detail: '签名有效但你收到的响应体哈希 ≠ 签名覆盖值(响应被改过)' } };
    }
    return { sigValid: true, check: { name: '响应签名', ok: true, detail: '声明验签通过,且你收到的响应体哈希吻合' } };
  } catch (err) {
    return { sigValid: false, check: { name: '响应签名', ok: false, detail: `验签异常:${(err as Error).message}` } };
  }
}

// v4:规则不被认可就是失败 —— 与提取规则不同,整包哈希的含义取决于它。
function turnCheck(t: TeeProofWire, sigValid: boolean): TeeCheck {
  const name = '这一轮的范围';
  if (!sigValid) return { name, ok: false, detail: '声明验签未通过,不可信' };
  const accepted = ACCEPTED_TURN_RULES[t.upstream_host.toLowerCase()]?.[t.upstream_path];
  if (!accepted || t.message_rule !== accepted.message || t.context_rule !== accepted.context) {
    return { name, ok: false, detail: `签名里的消息规则不是本验证器对 ${t.upstream_host}${t.upstream_path} 认可的规则(可能漏掉了部分回答)` };
  }
  return {
    name,
    ok: true,
    detail: t.request_context
      ? `长连接上的一轮:请求只带新增内容,接在上游的回答 ${t.request_context} 之后(前文由上游保存,由那一轮自己的证明覆盖)`
      : '长连接上的一轮:请求自带全部内容',
  };
}

// 规则写成用户认得的字段名:数组下标和 "*" 写成 [0]、[*],其余用点连接(messages[*].output_config.effort)。
export function requestFieldName(rule: string): string {
  return rule.split('/').slice(1)
    .map((token) => token.replaceAll('~1', '/').replaceAll('~0', '~'))
    .map((token, i) => (token === '*' || /^(0|[1-9][0-9]*)$/.test(token) ? `[${token}]` : `${i === 0 ? '' : '.'}${token}`))
    .join('');
}

/** 值写成给人看的样子;`absent` 是「未传递」。 */
export function requestFieldText(value: string): string {
  if (value === 'absent') return '未传递';
  if (value.startsWith('string:')) return value.slice('string:'.length);
  if (value.startsWith('number:')) return value.slice('number:'.length);
  if (value.startsWith('string-sha256:')) return `(较长或含非 ASCII 字符的字符串,SHA-256 ${value.slice('string-sha256:'.length, 'string-sha256:'.length + 12)}…)`;
  return value;
}

const TOP_EFFORT_RULE = '/output_config/effort';
const LAST_TURN_EFFORT_RULE = '/messages/*/output_config/effort';

// v5 / v6:只读签名覆盖的值(用户手里没有网关发给上游的那份请求体,无从重算)。规则逐条按 host+path 核对;
// 一条都不认可 = 不核对(给一条说明,不算失败)。认可的规则读不出值(unreadable / ambiguous)= 失败:
// 上游按什么执行无法确认,不能当成「未传递」。
function requestFieldsCheck(t: TeeProofWire, sigValid: boolean): { check: TeeCheck; fields?: VerifiedRequestField[] } {
  const name = '请求参数';
  if (!sigValid || !validRequestFields(t.request_fields)) return { check: { name, ok: false, detail: '声明验签未通过,请求参数不可信' } };
  const accepted = new Set(ACCEPTED_REQUEST_FIELD_RULES[t.upstream_host.toLowerCase()]?.[t.upstream_path.split('?')[0] ?? t.upstream_path] ?? []);
  const known = t.request_fields.filter((field) => accepted.has(field.rule));
  const unread = known.find((field) => field.value === 'unreadable' || field.value === 'ambiguous');
  const fields = t.request_fields.map((field) => ({ ...field, verified: !unread && accepted.has(field.rule) }));
  if (known.length === 0) {
    return { fields, check: { name, ok: true, detail: `未核对:签名里的请求字段规则不是本验证器对 ${t.upstream_host}${t.upstream_path} 认可的规则(其他检查项不受影响)` } };
  }
  if (unread) {
    return {
      fields,
      check: {
        name,
        ok: false,
        detail: unread.value === 'unreadable'
          ? '可信环境读不出发给上游的请求体(不是它能解开的 JSON),请求参数无法确认'
          : `发给上游的请求里 ${requestFieldName(unread.rule)} 所在的路径有成员重复出现,上游按哪一个执行无法确认`,
      },
    };
  }
  const value = (rule: string) => known.find((field) => field.rule === rule)?.value;
  const top = value(TOP_EFFORT_RULE);
  const last = value(LAST_TURN_EFFORT_RULE);
  const differs = top !== undefined && last !== undefined && last !== 'absent' && last !== top
    ? `;注意:对话里最后一条档位指令(${requestFieldText(last)})与顶层(${requestFieldText(top)})不同`
    : '';
  return {
    fields,
    check: {
      name,
      ok: true,
      detail: `发给上游的请求里(签名覆盖):${known.map((field) => `${requestFieldName(field.rule)} = ${requestFieldText(field.value)}`).join(';')}${differs}`,
    },
  };
}

// v3:规则须是本验证器对该 host+path 认可的那条,再用同一规则从收到的响应里重算、与签名覆盖的值比对。
// 值为空 = 飞地没覆盖这一项,不出检查项。规则不被认可 = 不核对(给一条说明,不算失败):整包哈希等其他项照常判定,
// 只是不替网关选的规则背书 —— 否则网关换一条规则就能取一个误导性的字段。
function answerChecks(t: TeeProofWire, responseBody: Buffer, sigValid: boolean): {
  checks: TeeCheck[];
  summary?: { model: string; modelVerified: boolean; textVerified: boolean };
} {
  if (!t.response_model && !t.response_text_sha256) return { checks: [] };
  const summary = { model: t.response_model ?? '', modelVerified: false, textVerified: false };
  const accepted = acceptedExtractRules(t.upstream_host, t.upstream_path);
  const ruleOk = Boolean(accepted && t.model_rule === accepted.model && t.text_rule === accepted.text);
  if (sigValid && !ruleOk) {
    return {
      summary,
      checks: [{
        name: '模型 ID 与回答文字',
        ok: true,
        detail: `未核对:签名里的提取规则不是本验证器对 ${t.upstream_host}${t.upstream_path} 认可的规则(其他检查项不受影响)`,
      }],
    };
  }
  const checks: TeeCheck[] = [];
  // v4 的 content-type 是握手响应的,回答固定是 SSE。
  const mine = extractV3(responseBody, { model: t.model_rule, text: t.text_rule }, isTurn(t) ? 'text/event-stream' : t.resp_content_type);
  if (t.response_model) {
    summary.modelVerified = sigValid && mine.responseModel === t.response_model;
    checks.push({
      name: '模型 ID',
      ok: summary.modelVerified,
      detail: !sigValid ? '声明验签未通过,模型 ID 不可信'
        : summary.modelVerified ? `上游返回的模型 ID = ${t.response_model}(签名覆盖,与你收到的响应一致)`
          : `签名覆盖的模型 ID ${t.response_model} ≠ 你收到的响应里的 ${mine.responseModel || '(空)'}`,
    });
  }
  if (t.response_text_sha256) {
    summary.textVerified = sigValid && mine.responseTextSha256Hex === t.response_text_sha256;
    checks.push({
      name: '回答文字',
      ok: summary.textVerified,
      detail: !sigValid ? '声明验签未通过,回答文字不可信'
        : summary.textVerified ? '你收到的回答文字与上游原样一致(工具调用、思考内容不在这一项里)'
          : '你收到的回答文字与签名覆盖的不一致(被改过)',
    });
  }
  return { checks, summary };
}

// production 流式下发:relay 原生透传的上游 SSE 字节之后附一条流末 SSE 注释
//   : tee-proof {json}\n\n
// 注释行按 SSE 规范会被客户端解析器丢弃,不会被当成上游事件去校验。
// 旧格式 `event: tee.proof\ndata: {json}\n\n` 仍然识别,已保存的旧响应照常可验。
// 验证方先剥末尾 proof,再以签名哈希为闸剥记录边界 keepalive,还原飞地签名的上游原文。
// 从末尾定位(proof 永远是最后一条记录),避免上游内容里偶现同名字串。
export const TEE_PROOF_COMMENT = 'tee-proof';
export const TEE_PROOF_EVENT = 'tee.proof'; // 旧格式事件名
// API relay transport-only comment written before the first upstream byte or
// between complete SSE records when a slow native stream must survive proxy idle.
// It is not part of the upstream response signed by the enclave.
export const WOKEY_SSE_TRANSPORT_KEEPALIVE_V1 = ': wokey-transport-keepalive-v1\n\n';

export interface ParsedTeeProofStream {
  body: Buffer; // 上游原文(飞地签名的字节)
  proof?: TeeProofWire; // 末尾 tee-proof 注释或旧 tee.proof 事件(无则 undefined)
  ignoredTransportKeepaliveBytes?: number;
  ignoredTransportKeepaliveCount?: number;
  ignoredLeadingBlankBytes?: number; // 粘贴 body+proof 尾段时用户手动多加的开头空行,经 proof hash 证明后忽略
  restoredLfLineEndings?: number; // 保存时被工具(Windows 重定向/记事本)改成 CRLF 的换行数,经 proof hash 证明后还原为 LF
  savedFileEncoding?: SavedCaptureEncoding; // 文件被保存工具转了编码,已先转回 UTF-8 再解析(结果仍由签名哈希判定)
}

// 抓包文件的文本编码被保存工具改过:Windows PowerShell 5.1 的 `>` 重定向写 UTF-16LE(带 BOM),
// 记事本等可能在开头加 UTF-8 BOM。上游 SSE / multipart 是不带 BOM 的 UTF-8,原样字节不可能是这两种形态,
// 所以先转回 UTF-8 再解析不会让本应通过的响应失败;转回后是否就是签名覆盖的字节,仍由 response hash 判定。
export type SavedCaptureEncoding = 'utf-8-bom' | 'utf-16le' | 'utf-16be';

export function decodeSavedCapture(bytes: Buffer): { bytes: Buffer; encoding?: SavedCaptureEncoding } {
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return { bytes: Buffer.from(bytes.subarray(3)), encoding: 'utf-8-bom' };
  }
  let encoding: 'utf-16le' | 'utf-16be' | undefined;
  let start = 0;
  if (bytes[0] === 0xff && bytes[1] === 0xfe) {
    encoding = 'utf-16le';
    start = 2;
  } else if (bytes[0] === 0xfe && bytes[1] === 0xff) {
    encoding = 'utf-16be';
    start = 2;
  } else if (looksLikeBomlessUtf16(bytes, 1)) {
    encoding = 'utf-16le';
  } else if (looksLikeBomlessUtf16(bytes, 0)) {
    encoding = 'utf-16be';
  }
  if (!encoding) return { bytes };
  const units = Buffer.from(bytes.subarray(start, bytes.length - ((bytes.length - start) % 2)));
  if (encoding === 'utf-16be') units.swap16();
  return { bytes: Buffer.from(new TextDecoder('utf-16le').decode(units), 'utf8'), encoding };
}

// 无 BOM 的 UTF-16:开头 32 个码元都是 ASCII(高字节为 0、低字节非 0)。zeroAt=1 为 LE,0 为 BE。
function looksLikeBomlessUtf16(bytes: Buffer, zeroAt: 0 | 1): boolean {
  if (bytes.length < 8 || bytes.length % 2 !== 0) return false;
  const end = Math.min(bytes.length, 64);
  for (let i = 0; i < end; i += 2) {
    if (bytes[i + zeroAt] !== 0 || bytes[i + 1 - zeroAt] === 0) return false;
  }
  return true;
}

type MultipartPart = {
  headers: string;
  body: Buffer;
  nextBoundaryOffset: number;
};

export function parseTeeProofEvent(stream: string | Buffer | Uint8Array): ParsedTeeProofStream {
  const bytes = teeCaptureBytes(stream);
  const located = locateTrailingTeeProof(bytes);
  if (!located) return { body: bytes };
  try {
    const proof = JSON.parse(located.json) as TeeProofWire;
    const normalized = removeTransportKeepalivesIfSignedHashMatches(
      Buffer.from(bytes.subarray(0, located.offset)),
      proof,
    );
    return {
      body: normalized.body,
      proof,
      ignoredTransportKeepaliveBytes: normalized.ignoredTransportKeepaliveBytes,
      ignoredTransportKeepaliveCount: normalized.ignoredTransportKeepaliveCount,
    };
  } catch {
    return { body: bytes };
  }
}

// 取流末最后一条 proof 记录:注释格式 `: tee-proof {json}` 或旧事件格式 `event: tee.proof`。
// 两者都必须从行首开始、且之后只剩空白。
function locateTrailingTeeProof(bytes: Buffer): { offset: number; json: string } | undefined {
  const candidates = [
    lastLineStart(bytes, `: ${TEE_PROOF_COMMENT} `),
    lastLineStart(bytes, `event: ${TEE_PROOF_EVENT}\n`),
    lastLineStart(bytes, `event: ${TEE_PROOF_EVENT}\r\n`),
  ];
  const offset = Math.max(...candidates);
  if (offset < 0) return undefined;
  const block = bytes.subarray(offset).toString('utf8');
  // 注释格式容忍结尾缺空行(终端复制常丢尾换行);JSON 不含裸换行,其后只能是空白。
  const match = block.match(/^: tee-proof ([^\r\n]+)[\t\n\r ]*$/)
    ?? block.match(/^event: tee\.proof\r?\ndata: ([^\r\n]+)\r?\n\r?\n[\t\n\r ]*$/);
  return match ? { offset, json: match[1] } : undefined;
}

function lastLineStart(bytes: Buffer, marker: string): number {
  const needle = Buffer.from(marker, 'utf8');
  for (let idx = bytes.lastIndexOf(needle); idx >= 0; idx = idx === 0 ? -1 : bytes.lastIndexOf(needle, idx - 1)) {
    if (idx === 0 || bytes[idx - 1] === 0x0a || bytes[idx - 1] === 0x0d) return idx;
  }
  return -1;
}

export function parseTeeProofCapture(stream: string | Buffer | Uint8Array, contentType?: string): ParsedTeeProofStream {
  const decoded = typeof stream === 'string' ? { bytes: teeCaptureBytes(stream) } : decodeSavedCapture(teeCaptureBytes(stream));
  const withEncoding = (parsed: ParsedTeeProofStream): ParsedTeeProofStream =>
    decoded.encoding ? { ...parsed, savedFileEncoding: decoded.encoding } : parsed;
  const parsedSse = parseTeeProofEvent(decoded.bytes);
  if (parsedSse.proof) return withEncoding(restoreLfLineEndingsIfSignedHashMatches(parsedSse));
  return withEncoding(parseTeeProofMultipartResponse(decoded.bytes, contentType) ?? parsedSse);
}

export function parseTeeProofMultipartResponse(
  stream: string | Buffer | Uint8Array,
  contentType?: string,
): ParsedTeeProofStream | undefined {
  const bytes = teeCaptureBytes(stream);
  const first = firstMultipartBoundary(bytes);
  const boundary = multipartBoundary(bytes, contentType, first);
  if (!boundary) return undefined;
  const boundaryBytes = Buffer.from(`--${boundary}`, 'utf8');
  const startOffset = first?.boundary === boundary ? first.offset : 0;
  if (startOffset > 0) {
    const tailCapture = parseTeeProofMultipartTailCapture(bytes, boundaryBytes, startOffset);
    if (tailCapture) return tailCapture;
  }
  const capture = bytes.subarray(startOffset);
  const firstBoundary = readMultipartBoundary(capture, boundaryBytes, 0);
  if (!firstBoundary || firstBoundary.closing) return undefined;
  const responsePart = readMultipartPart(capture, boundaryBytes, firstBoundary.nextOffset);
  if (!responsePart) return undefined;
  const proofBoundary = readMultipartBoundary(capture, boundaryBytes, responsePart.nextBoundaryOffset);
  if (!proofBoundary || proofBoundary.closing) return undefined;
  const proofPart = readMultipartPart(capture, boundaryBytes, proofBoundary.nextOffset);
  if (!proofPart) return undefined;
  const closingBoundary = readMultipartBoundary(capture, boundaryBytes, proofPart.nextBoundaryOffset);
  if (!closingBoundary?.closing) return undefined;

  let proof: TeeProofWire | undefined;
  try {
    const parsed = JSON.parse(proofPart.body.toString('utf8'));
    if (parsed?.type !== 'tee.proof_unavailable') proof = parsed as TeeProofWire;
  } catch {
    proof = undefined;
  }
  return { body: responsePart.body, proof };
}

function parseTeeProofMultipartTailCapture(bytes: Buffer, boundaryBytes: Buffer, boundaryOffset: number): ParsedTeeProofStream | undefined {
  if (boundaryOffset <= 0) return undefined;
  const capture = bytes.subarray(boundaryOffset);
  const proofBoundary = readMultipartBoundary(capture, boundaryBytes, 0);
  if (!proofBoundary || proofBoundary.closing) return undefined;
  const proofPart = readMultipartPart(capture, boundaryBytes, proofBoundary.nextOffset);
  if (!proofPart || !isProofPartHeaders(proofPart.headers)) return undefined;
  const closingBoundary = readMultipartBoundary(capture, boundaryBytes, proofPart.nextBoundaryOffset);
  if (!closingBoundary?.closing) return undefined;

  let proof: TeeProofWire | undefined;
  try {
    const parsed = JSON.parse(proofPart.body.toString('utf8'));
    if (parsed?.type !== 'tee.proof_unavailable') proof = parsed as TeeProofWire;
  } catch {
    proof = undefined;
  }
  const normalized = removeLeadingBlankLinesIfSignedHashMatches(
    stripBoundarySeparatorLineEnding(bytes.subarray(0, boundaryOffset)),
    proof,
  );
  return { body: normalized.body, proof, ignoredLeadingBlankBytes: normalized.ignoredLeadingBlankBytes };
}

function teeCaptureBytes(stream: string | Buffer | Uint8Array): Buffer {
  return typeof stream === 'string'
    ? Buffer.from(stream, 'utf8')
    : Buffer.isBuffer(stream)
      ? stream
      : Buffer.from(stream);
}

function multipartBoundary(bytes: Buffer, contentType?: string, first = firstMultipartBoundary(bytes)): string | undefined {
  const fromContentType = contentType?.match(/boundary="?([^";]+)"?/i)?.[1];
  if (fromContentType) return fromContentType;
  return first?.boundary;
}

function firstMultipartBoundary(bytes: Buffer): { boundary: string; offset: number } | undefined {
  let start = bytes.subarray(0, 2).equals(Buffer.from('--')) ? 0 : -1;
  if (start < 0) {
    for (let i = 0; i < bytes.length; i++) {
      if (bytes[i] === 10 && bytes[i + 1] === 45 && bytes[i + 2] === 45) {
        start = i + 1;
        break;
      }
    }
  }
  if (start < 0) return undefined;
  const lineEnd = bytes.indexOf(0x0a, start);
  if (lineEnd < 0) return undefined;
  let firstLine = bytes.subarray(start, lineEnd).toString('utf8');
  if (firstLine.endsWith('\r')) firstLine = firstLine.slice(0, -1);
  if (!firstLine.startsWith('--') || firstLine.endsWith('--')) return undefined;
  return { boundary: firstLine.slice(2), offset: start };
}

function readMultipartBoundary(bytes: Buffer, boundaryBytes: Buffer, offset: number): { closing: boolean; nextOffset: number } | undefined {
  if (!bytes.subarray(offset, offset + boundaryBytes.length).equals(boundaryBytes)) return undefined;
  let p = offset + boundaryBytes.length;
  const closing = bytes[p] === 45 && bytes[p + 1] === 45;
  if (closing) p += 2;
  if (closing && p === bytes.length) return { closing, nextOffset: p };
  const nextOffset = consumeLineEnding(bytes, p);
  if (nextOffset < 0) return undefined;
  return { closing, nextOffset };
}

function readMultipartPart(bytes: Buffer, boundaryBytes: Buffer, offset: number): MultipartPart | undefined {
  const headerEnd = multipartHeaderEnd(bytes, offset);
  if (!headerEnd) return undefined;
  const headers = bytes.subarray(offset, headerEnd.headerEnd).toString('utf8');
  const length = multipartContentLength(headers);
  const bodyStart = headerEnd.bodyStart;
  let bodyEnd = -1;
  let nextBoundaryOffset = -1;
  if (length !== undefined) {
    const expectedEnd = bodyStart + length;
    if (expectedEnd <= bytes.length) {
      const expectedNext = consumeLineEnding(bytes, expectedEnd);
      if (expectedNext >= 0 && bytes.subarray(expectedNext, expectedNext + boundaryBytes.length).equals(boundaryBytes)) {
        bodyEnd = expectedEnd;
        nextBoundaryOffset = expectedNext;
      }
    }
  }
  if (bodyEnd < 0) {
    const crlfBoundary = bytes.indexOf(Buffer.concat([Buffer.from('\r\n', 'utf8'), boundaryBytes]), bodyStart);
    const lfBoundary = bytes.indexOf(Buffer.concat([Buffer.from('\n', 'utf8'), boundaryBytes]), bodyStart);
    let marker = -1;
    let markerLength = 0;
    if (crlfBoundary >= 0 && (lfBoundary < 0 || crlfBoundary <= lfBoundary)) {
      marker = crlfBoundary;
      markerLength = 2;
    } else if (lfBoundary >= 0) {
      marker = lfBoundary;
      markerLength = 1;
    }
    if (marker < 0) return undefined;
    bodyEnd = marker;
    nextBoundaryOffset = marker + markerLength;
  }
  return {
    headers,
    body: Buffer.from(bytes.subarray(bodyStart, bodyEnd)),
    nextBoundaryOffset,
  };
}

function multipartHeaderEnd(bytes: Buffer, offset: number): { headerEnd: number; bodyStart: number } | undefined {
  const crlf = bytes.indexOf(Buffer.from('\r\n\r\n', 'utf8'), offset);
  const lf = bytes.indexOf(Buffer.from('\n\n', 'utf8'), offset);
  if (crlf >= 0 && (lf < 0 || crlf < lf)) return { headerEnd: crlf, bodyStart: crlf + 4 };
  if (lf >= 0) return { headerEnd: lf, bodyStart: lf + 2 };
  return undefined;
}

function multipartContentLength(headers: string): number | undefined {
  for (const line of headers.split(/\r?\n/)) {
    const match = line.match(/^content-length:\s*(\d+)\s*$/i);
    if (!match) continue;
    const value = Number.parseInt(match[1], 10);
    return Number.isFinite(value) && value >= 0 ? value : undefined;
  }
  return undefined;
}

function consumeLineEnding(bytes: Buffer, offset: number): number {
  if (bytes[offset] === 13 && bytes[offset + 1] === 10) return offset + 2;
  if (bytes[offset] === 10) return offset + 1;
  return -1;
}

function isProofPartHeaders(headers: string): boolean {
  return /content-disposition:\s*[^;\r\n]*(?:;\s*)?name="?proof"?/i.test(headers)
    || /content-type:\s*application\/[^;\r\n]*proof[^;\r\n]*/i.test(headers);
}

function stripBoundarySeparatorLineEnding(bytes: Buffer): Buffer {
  if (bytes.length >= 2 && bytes[bytes.length - 2] === 13 && bytes[bytes.length - 1] === 10) {
    return Buffer.from(bytes.subarray(0, bytes.length - 2));
  }
  if (bytes.length >= 1 && bytes[bytes.length - 1] === 10) {
    return Buffer.from(bytes.subarray(0, bytes.length - 1));
  }
  return Buffer.from(bytes);
}

function removeLeadingBlankLinesIfSignedHashMatches(
  body: Buffer,
  proof?: TeeProofWire,
): { body: Buffer; ignoredLeadingBlankBytes?: number } {
  const expected = typeof proof?.response_body_sha256 === 'string'
    ? proof.response_body_sha256.toLowerCase()
    : '';
  if (!/^[a-f0-9]{64}$/.test(expected)) return { body };
  if (sha256(body).toString('hex') === expected) return { body };

  let offset = 0;
  for (;;) {
    const next = consumeLeadingBlankLine(body, offset);
    if (next <= offset) return { body };
    offset = next;
    const candidate = Buffer.from(body.subarray(offset));
    if (sha256(candidate).toString('hex') === expected) {
      return { body: candidate, ignoredLeadingBlankBytes: offset };
    }
  }
}

function removeTransportKeepalivesIfSignedHashMatches(
  body: Buffer,
  proof?: TeeProofWire,
): {
  body: Buffer;
  ignoredTransportKeepaliveBytes?: number;
  ignoredTransportKeepaliveCount?: number;
} {
  const expected = typeof proof?.response_body_sha256 === 'string'
    ? proof.response_body_sha256.toLowerCase()
    : '';
  if (!/^[a-f0-9]{64}$/.test(expected)) return { body };
  if (sha256(body).toString('hex') === expected) return { body };

  const marker = Buffer.from(WOKEY_SSE_TRANSPORT_KEEPALIVE_V1, 'utf8');
  const kept: Buffer[] = [];
  let searchOffset = 0;
  let copyOffset = 0;
  let count = 0;
  for (;;) {
    const index = body.indexOf(marker, searchOffset);
    if (index < 0) break;
    const atRecordBoundary = index === 0
      || (index >= 2 && body[index - 2] === 10 && body[index - 1] === 10)
      || (index >= 4
        && body[index - 4] === 13 && body[index - 3] === 10
        && body[index - 2] === 13 && body[index - 1] === 10);
    if (!atRecordBoundary) {
      searchOffset = index + 1;
      continue;
    }
    kept.push(Buffer.from(body.subarray(copyOffset, index)));
    copyOffset = index + marker.length;
    searchOffset = copyOffset;
    count += 1;
  }
  if (count > 0) {
    kept.push(Buffer.from(body.subarray(copyOffset)));
    const candidate = Buffer.concat(kept);
    if (sha256(candidate).toString('hex') === expected) {
      return {
        body: candidate,
        ignoredTransportKeepaliveBytes: count * marker.length,
        ignoredTransportKeepaliveCount: count,
      };
    }
  }
  return { body };
}

// 落盘的抓包文件(不是在线代理看到的字节)常被 Windows 工具把 LF 改成 CRLF:PowerShell 的 `>` 重定向、
// 记事本另存等。上游 SSE 只用 LF,换行只出现在记录分隔处(JSON 里的换行是转义的),所以把 CRLF 还原成 LF
// 不改动任何事件内容;仍以签名哈希为闸,还原后对上签名覆盖的 hash 才采用,否则原样返回、照常判失败。
function restoreLfLineEndingsIfSignedHashMatches(parsed: ParsedTeeProofStream): ParsedTeeProofStream {
  const expected = typeof parsed.proof?.response_body_sha256 === 'string'
    ? parsed.proof.response_body_sha256.toLowerCase()
    : '';
  if (!/^[a-f0-9]{64}$/.test(expected)) return parsed;
  if (sha256(parsed.body).toString('hex') === expected) return parsed;
  const crlf = Buffer.from('\r\n', 'utf8');
  const parts: Buffer[] = [];
  let copyOffset = 0;
  let count = 0;
  for (;;) {
    const index = parsed.body.indexOf(crlf, copyOffset);
    if (index < 0) break;
    parts.push(Buffer.from(parsed.body.subarray(copyOffset, index)), Buffer.from('\n', 'utf8'));
    copyOffset = index + 2;
    count += 1;
  }
  if (count === 0) return parsed;
  parts.push(Buffer.from(parsed.body.subarray(copyOffset)));
  const normalized = removeTransportKeepalivesIfSignedHashMatches(Buffer.concat(parts), parsed.proof);
  if (sha256(normalized.body).toString('hex') !== expected) return parsed;
  return {
    body: normalized.body,
    proof: parsed.proof,
    ignoredTransportKeepaliveBytes: normalized.ignoredTransportKeepaliveBytes,
    ignoredTransportKeepaliveCount: normalized.ignoredTransportKeepaliveCount,
    restoredLfLineEndings: count,
  };
}

function consumeLeadingBlankLine(bytes: Buffer, offset: number): number {
  let p = offset;
  while (bytes[p] === 32 || bytes[p] === 9) p++;
  if (bytes[p] === 13 && bytes[p + 1] === 10) return p + 2;
  if (bytes[p] === 10) return p + 1;
  return -1;
}
