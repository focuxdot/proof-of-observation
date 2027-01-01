// 签名覆盖规范(v2 字段分解 + v3 模型 ID 与回答文字 + v4 WebSocket 上的一轮 + v5/v6 请求里的字段) —— the signing statements.
//
// 飞地(Rust `enclave/src/statement.rs`、`extract.rs`、`request_fields.rs`)、本文件(verifier)、浏览器(docs/tee-verify.html)
// 三处必须**逐字节**产出同一份声明,否则验签必崩 —— 自证的承重墙。golden 向量锁死:`signing-vectors.json`
// cases_v2 … cases_v6 + `signing-vectors.test.ts` + 飞地 `statement.rs` 的 golden 测试。
//
// 路由/来源明文可还原、请求体/响应体各自哈希,一个 Ed25519 盖整份声明。
//
// 声明逐行布局(每行含末尾 \n,包括域名行与最后一行):
//   tee-exchange-v2\n
//   nonce=<base64>\n
//   upstream-host=<host 小写>\n
//   upstream-path=<path,只取 ? 之前>\n
//   http-method=<METHOD 大写>\n
//   http-status=<十进制>\n
//   resp-content-type=<原值>\n
//   request-body-sha256=<hex>\n
//   response-body-sha256=<hex>\n
// Ed25519 直接对整块字节签。
//
// v3(`tee-exchange-v3`)= 上面 9 行(域名换成 v3,response-body-sha256 是解开 Content-Encoding 后的内容),
// 再接 4 行:model-rule / response-model / text-rule / response-text-sha256。规则由网关每请求传给飞地,
// 飞地按规则从解开后的 SSE 里取值;规则原文签进声明,验证方按 host 核对是不是认可的那条。

import { createHash } from 'node:crypto';

export function sha256(data: Buffer): Buffer {
  return createHash('sha256').update(data).digest();
}

export const SIGNING_DOMAIN_V2 = 'tee-exchange-v2';

// 只取 ? 之前的路径(query string 不进签名)。
export function pathWithoutQuery(path: string): string {
  const q = path.indexOf('?');
  return q >= 0 ? path.slice(0, q) : path;
}

// 声明的字段视图。签名方与验证方都用这些**确切值**重建同一份声明:
//  · 签名方(飞地):host/path/method/status/ct 来自本次出口;两个 *Sha256Hex 由 body 现算。
//  · 验证方:全部取自 proof(再额外用收到的字节/自己的请求体复核两个哈希)。
export interface V2StatementFields {
  nonceB64: string;
  upstreamHost: string;
  upstreamPath: string; // 传入可含 query,内部 strip
  httpMethod: string;
  httpStatus: number;
  respContentType: string;
  requestBodySha256Hex: string;
  responseBodySha256Hex: string;
}

// 承重墙:从字段值重建待签声明字节。**所有可还原值禁含 CR/LF**(飞地入站已拒;调用方保证)。
export function buildV2Statement(f: V2StatementFields): Buffer {
  const lines = [
    SIGNING_DOMAIN_V2,
    `nonce=${f.nonceB64}`,
    `upstream-host=${f.upstreamHost.toLowerCase()}`,
    `upstream-path=${pathWithoutQuery(f.upstreamPath)}`,
    `http-method=${f.httpMethod.toUpperCase()}`,
    `http-status=${String(f.httpStatus)}`,
    `resp-content-type=${f.respContentType}`,
    `request-body-sha256=${f.requestBodySha256Hex}`,
    `response-body-sha256=${f.responseBodySha256Hex}`,
  ];
  return Buffer.from(lines.map((l) => `${l}\n`).join(''), 'utf8');
}

// 签名方便利:给 body,现算两段哈希并产出待签声明(enclave 走这条;golden 也走这条生成期望值)。
export function computeV2SigningMaterial(input: {
  nonceB64: string;
  upstreamHost: string;
  upstreamPath: string;
  httpMethod: string;
  httpStatus: number;
  respContentType: string;
  requestBody: Buffer;
  responseBody: Buffer;
}): {
  statement: Buffer;
  digests: { requestBody: Buffer; responseBody: Buffer };
} {
  const requestBody = sha256(input.requestBody);
  const responseBody = sha256(input.responseBody);
  const statement = buildV2Statement({
    nonceB64: input.nonceB64,
    upstreamHost: input.upstreamHost,
    upstreamPath: input.upstreamPath,
    httpMethod: input.httpMethod,
    httpStatus: input.httpStatus,
    respContentType: input.respContentType,
    requestBodySha256Hex: requestBody.toString('hex'),
    responseBodySha256Hex: responseBody.toString('hex'),
  });
  return { statement, digests: { requestBody, responseBody } };
}
// ---------------------------------------------------------------------------------------------
// v3:模型 ID 与回答文字

export const SIGNING_DOMAIN_V3 = 'tee-exchange-v3';

export interface V3Extraction {
  modelRule: string;
  responseModel: string;
  textRule: string;
  responseTextSha256Hex: string;
}

function extractedLines(domain: string, f: V2StatementFields, x: V3Extraction): string[] {
  return [
    domain,
    `nonce=${f.nonceB64}`,
    `upstream-host=${f.upstreamHost.toLowerCase()}`,
    `upstream-path=${pathWithoutQuery(f.upstreamPath)}`,
    `http-method=${f.httpMethod.toUpperCase()}`,
    `http-status=${String(f.httpStatus)}`,
    `resp-content-type=${f.respContentType}`,
    `request-body-sha256=${f.requestBodySha256Hex}`,
    `response-body-sha256=${f.responseBodySha256Hex}`,
    `model-rule=${x.modelRule}`,
    `response-model=${x.responseModel}`,
    `text-rule=${x.textRule}`,
    `response-text-sha256=${x.responseTextSha256Hex}`,
  ];
}

export function buildV3Statement(f: V2StatementFields, x: V3Extraction): Buffer {
  return Buffer.from(extractedLines(SIGNING_DOMAIN_V3, f, x).map((l) => `${l}\n`).join(''), 'utf8');
}

// ---------------------------------------------------------------------------------------------
// v4:WebSocket 连接上的一轮。前 13 行与 v3 相同(域名换成 v4),其中:
//   http-method / http-status / resp-content-type 是握手的(GET、101、一般为空);
//   request-body-sha256 是这一轮的请求消息;
//   response-body-sha256 是回答:按 message-rule 属于回答的每条消息写成一个 SSE 事件
//   `event: <type>\ndata: <原文>\n\n`,依次拼接,用户收到的就是这份字节。
// 再接 3 行:
//   message-rule=<规则>\n
//   context-rule=<规则>\n
//   request-context=<请求接在哪条回答后面,空=请求自带全部内容>\n
// 规则语法见 enclave/src/ws_turn.rs。

export const SIGNING_DOMAIN_V4 = 'tee-exchange-v4';

export interface V4Turn {
  messageRule: string;
  contextRule: string;
  requestContext: string;
}

function turnLines(domain: string, f: V2StatementFields, x: V3Extraction, t: V4Turn): string[] {
  return [
    ...extractedLines(domain, f, x),
    `message-rule=${t.messageRule}`,
    `context-rule=${t.contextRule}`,
    `request-context=${t.requestContext}`,
  ];
}

export function buildV4Statement(f: V2StatementFields, x: V3Extraction, t: V4Turn): Buffer {
  return Buffer.from(turnLines(SIGNING_DOMAIN_V4, f, x, t).map((l) => `${l}\n`).join(''), 'utf8');
}

// ---------------------------------------------------------------------------------------------
// v5 / v6:请求里的字段。v5 = v3 的 13 行(域名换成 v5),v6 = v4 的 16 行(域名换成 v6),再对每条规则接 2 行:
//   request-field-rule=<规则>\n
//   request-field-value=<飞地按规则从它发给上游的请求体(v6:这一轮的请求消息)里读到的值>\n
// 规则是 JSON Pointer;在数组里 "*" 指每个元素,取最后一个能走通的。值的写法(enclave/src/request_fields.rs):
//   absent / null / true / false / object / array / ambiguous(路径上的成员在同一对象里出现两次)/ unreadable(请求体读不出)
//   number:<文本> / string:<至多 128 字节的 %x20-7E> / string-sha256:<其余字符串 UTF-8 字节的 SHA-256>
// 网关改写过请求后,用户手里没有发给上游的那份请求体,所以验证方不重算,只读签名覆盖的值,并按 host + path 核对规则。

export const SIGNING_DOMAIN_V5 = 'tee-exchange-v5';
export const SIGNING_DOMAIN_V6 = 'tee-exchange-v6';

export interface RequestField {
  rule: string;
  value: string;
}

function requestFieldLines(fields: RequestField[]): string[] {
  return fields.flatMap((field) => [`request-field-rule=${field.rule}`, `request-field-value=${field.value}`]);
}

export function buildV5Statement(f: V2StatementFields, x: V3Extraction, requestFields: RequestField[]): Buffer {
  return Buffer.from(
    [...extractedLines(SIGNING_DOMAIN_V5, f, x), ...requestFieldLines(requestFields)].map((l) => `${l}\n`).join(''),
    'utf8',
  );
}

export function buildV6Statement(f: V2StatementFields, x: V3Extraction, t: V4Turn, requestFields: RequestField[]): Buffer {
  return Buffer.from(
    [...turnLines(SIGNING_DOMAIN_V6, f, x, t), ...requestFieldLines(requestFields)].map((l) => `${l}\n`).join(''),
    'utf8',
  );
}

export const REQUEST_FIELD_MAX_RULES = 16;
export const REQUEST_FIELD_MAX_RULE_LEN = 256;
const REQUEST_FIELD_RULE = /^(?:\/(?:[\x21-\x2e\x30-\x7d]|~[01])*)+$/;
const REQUEST_FIELD_VALUE = /^(?:absent|ambiguous|unreadable|null|true|false|object|array|number:[0-9eE+.-]{1,40}|string:[\x20-\x7e]{0,128}|string-sha256:[0-9a-f]{64})$/;

/**
 * proof 里的请求字段是不是飞地会签出来的写法:1 到 16 条、规则不重复、规则和值都符合语法。
 * 两者都不含换行,所以重建声明时各行的边界只有一种读法。
 */
export function validRequestFields(fields: unknown): fields is RequestField[] {
  if (!Array.isArray(fields) || fields.length === 0 || fields.length > REQUEST_FIELD_MAX_RULES) return false;
  const seen = new Set<string>();
  for (const field of fields) {
    if (field === null || typeof field !== 'object') return false;
    const { rule, value } = field as Record<string, unknown>;
    if (typeof rule !== 'string' || typeof value !== 'string') return false;
    if (rule.length > REQUEST_FIELD_MAX_RULE_LEN || !REQUEST_FIELD_RULE.test(rule) || !REQUEST_FIELD_VALUE.test(value)) return false;
    if (seen.has(rule)) return false;
    seen.add(rule);
  }
  return true;
}

// 规则语法(每字节 %x21-7E,最长 256 字节):
//   rule      = *condition pointer
//   condition = "[" pointer "=" literal "]"
//   pointer   = 1*( "/" token )   ; RFC 6901 JSON Pointer,不含 "[" "]" "="
//   literal   = 1*( %x21-7E 除 "[" "]" )
// 事件 JSON 在每个 condition 指针处都是等于 literal 的字符串时命中,取 pointer 处的字符串。
export const EXTRACT_MAX_RULE_LEN = 256;
export const EXTRACT_MAX_EVENT_BYTES = 1024 * 1024;
export const EXTRACT_MAX_MODEL_LEN = 128;

export interface ExtractRule {
  raw: string;
  conditions: Array<[string, string]>;
  target: string;
}

function printableAscii(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

function validPointer(p: string): boolean {
  if (!p.startsWith('/') || /[[\]=]/.test(p)) return false;
  for (let i = 0; i < p.length; i += 1) {
    if (p[i] === '~' && p[i + 1] !== '0' && p[i + 1] !== '1') return false;
  }
  return true;
}

export function parseExtractRule(raw: string): ExtractRule | null {
  if (!raw || raw.length > EXTRACT_MAX_RULE_LEN || !printableAscii(raw)) return null;
  const conditions: Array<[string, string]> = [];
  let rest = raw;
  while (rest.startsWith('[')) {
    const end = rest.indexOf(']');
    if (end < 0) return null;
    const inner = rest.slice(1, end);
    const eq = inner.indexOf('=');
    if (eq < 0) return null;
    const pointer = inner.slice(0, eq);
    const literal = inner.slice(eq + 1);
    if (!validPointer(pointer) || !literal || literal.includes('[')) return null;
    conditions.push([pointer, literal]);
    rest = rest.slice(end + 1);
  }
  if (!validPointer(rest)) return null;
  return { raw, conditions, target: rest };
}

// 与 serde_json `Value::pointer` 相同:~1 → "/" 再 ~0 → "~";数组下标不许前导 0 或 "+"。
function jsonPointerGet(value: unknown, pointer: string): unknown {
  let target: unknown = value;
  for (const rawToken of pointer.split('/').slice(1)) {
    const token = rawToken.replaceAll('~1', '/').replaceAll('~0', '~');
    if (Array.isArray(target)) {
      if (!/^(0|[1-9][0-9]*)$/.test(token)) return undefined;
      target = target[Number(token)];
    } else if (target !== null && typeof target === 'object') {
      if (!Object.prototype.hasOwnProperty.call(target, token)) return undefined;
      target = (target as Record<string, unknown>)[token];
    } else {
      return undefined;
    }
    if (target === undefined) return undefined;
  }
  return target;
}

function selectByRule(rule: ExtractRule, event: unknown): string | undefined {
  for (const [pointer, literal] of rule.conditions) {
    if (jsonPointerGet(event, pointer) !== literal) return undefined;
  }
  const value = jsonPointerGet(event, rule.target);
  return typeof value === 'string' ? value : undefined;
}

function validModel(s: string): boolean {
  return s.length > 0 && s.length <= EXTRACT_MAX_MODEL_LEN && printableAscii(s);
}

export function isEventStream(contentType: string): boolean {
  return (contentType.split(';')[0] ?? '').trim().toLowerCase() === 'text/event-stream';
}

// 飞地用 serde_json 解析事件,JSON.parse 比它宽:这里补上 serde_json 会拒绝的三种情况,判定才一致 ——
// 不成对的 \u 代理项(\ud83d 单独出现)、溢出成无穷大的数字(1e309)、容器嵌套超过 127 层。
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
export const EXTRACT_MAX_JSON_DEPTH = 127;

function outsideSerdeJson(value: unknown, level: number): boolean {
  if (typeof value === 'string') return LONE_SURROGATE.test(value);
  if (typeof value === 'number') return !Number.isFinite(value);
  if (value === null || typeof value !== 'object') return false;
  const inner = level + 1;
  if (inner > EXTRACT_MAX_JSON_DEPTH) return true;
  if (Array.isArray(value)) return value.some((v) => outsideSerdeJson(v, inner));
  return Object.entries(value).some(([k, v]) => LONE_SURROGATE.test(k) || outsideSerdeJson(v, inner));
}

const utf8Strict = new TextDecoder('utf-8', { fatal: true });

/**
 * 按规则从(解开 Content-Encoding 后的)响应体取 v3 的四个值,语义与飞地 extract.rs 一致:
 * 只读 text/event-stream;行以 LF 结束、去掉一个结尾 CR;同一事件的 data 行用 LF 拼接,空行结束事件,
 * 结尾未结束的事件丢弃;首字节不是 `{` 的载荷跳过;以 `{` 开头的载荷必须是合法 JSON、单个事件不超过 1 MiB,
 * (含 serde_json 拒绝的不成对代理项、溢出数字、嵌套超过 127 层)否则两项结果都留空。模型 ID 取第一个命中值,须为 1-128 字节可见 ASCII,否则留空;文字是所有命中值按顺序拼接后的 SHA-256。
 */
export function extractV3(
  body: Uint8Array,
  rules: { model?: string | null; text?: string | null } | undefined,
  contentType: string,
): V3Extraction {
  const modelRule = rules?.model ? parseExtractRule(rules.model) : null;
  const textRule = rules?.text ? parseExtractRule(rules.text) : null;
  const active = Boolean(modelRule || textRule) && isEventStream(contentType);
  let failed = false;
  let model: string | undefined;
  let modelDecided = false;
  const textHash = createHash('sha256');

  const onEvent = (payload: Uint8Array) => {
    if (payload[0] !== 0x7b) return;
    let event: unknown;
    try {
      event = JSON.parse(utf8Strict.decode(payload));
    } catch {
      failed = true;
      return;
    }
    if (outsideSerdeJson(event, 0)) {
      failed = true;
      return;
    }
    if (!modelDecided && modelRule) {
      const s = selectByRule(modelRule, event);
      if (s !== undefined) {
        model = validModel(s) ? s : undefined;
        modelDecided = true;
      }
    }
    if (textRule) {
      const s = selectByRule(textRule, event);
      if (s !== undefined) textHash.update(Buffer.from(s, 'utf8'));
    }
  };

  if (active) {
    let data: Uint8Array[] = [];
    let dataBytes = 0;
    let hasData = false;
    let start = 0;
    while (!failed) {
      const lf = body.indexOf(0x0a, start);
      if (lf < 0) {
        if (body.length - start > EXTRACT_MAX_EVENT_BYTES) failed = true;
        break;
      }
      if (lf - start > EXTRACT_MAX_EVENT_BYTES) {
        failed = true;
        break;
      }
      let line = body.subarray(start, lf);
      start = lf + 1;
      if (line[line.length - 1] === 0x0d) line = line.subarray(0, line.length - 1);
      if (line.length === 0) {
        if (hasData) {
          const payload = Buffer.concat(data);
          data = [];
          dataBytes = 0;
          hasData = false;
          onEvent(payload);
        }
        continue;
      }
      if (line[0] === 0x3a) continue;
      const colon = line.indexOf(0x3a);
      const field = colon < 0 ? line : line.subarray(0, colon);
      let value = colon < 0 ? line.subarray(line.length) : line.subarray(colon + 1);
      if (value[0] === 0x20) value = value.subarray(1);
      if (Buffer.from(field).toString('latin1') !== 'data') continue;
      if (hasData) {
        data.push(Buffer.from([0x0a]));
        dataBytes += 1;
      }
      data.push(value);
      dataBytes += value.length;
      hasData = true;
      if (dataBytes > EXTRACT_MAX_EVENT_BYTES) failed = true;
    }
  }

  const ok = active && !failed;
  return {
    modelRule: modelRule?.raw ?? '',
    responseModel: ok ? model ?? '' : '',
    textRule: textRule?.raw ?? '',
    responseTextSha256Hex: ok && textRule ? textHash.digest('hex') : '',
  };
}
