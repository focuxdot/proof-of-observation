// 生成 signing-vectors.json —— 用 signing.ts 算出每个固定输入的「标准答案」并冻结入库(v2 字段分解 + v3 型号与回答文字 + v4 WebSocket 上的一轮 + v5/v6 请求里的字段)。
//
//   npx tsx signing-vectors.gen.ts
//
// 这份冻结答案是飞地(Rust, enclave/src/statement.rs 的 #[cfg(test)] mod golden)、验证器
// (TS, signing-vectors.test.ts)与浏览器(tests/tee_verify_html_v2_align.test.ts)共同的对账基准:
// 三边各自重算,都必须 == 这里 cases_v2 的值。谁把声明布局改歪,谁的测试当场红 —— 签名「承重墙」的 CI 防漂移线。
//
// ⚠️ 只在**有意修改 v2 声明布局**(buildV2Statement 的字段/顺序/归一)时才重跑本脚本。那是破坏性变更:
//    三处实现需同步、客户端验证器需重发、PCR0 会变。平时不要重跑——否则等于把改歪的新行为祝福成标准答案。
import { writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  buildV3Statement, buildV4Statement, buildV5Statement, buildV6Statement, computeV2SigningMaterial, extractV3, sha256,
  SIGNING_DOMAIN_V2, SIGNING_DOMAIN_V3, SIGNING_DOMAIN_V4, SIGNING_DOMAIN_V5, SIGNING_DOMAIN_V6,
} from './signing.ts';

const b = (s: string) => Buffer.from(s, 'utf8').toString('base64');
// 16 字节 ASCII → 合法 base64 nonce（签名把 nonce 的 base64 串原样拼进声明，这里取真实的 16B）
const nonce = (s: string) => Buffer.from(s, 'utf8').toString('base64');

interface CaseV2 {
  name: string;
  note: string;
  nonce_b64: string;
  upstream_host: string;
  upstream_path: string;
  http_method: string;
  http_status: number;
  resp_content_type: string;
  request_body_b64: string;
  response_body_b64: string;
}

const casesV2: CaseV2[] = [
  {
    name: 'v2-basic',
    note: 'host 小写、path 去 query(?beta=true 丢弃)、method 大写;content-type 含 charset',
    nonce_b64: nonce('0123456789abcdef'),
    upstream_host: 'API.Example.Com',
    upstream_path: '/v1/chat?beta=true',
    http_method: 'post',
    http_status: 200,
    resp_content_type: 'text/event-stream; charset=utf-8',
    request_body_b64: b('{"model":"example","stream":true}'),
    response_body_b64: b('event: message_start\ndata: {}\n\n'),
  },
  {
    name: 'v2-plain',
    note: '已规范化输入原样:host 已小写、method 已大写、无 query 的 path 原样;content-type 无 charset',
    nonce_b64: nonce('nonce-no-spki-00'),
    upstream_host: 'api.example.com',
    upstream_path: '/v1/chat',
    http_method: 'POST',
    http_status: 200,
    resp_content_type: 'text/event-stream',
    request_body_b64: b('{"model":"example"}'),
    response_body_b64: b('data: hi\n\n'),
  },
  {
    name: 'v2-empty-bodies',
    note: '空请求体/空响应体的 sha256',
    nonce_b64: nonce('empty-bodies-v2A'),
    upstream_host: 'api.example.com',
    upstream_path: '/v1/chat',
    http_method: 'POST',
    http_status: 204,
    resp_content_type: 'application/json',
    request_body_b64: '',
    response_body_b64: '',
  },
  {
    name: 'v2-unicode',
    note: '非 ASCII body,两边按同一 UTF-8 字节哈希',
    nonce_b64: nonce('unicode-nonce-v2'),
    upstream_host: 'api.example.com',
    upstream_path: '/v1/chat',
    http_method: 'POST',
    http_status: 200,
    resp_content_type: 'application/json',
    request_body_b64: b('{"q":"什么是远程证明？"}'),
    response_body_b64: b('{"a":"隔着网线证明我没被改过"}'),
  },
];

const outV2 = casesV2.map((c) => {
  const { statement, digests } = computeV2SigningMaterial({
    nonceB64: c.nonce_b64,
    upstreamHost: c.upstream_host,
    upstreamPath: c.upstream_path,
    httpMethod: c.http_method,
    httpStatus: c.http_status,
    respContentType: c.resp_content_type,
    requestBody: Buffer.from(c.request_body_b64, 'base64'),
    responseBody: Buffer.from(c.response_body_b64, 'base64'),
  });
  return {
    ...c,
    expected: {
      statement: statement.toString('utf8'),
      statement_hex: statement.toString('hex'),
      request_body_sha256: digests.requestBody.toString('hex'),
      response_body_sha256: digests.responseBody.toString('hex'),
    },
  };
});

// v3:型号与回答文字。response_body_b64 是解开 Content-Encoding 后的响应体(飞地对它哈希、按规则提取)。
const MODEL_RULE = '[/type=message_start]/message/model';
const TEXT_RULE = '[/type=content_block_delta][/delta/type=text_delta]/delta/text';
const SSE = [
  'event: message_start\r\n',
  'data: {"type":"message_start","message":{"id":"msg_01","model":"example-model-1"}}\r\n\r\n',
  ': keepalive\n\n',
  'event: content_block_delta\n',
  'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hel"}}\n\n',
  'event: content_block_delta\n',
  'data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{}"}}\n\n',
  'event: content_block_delta\n',
  'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"lo \\u4f60\\u597d"}}\n\n',
  'data: [DONE]\n\n',
].join('');

interface CaseV3 extends CaseV2 {
  model_rule: string | null;
  text_rule: string | null;
}

const v3Base = {
  nonce_b64: nonce('v3-nonce-000001A'),
  upstream_host: 'api.example.com',
  upstream_path: '/v1/messages',
  http_method: 'POST',
  http_status: 200,
  request_body_b64: b('{"model":"example-model-1","stream":true}'),
};

const casesV3: CaseV3[] = [
  {
    ...v3Base,
    name: 'v3-sse-model-and-text',
    note: 'CRLF 与 LF 混用、注释行、\\u 转义、非文字增量、非 JSON 的 [DONE] 都按规则处理',
    resp_content_type: 'text/event-stream; charset=utf-8',
    response_body_b64: b(SSE),
    model_rule: MODEL_RULE,
    text_rule: TEXT_RULE,
  },
  {
    ...v3Base,
    name: 'v3-no-rules',
    note: '网关没传规则:四行都留空',
    resp_content_type: 'text/event-stream',
    response_body_b64: b(SSE),
    model_rule: null,
    text_rule: null,
  },
  {
    ...v3Base,
    name: 'v3-not-event-stream',
    note: '不是 SSE:规则照签,两项结果留空',
    resp_content_type: 'application/json',
    response_body_b64: b('{"model":"example-model-1","content":[{"type":"text","text":"hi"}]}'),
    model_rule: MODEL_RULE,
    text_rule: TEXT_RULE,
  },
  {
    ...v3Base,
    name: 'v3-broken-event',
    note: '以 { 开头的载荷解析失败:两项结果都留空',
    resp_content_type: 'text/event-stream',
    response_body_b64: b(SSE + 'data: {"type":"content_block_delta"\n\n'),
    model_rule: MODEL_RULE,
    text_rule: TEXT_RULE,
  },
  {
    ...v3Base,
    name: 'v3-lone-surrogate',
    note: '不成对的 \\u 代理项按非法 JSON 处理:两项结果都留空',
    resp_content_type: 'text/event-stream',
    response_body_b64: b('data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"\\ud83d"}}\n\n'),
    model_rule: MODEL_RULE,
    text_rule: TEXT_RULE,
  },
  {
    ...v3Base,
    name: 'v3-invalid-model-unterminated-tail',
    note: '第一个命中的型号含空格 → 型号留空(不再找后面的);结尾没有空行的事件丢弃;无文字命中 = 空串的哈希',
    resp_content_type: 'text/event-stream',
    response_body_b64: b(
      'data: {"type":"message_start","message":{"model":"a b"}}\n\n'
        + 'data: {"type":"message_start","message":{"model":"later"}}\n\n'
        + 'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"tail"}}\n',
    ),
    model_rule: MODEL_RULE,
    text_rule: TEXT_RULE,
  },
  {
    ...v3Base,
    name: 'v3-other-vendor-rules',
    note: '规则与厂商无关:换一套事件格式只换规则',
    upstream_path: '/v1/responses',
    resp_content_type: 'text/event-stream',
    response_body_b64: b(
      'event: response.created\ndata: {"type":"response.created","response":{"model":"example-model-2"}}\n\n'
        + 'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"Hi"}\n\n'
        + 'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"!"}\n\n',
    ),
    model_rule: '[/type=response.created]/response/model',
    text_rule: '[/type=response.output_text.delta]/delta',
  },
  {
    ...v3Base,
    name: 'v3-json-limits-accepted',
    note: '嵌套 127 层、下溢到 0 的数字(1e-400):serde_json 与 JSON.parse 都接受,结果照常',
    resp_content_type: 'text/event-stream',
    response_body_b64: b(
      'data: {"type":"message_start","message":{"model":"example-model-1"}}\n\n'
        + `data: {"deep":${'['.repeat(126)}${']'.repeat(126)},"tiny":1e-400}\n\n`
        + 'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"ok"}}\n\n',
    ),
    model_rule: MODEL_RULE,
    text_rule: TEXT_RULE,
  },
  {
    ...v3Base,
    name: 'v3-json-too-deep',
    note: '嵌套 128 层:serde_json 拒绝(JSON.parse 接受),按解析失败处理,两项结果都留空',
    resp_content_type: 'text/event-stream',
    response_body_b64: b(
      'data: {"type":"message_start","message":{"model":"example-model-1"}}\n\n'
        + `data: {"deep":${'['.repeat(127)}${']'.repeat(127)}}\n\n`,
    ),
    model_rule: MODEL_RULE,
    text_rule: TEXT_RULE,
  },
  {
    ...v3Base,
    name: 'v3-json-number-out-of-range',
    note: '溢出成无穷大的数字(1e309):serde_json 拒绝(JSON.parse 给 Infinity),两项结果都留空',
    resp_content_type: 'text/event-stream',
    response_body_b64: b(
      'data: {"type":"message_start","message":{"model":"example-model-1"}}\n\n'
        + 'data: {"type":"ping","n":1e309}\n\n',
    ),
    model_rule: MODEL_RULE,
    text_rule: TEXT_RULE,
  },
];

const outV3 = casesV3.map((c) => {
  const requestBody = Buffer.from(c.request_body_b64, 'base64');
  const responseBody = Buffer.from(c.response_body_b64, 'base64');
  const extraction = extractV3(responseBody, { model: c.model_rule, text: c.text_rule }, c.resp_content_type);
  const requestBodySha256 = sha256(requestBody).toString('hex');
  const responseBodySha256 = sha256(responseBody).toString('hex');
  const statement = buildV3Statement({
    nonceB64: c.nonce_b64,
    upstreamHost: c.upstream_host,
    upstreamPath: c.upstream_path,
    httpMethod: c.http_method,
    httpStatus: c.http_status,
    respContentType: c.resp_content_type,
    requestBodySha256Hex: requestBodySha256,
    responseBodySha256Hex: responseBodySha256,
  }, extraction);
  return {
    ...c,
    expected: {
      statement: statement.toString('utf8'),
      statement_hex: statement.toString('hex'),
      request_body_sha256: requestBodySha256,
      response_body_sha256: responseBodySha256,
      model_rule: extraction.modelRule,
      response_model: extraction.responseModel,
      text_rule: extraction.textRule,
      response_text_sha256: extraction.responseTextSha256Hex,
    },
  };
});

// v4:WebSocket 连接上的一轮。messages 是上游依次发来的消息原文;属于回答的写成 SSE 事件,response_body_b64 是拼好的结果。
const MESSAGE_RULE = 'event=/type;send=response.*,error;skip=response.metadata;end=response.completed,response.failed,response.incomplete,error';
const RESPONSES_RULES = { model_rule: '[/type=response.created]/response/model', text_rule: '[/type=response.output_text.delta]/delta' };
const v4Base = {
  nonce_b64: nonce('v4-nonce-000001A'),
  upstream_host: 'api.example.com',
  upstream_path: '/v1/responses',
  http_method: 'GET',
  http_status: 101,
  resp_content_type: '',
  message_rule: MESSAGE_RULE,
  context_rule: '/previous_response_id',
  ...RESPONSES_RULES,
};
const event = (type: string, message: string) => `event: ${type}\ndata: ${message}\n\n`;
const CREATED = '{"type":"response.created","response":{"id":"resp_2","model":"example-model-2"}}';
const DELTA = '{"delta":"Hi \\u4f60 好","type":"response.output_text.delta"}';
const COMPLETED = '{"type":"response.completed","response":{"id":"resp_2"}}';

const casesV4 = [
  {
    ...v4Base,
    name: 'v4-continues-an-answer',
    note: '接着上一条回答、只带新增内容;不属于回答的消息(额度、被 skip 排除的)不进哈希',
    request_message: '{"type":"response.create","previous_response_id":"resp_1","input":[{"text":"再来"}]}',
    request_context: 'resp_1',
    messages: ['{"type":"quota.updated","used":1}', '{"type":"response.metadata","headers":{}}', CREATED, DELTA, COMPLETED],
    response_body: event('response.created', CREATED) + event('response.output_text.delta', DELTA) + event('response.completed', COMPLETED),
  },
  {
    ...v4Base,
    name: 'v4-whole-request-refused',
    note: '请求自带全部内容(request-context 为空);error 也是回答的结尾;没有型号、没有文字 = 空型号、空串的哈希',
    request_message: '{"type":"response.create","input":[]}',
    request_context: '',
    messages: ['{"type":"error","status":400}'],
    response_body: event('error', '{"type":"error","status":400}'),
  },
];

const outV4 = casesV4.map(({ request_context: requestContext, response_body: responseText, ...c }) => {
  const responseBody = Buffer.from(responseText, 'utf8');
  const extraction = extractV3(responseBody, { model: c.model_rule, text: c.text_rule }, 'text/event-stream');
  const requestBodySha256 = sha256(Buffer.from(c.request_message, 'utf8')).toString('hex');
  const responseBodySha256 = sha256(responseBody).toString('hex');
  const statement = buildV4Statement({
    nonceB64: c.nonce_b64,
    upstreamHost: c.upstream_host,
    upstreamPath: c.upstream_path,
    httpMethod: c.http_method,
    httpStatus: c.http_status,
    respContentType: c.resp_content_type,
    requestBodySha256Hex: requestBodySha256,
    responseBodySha256Hex: responseBodySha256,
  }, extraction, { messageRule: c.message_rule, contextRule: c.context_rule, requestContext });
  return {
    ...c,
    response_body_b64: responseBody.toString('base64'),
    expected: {
      statement: statement.toString('utf8'),
      statement_hex: statement.toString('hex'),
      request_body_sha256: requestBodySha256,
      response_body_sha256: responseBodySha256,
      response_model: extraction.responseModel,
      response_text_sha256: extraction.responseTextSha256Hex,
      request_context: requestContext,
    },
  };
});

// v5:v3 加请求里的字段。request_fields 是手写的预期值:飞地的 golden 测试从 request_body_b64 按规则自己读一遍,
// 必须读出同样的值;本仓库的验证器不读请求体(用户手里没有发给上游的那份),只按这些值重建声明。
const EFFORT_RULES = ['/output_config/effort', '/messages/*/output_config/effort', '/thinking/type', '/thinking/budget_tokens', '/max_tokens'];
const AGENT_REQUEST = JSON.stringify({
  model: 'example-model-1',
  messages: [
    { role: 'user', content: [{ type: 'text', text: '你好' }] },
    { role: 'system', content: [], output_config: { effort: 'low' } },
    { role: 'assistant', content: [{ type: 'text', text: 'Hi' }] },
    { role: 'user', content: '再想想' },
    { role: 'system', content: [], output_config: { effort: 'max' } },
  ],
  max_tokens: 128000,
  thinking: { type: 'adaptive', display: 'omitted' },
  output_config: { effort: 'max' },
  stream: true,
});
const AGENT_FIELDS = ['string:max', 'string:max', 'string:adaptive', 'absent', 'number:128000'];
const v5Base = {
  nonce_b64: nonce('v5-nonce-000001A'),
  upstream_host: 'api.example.com',
  upstream_path: '/v1/messages',
  http_method: 'POST',
  http_status: 200,
  resp_content_type: 'text/event-stream',
  response_body_b64: b(SSE),
  model_rule: MODEL_RULE,
  text_rule: TEXT_RULE,
  request_rules: EFFORT_RULES,
  request_content_encoding: null as string | null,
};
const fields = (rules: string[], values: string[]) => rules.map((rule, i) => ({ rule, value: values[i]! }));
// The OS byte of the gzip header differs by platform; fixed so that the vector is the same wherever it is generated.
const gzip = (text: string) => {
  const coded = gzipSync(Buffer.from(text, 'utf8'));
  coded[9] = 0xff;
  return coded.toString('base64');
};

const casesV5 = [
  {
    ...v5Base,
    name: 'v5-effort-thinking-max-tokens',
    note: '档位在顶层和对话里各写一次(对话里取最后一条);没带的字段是 absent;数字原样',
    request_body_b64: b(AGENT_REQUEST),
    request_fields: fields(EFFORT_RULES, AGENT_FIELDS),
  },
  {
    ...v5Base,
    name: 'v5-gzip-request-body',
    note: '请求体带 Content-Encoding: gzip:哈希仍是线上字节的,字段从解开后的内容里读',
    request_content_encoding: 'gzip',
    request_body_b64: gzip(AGENT_REQUEST),
    request_fields: fields(EFFORT_RULES, AGENT_FIELDS),
  },
  {
    ...v5Base,
    name: 'v5-member-given-twice',
    note: '规则路径上的成员在同一对象里出现两次:ambiguous(不同的解析器取的不一样);其余规则照常',
    request_body_b64: b('{"output_config":{"effort":"max"},"thinking":{"type":"enabled","budget_tokens":2048},"output_config":{"effort":"low"},"max_tokens":1.5}'),
    request_fields: fields(EFFORT_RULES, ['ambiguous', 'absent', 'string:enabled', 'number:2048', 'number:1.5']),
  },
  {
    ...v5Base,
    name: 'v5-unreadable-request-body',
    note: '请求体不是 JSON:每条规则都是 unreadable',
    request_body_b64: b('model=example-model-1&effort=max'),
    request_fields: fields(EFFORT_RULES, EFFORT_RULES.map(() => 'unreadable')),
  },
  {
    ...v5Base,
    name: 'v5-values-of-every-kind',
    note: '容器只写种类;超过 128 字节或含 %x20-7E 以外字符的字符串写成 SHA-256;null / 布尔 / 负数',
    request_rules: ['/a', '/b', '/c', '/d', '/e', '/f', '/g', '/h/0', '/h/*'],
    request_body_b64: b(`{"a":{"x":1},"b":[],"c":"高","d":"${'x'.repeat(129)}","e":null,"f":false,"g":-7,"h":["first",{"k":1},"a b"]}`),
    request_fields: fields(
      ['/a', '/b', '/c', '/d', '/e', '/f', '/g', '/h/0', '/h/*'],
      [
        'object', 'array',
        `string-sha256:${sha256(Buffer.from('高', 'utf8')).toString('hex')}`,
        `string-sha256:${sha256(Buffer.from('x'.repeat(129), 'utf8')).toString('hex')}`,
        'null', 'false', 'number:-7', 'string:first', 'string:a b',
      ],
    ),
  },
];

const outV5 = casesV5.map(({ request_fields: requestFields, ...c }) => {
  const requestBody = Buffer.from(c.request_body_b64, 'base64');
  const responseBody = Buffer.from(c.response_body_b64, 'base64');
  const extraction = extractV3(responseBody, { model: c.model_rule, text: c.text_rule }, c.resp_content_type);
  const requestBodySha256 = sha256(requestBody).toString('hex');
  const responseBodySha256 = sha256(responseBody).toString('hex');
  const statement = buildV5Statement({
    nonceB64: c.nonce_b64,
    upstreamHost: c.upstream_host,
    upstreamPath: c.upstream_path,
    httpMethod: c.http_method,
    httpStatus: c.http_status,
    respContentType: c.resp_content_type,
    requestBodySha256Hex: requestBodySha256,
    responseBodySha256Hex: responseBodySha256,
  }, extraction, requestFields);
  return {
    ...c,
    expected: {
      statement: statement.toString('utf8'),
      statement_hex: statement.toString('hex'),
      request_body_sha256: requestBodySha256,
      response_body_sha256: responseBodySha256,
      model_rule: extraction.modelRule,
      response_model: extraction.responseModel,
      text_rule: extraction.textRule,
      response_text_sha256: extraction.responseTextSha256Hex,
      request_fields: requestFields,
    },
  };
});

// v6:v4 加请求里的字段,从这一轮的请求消息里读。
const casesV6 = [
  {
    ...v4Base,
    nonce_b64: nonce('v6-nonce-000001A'),
    name: 'v6-turn-with-request-fields',
    note: '长连接上的一轮:档位从这一轮的请求消息里读',
    request_message: '{"type":"response.create","previous_response_id":"resp_1","reasoning":{"effort":"high"},"input":[{"text":"再来"}]}',
    request_context: 'resp_1',
    request_rules: ['/reasoning/effort', '/max_output_tokens'],
    request_fields: fields(['/reasoning/effort', '/max_output_tokens'], ['string:high', 'absent']),
    messages: [CREATED, DELTA, COMPLETED],
    response_body: event('response.created', CREATED) + event('response.output_text.delta', DELTA) + event('response.completed', COMPLETED),
  },
];

const outV6 = casesV6.map(({ request_context: requestContext, response_body: responseText, request_fields: requestFields, ...c }) => {
  const responseBody = Buffer.from(responseText, 'utf8');
  const extraction = extractV3(responseBody, { model: c.model_rule, text: c.text_rule }, 'text/event-stream');
  const requestBodySha256 = sha256(Buffer.from(c.request_message, 'utf8')).toString('hex');
  const responseBodySha256 = sha256(responseBody).toString('hex');
  const statement = buildV6Statement({
    nonceB64: c.nonce_b64,
    upstreamHost: c.upstream_host,
    upstreamPath: c.upstream_path,
    httpMethod: c.http_method,
    httpStatus: c.http_status,
    respContentType: c.resp_content_type,
    requestBodySha256Hex: requestBodySha256,
    responseBodySha256Hex: responseBodySha256,
  }, extraction, { messageRule: c.message_rule, contextRule: c.context_rule, requestContext }, requestFields);
  return {
    ...c,
    response_body_b64: responseBody.toString('base64'),
    expected: {
      statement: statement.toString('utf8'),
      statement_hex: statement.toString('hex'),
      request_body_sha256: requestBodySha256,
      response_body_sha256: responseBodySha256,
      response_model: extraction.responseModel,
      response_text_sha256: extraction.responseTextSha256Hex,
      request_context: requestContext,
      request_fields: requestFields,
    },
  };
});

const outPath = join(dirname(fileURLToPath(import.meta.url)), '..', 'enclave', 'signing-vectors.json');
writeFileSync(
  outPath,
  JSON.stringify(
    {
      _comment: '由 signing-vectors.gen.ts 从 signing.ts 生成；勿手改。改声明布局或提取语义才重跑(破坏性)。',
      domain_v2: SIGNING_DOMAIN_V2,
      cases_v2: outV2,
      domain_v3: SIGNING_DOMAIN_V3,
      cases_v3: outV3,
      domain_v4: SIGNING_DOMAIN_V4,
      cases_v4: outV4,
      domain_v5: SIGNING_DOMAIN_V5,
      cases_v5: outV5,
      domain_v6: SIGNING_DOMAIN_V6,
      cases_v6: outV6,
    },
    null,
    2,
  ) + '\n',
);
console.log('wrote', outPath, '—', outV2.length, 'v2 cases,', outV3.length, 'v3 cases,', outV4.length, 'v4 cases,', outV5.length, 'v5 cases,', outV6.length, 'v6 cases\n');
for (const c of [...outV2, ...outV3, ...outV4, ...outV5, ...outV6]) {
  console.log('#'.repeat(4), c.name);
  console.log('statement:\n' + c.expected.statement);
}
