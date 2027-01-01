// Golden 向量 · TS 侧(v2 字段分解)—— 验证器用的 signing.ts 必须算出与冻结答案逐字节一致的结果。
//
// 配对:飞地 Rust ../enclave/src/statement.rs 的 #[cfg(test)] mod golden + 浏览器 tee-verify-html-v2-align / v3-align.test.ts。
// 三边都钉在 signing-vectors.json 的 cases_v2 上 → 任一边把声明布局改歪,其测试当场红。fixture 由 signing-vectors.gen.ts 生成。
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { describe, it, expect } from 'vitest';
import {
  buildV2Statement, buildV3Statement, buildV4Statement, buildV5Statement, buildV6Statement, computeV2SigningMaterial, extractV3, sha256,
  validRequestFields,
} from './signing.ts';

const fixturePath = join(dirname(fileURLToPath(import.meta.url)), '..', 'enclave', 'signing-vectors.json');
const fixture = JSON.parse(readFileSync(fixturePath, 'utf8')) as {
  cases_v2: Array<{
    name: string;
    nonce_b64: string;
    upstream_host: string;
    upstream_path: string;
    http_method: string;
    http_status: number;
    resp_content_type: string;
    request_body_b64: string;
    response_body_b64: string;
    expected: { statement: string; statement_hex: string; request_body_sha256: string; response_body_sha256: string };
  }>;
};

describe('signing golden vectors v2 — 字段分解声明 == 冻结答案', () => {
  expect(fixture.cases_v2.length).toBeGreaterThan(0);
  for (const c of fixture.cases_v2) {
    it(c.name, () => {
      const requestBody = Buffer.from(c.request_body_b64, 'base64');
      const responseBody = Buffer.from(c.response_body_b64, 'base64');
      // 签名方路径:body → 哈希 → 声明,逐字节对答案卡
      const { statement, digests } = computeV2SigningMaterial({
        nonceB64: c.nonce_b64,
        upstreamHost: c.upstream_host,
        upstreamPath: c.upstream_path,
        httpMethod: c.http_method,
        httpStatus: c.http_status,
        respContentType: c.resp_content_type,
        requestBody,
        responseBody,
      });
      expect(statement.toString('utf8')).toBe(c.expected.statement);
      expect(statement.toString('hex')).toBe(c.expected.statement_hex);
      expect(digests.requestBody.toString('hex')).toBe(c.expected.request_body_sha256);
      expect(digests.responseBody.toString('hex')).toBe(c.expected.response_body_sha256);
      // 验证方路径:只用 proof 里的两段哈希(不碰 body)重建声明,必须一致
      const fromHashes = buildV2Statement({
        nonceB64: c.nonce_b64,
        upstreamHost: c.upstream_host,
        upstreamPath: c.upstream_path,
        httpMethod: c.http_method,
        httpStatus: c.http_status,
        respContentType: c.resp_content_type,
        requestBodySha256Hex: c.expected.request_body_sha256,
        responseBodySha256Hex: c.expected.response_body_sha256,
      });
      expect(fromHashes.toString('hex')).toBe(c.expected.statement_hex);
    });
  }
});

const fixtureV3 = JSON.parse(readFileSync(fixturePath, 'utf8')) as {
  cases_v3: Array<{
    name: string;
    nonce_b64: string;
    upstream_host: string;
    upstream_path: string;
    http_method: string;
    http_status: number;
    resp_content_type: string;
    request_body_b64: string;
    response_body_b64: string;
    model_rule: string | null;
    text_rule: string | null;
    expected: {
      statement_hex: string;
      request_body_sha256: string;
      response_body_sha256: string;
      model_rule: string;
      response_model: string;
      text_rule: string;
      response_text_sha256: string;
    };
  }>;
};

describe('signing golden vectors v3 — 提取结果与声明 == 冻结答案', () => {
  expect(fixtureV3.cases_v3.length).toBeGreaterThan(0);
  for (const c of fixtureV3.cases_v3) {
    it(c.name, () => {
      const responseBody = Buffer.from(c.response_body_b64, 'base64');
      const x = extractV3(responseBody, { model: c.model_rule, text: c.text_rule }, c.resp_content_type);
      expect(x).toEqual({
        modelRule: c.expected.model_rule,
        responseModel: c.expected.response_model,
        textRule: c.expected.text_rule,
        responseTextSha256Hex: c.expected.response_text_sha256,
      });
      const statement = buildV3Statement({
        nonceB64: c.nonce_b64,
        upstreamHost: c.upstream_host,
        upstreamPath: c.upstream_path,
        httpMethod: c.http_method,
        httpStatus: c.http_status,
        respContentType: c.resp_content_type,
        requestBodySha256Hex: c.expected.request_body_sha256,
        responseBodySha256Hex: sha256(responseBody).toString('hex'),
      }, x);
      expect(statement.toString('hex')).toBe(c.expected.statement_hex);
    });
  }
});

const fixtureV4 = JSON.parse(readFileSync(fixturePath, 'utf8')) as { cases_v4: Array<Record<string, any>> };

describe('signing golden vectors v4 — WebSocket 上的一轮 == 冻结答案', () => {
  expect(fixtureV4.cases_v4.length).toBeGreaterThan(0);
  for (const c of fixtureV4.cases_v4) {
    it(c.name, () => {
      const responseBody = Buffer.from(c.response_body_b64, 'base64');
      const statement = buildV4Statement({
        nonceB64: c.nonce_b64,
        upstreamHost: c.upstream_host,
        upstreamPath: c.upstream_path,
        httpMethod: c.http_method,
        httpStatus: c.http_status,
        respContentType: c.resp_content_type,
        requestBodySha256Hex: sha256(Buffer.from(c.request_message, 'utf8')).toString('hex'),
        responseBodySha256Hex: sha256(responseBody).toString('hex'),
      }, extractV3(responseBody, { model: c.model_rule, text: c.text_rule }, 'text/event-stream'), {
        messageRule: c.message_rule,
        contextRule: c.context_rule,
        requestContext: c.expected.request_context,
      });
      expect(statement.toString('utf8')).toBe(c.expected.statement);
      expect(statement.toString('hex')).toBe(c.expected.statement_hex);
    });
  }
});

const fixtureV5 = JSON.parse(readFileSync(fixturePath, 'utf8')) as {
  cases_v5: Array<Record<string, any>>;
  cases_v6: Array<Record<string, any>>;
};

// 请求体里的字段由飞地读(enclave/src/statement.rs 的 golden 测试从 request_body_b64 读出同样的值);
// 验证方只按 proof 里的值重建声明,所以这里核对的是声明的布局。
describe('signing golden vectors v5 / v6 — 请求里的字段 == 冻结答案', () => {
  expect(fixtureV5.cases_v5.length).toBeGreaterThan(0);
  expect(fixtureV5.cases_v6.length).toBeGreaterThan(0);
  for (const c of fixtureV5.cases_v5) {
    it(c.name, () => {
      const responseBody = Buffer.from(c.response_body_b64, 'base64');
      expect(validRequestFields(c.expected.request_fields)).toBe(true);
      expect(c.expected.request_fields.map((field: { rule: string }) => field.rule)).toEqual(c.request_rules);
      const statement = buildV5Statement({
        nonceB64: c.nonce_b64,
        upstreamHost: c.upstream_host,
        upstreamPath: c.upstream_path,
        httpMethod: c.http_method,
        httpStatus: c.http_status,
        respContentType: c.resp_content_type,
        requestBodySha256Hex: sha256(Buffer.from(c.request_body_b64, 'base64')).toString('hex'),
        responseBodySha256Hex: sha256(responseBody).toString('hex'),
      }, extractV3(responseBody, { model: c.model_rule, text: c.text_rule }, c.resp_content_type), c.expected.request_fields);
      expect(statement.toString('utf8')).toBe(c.expected.statement);
      expect(statement.toString('hex')).toBe(c.expected.statement_hex);
    });
  }
  for (const c of fixtureV5.cases_v6) {
    it(c.name, () => {
      const responseBody = Buffer.from(c.response_body_b64, 'base64');
      expect(validRequestFields(c.expected.request_fields)).toBe(true);
      const statement = buildV6Statement({
        nonceB64: c.nonce_b64,
        upstreamHost: c.upstream_host,
        upstreamPath: c.upstream_path,
        httpMethod: c.http_method,
        httpStatus: c.http_status,
        respContentType: c.resp_content_type,
        requestBodySha256Hex: sha256(Buffer.from(c.request_message, 'utf8')).toString('hex'),
        responseBodySha256Hex: sha256(responseBody).toString('hex'),
      }, extractV3(responseBody, { model: c.model_rule, text: c.text_rule }, 'text/event-stream'), {
        messageRule: c.message_rule,
        contextRule: c.context_rule,
        requestContext: c.expected.request_context,
      }, c.expected.request_fields);
      expect(statement.toString('utf8')).toBe(c.expected.statement);
      expect(statement.toString('hex')).toBe(c.expected.statement_hex);
    });
  }
});
