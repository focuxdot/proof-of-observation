// CI guard: docs/tee-verify.html carries its own browser implementation of the v3 and v4 statements
// and of rule-driven extraction. Check both against the golden vectors shared with verifier/signing.ts
// and the enclave (enclave/src/statement.rs, extract.rs).

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { ACCEPTED_EXTRACT_RULES, ACCEPTED_REQUEST_FIELD_RULES, ACCEPTED_TURN_RULES, requestFieldName } from './tee-verify-core.ts';
import { validRequestFields } from './signing.ts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(join(root, 'docs/tee-verify.html'), 'utf8');
const js = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join('\n');

const grab = (re: RegExp): string => {
  const m = js.match(re);
  if (!m) throw new Error('missing in tee-verify.html: ' + re);
  return m[0];
};

type Extraction = { modelRule: string; responseModel: string; textRule: string; responseTextSha256Hex: string };
const page = new Function(
  [
    'const te = new TextEncoder();',
    grab(/const concat = \(a\)=>\{[^\n]*\};/),
    grab(/function pathNoQuery\(p\)\{[^}]*\}/),
    grab(/\/\/ <v3-extract>[\s\S]*?\/\/ <\/v3-extract>/),
    'return { buildV3Statement, buildV4Statement, buildV5Statement, buildV6Statement, extractV3, validRequestFields, requestFieldName,',
    '  ACCEPTED_EXTRACT_RULES, ACCEPTED_TURN_RULES, ACCEPTED_REQUEST_FIELD_RULES };',
  ].join('\n'),
)() as {
  buildV3Statement: (t: Record<string, unknown>) => Uint8Array;
  buildV4Statement: (t: Record<string, unknown>) => Uint8Array;
  buildV5Statement: (t: Record<string, unknown>) => Uint8Array;
  buildV6Statement: (t: Record<string, unknown>) => Uint8Array;
  validRequestFields: (fields: unknown) => boolean;
  requestFieldName: (rule: string) => string;
  ACCEPTED_REQUEST_FIELD_RULES: unknown;
  extractV3: (body: Uint8Array, rules: { model: string | null; text: string | null }, ct: string) => Promise<Extraction>;
  ACCEPTED_EXTRACT_RULES: unknown;
  ACCEPTED_TURN_RULES: unknown;
};

const fx = JSON.parse(readFileSync(join(root, 'enclave/signing-vectors.json'), 'utf8')) as {
  cases_v3: Array<{
    name: string;
    nonce_b64: string;
    upstream_host: string;
    upstream_path: string;
    http_method: string;
    http_status: number;
    resp_content_type: string;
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

describe('docs/tee-verify.html v3 statement and extraction == golden', () => {
  expect(fx.cases_v3.length).toBeGreaterThan(0);
  for (const c of fx.cases_v3) {
    it(c.name, async () => {
      const x = await page.extractV3(
        new Uint8Array(Buffer.from(c.response_body_b64, 'base64')),
        { model: c.model_rule, text: c.text_rule },
        c.resp_content_type,
      );
      expect(x).toEqual({
        modelRule: c.expected.model_rule,
        responseModel: c.expected.response_model,
        textRule: c.expected.text_rule,
        responseTextSha256Hex: c.expected.response_text_sha256,
      });
      const statement = page.buildV3Statement({
        nonce: c.nonce_b64,
        upstream_host: c.upstream_host,
        upstream_path: c.upstream_path,
        http_method: c.http_method,
        http_status: c.http_status,
        resp_content_type: c.resp_content_type,
        request_body_sha256: c.expected.request_body_sha256,
        response_body_sha256: c.expected.response_body_sha256,
        model_rule: x.modelRule,
        response_model: x.responseModel,
        text_rule: x.textRule,
        response_text_sha256: x.responseTextSha256Hex,
      });
      expect(Buffer.from(statement).toString('hex')).toBe(c.expected.statement_hex);
    });
  }

  for (const c of (fx as unknown as { cases_v4: Array<Record<string, any>> }).cases_v4) {
    it(c.name, () => {
      const statement = page.buildV4Statement({ ...c, ...c.expected, nonce: c.nonce_b64 });
      expect(Buffer.from(statement).toString('utf8')).toBe(c.expected.statement);
    });
  }

  const withFields = fx as unknown as { cases_v5: Array<Record<string, any>>; cases_v6: Array<Record<string, any>> };
  for (const [build, cases] of [[page.buildV5Statement, withFields.cases_v5], [page.buildV6Statement, withFields.cases_v6]] as const) {
    for (const c of cases) {
      it(c.name, () => {
        const statement = build({ ...c, ...c.expected, nonce: c.nonce_b64 });
        expect(Buffer.from(statement).toString('utf8')).toBe(c.expected.statement);
      });
    }
  }

  it('accepts the same rules as the CLI verifier', () => {
    expect(page.ACCEPTED_EXTRACT_RULES).toEqual(ACCEPTED_EXTRACT_RULES);
    expect(page.ACCEPTED_TURN_RULES).toEqual(ACCEPTED_TURN_RULES);
    expect(page.ACCEPTED_REQUEST_FIELD_RULES).toEqual(ACCEPTED_REQUEST_FIELD_RULES);
  });

  it('reads request fields the way the CLI verifier does', () => {
    const good = [{ rule: '/output_config/effort', value: 'string:max' }, { rule: '/messages/*/a~1b', value: 'absent' }];
    for (const fields of [
      good,
      undefined,
      [],
      [{ rule: '/a', value: 'string:x\nrequest-field-rule=/b' }],
      [{ rule: '/a', value: 'max' }],
      [{ rule: 'a', value: 'absent' }],
      [{ rule: '/a~2', value: 'absent' }],
      [{ rule: '/a', value: 'absent' }, { rule: '/a', value: 'null' }],
      Array.from({ length: 17 }, (_, i) => ({ rule: `/r${i}`, value: 'absent' })),
    ]) {
      expect(page.validRequestFields(fields)).toBe(validRequestFields(fields));
    }
    expect(page.validRequestFields(good)).toBe(true);
    for (const rule of ['/output_config/effort', '/messages/*/output_config/effort', '/a~1b/0/c~0d']) {
      expect(page.requestFieldName(rule)).toBe(requestFieldName(rule));
    }
  });
});
