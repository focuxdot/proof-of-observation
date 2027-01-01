// 共享验证核心(v2 字段分解)+ 流式 proof 解析的单测。
//
// attestation 半边(真 COSE/P-384)用**注入桩**覆盖 —— 无法伪造真 Nitro 文档,但能完整测
// 编排 + 公钥绑定/PCR0/nonce 三项;真文档半边由 verify-real-bundle 对真 bundle 验。
// 签名半边用真 Ed25519(自生成密钥)+ signing.ts 真 v2 声明,验的是真验签逻辑。

import { describe, it, expect } from 'vitest';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import {
  verifyTeeExchange,
  parseTeeProofCapture,
  parseTeeProofEvent,
  parseTeeProofMultipartResponse,
  TEE_PROOF_COMMENT,
  TEE_PROOF_EVENT,
  WOKEY_SSE_TRANSPORT_KEEPALIVE_V1,
  ACCEPTED_EXTRACT_RULES,
  ACCEPTED_REQUEST_FIELD_RULES,
  ACCEPTED_TURN_RULES,
  requestFieldName,
  requestFieldText,
  type TeeProofWire,
  type AttestationVerifier,
} from './tee-verify-core.ts';
import { buildV3Statement, buildV4Statement, buildV5Statement, computeV2SigningMaterial, extractV3, sha256 } from './signing.ts';

const NONCE = Buffer.from('a-fresh-16b-nonce').toString('base64');
const PCR0 = 'aeb9e595deadbeef';
const HOST = 'api.example.com';
const PATH = '/v1/messages';
const REQUEST_BODY = Buffer.from('{"model":"example","stream":true}', 'utf8');
const RESPONSE_BODY = Buffer.from('event: message_stop\ndata: {}\n\n', 'utf8');

// 用真 Ed25519 + 真 v2 声明造一个签名合法的 proof;att 桩声称背书这把公钥/PCR0/nonce。
function makeSigned(overrides: { requestBody?: Buffer; responseBody?: Buffer } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubB64 = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const requestBody = overrides.requestBody ?? REQUEST_BODY;
  const responseBody = overrides.responseBody ?? RESPONSE_BODY;
  const { statement, digests } = computeV2SigningMaterial({
    nonceB64: NONCE,
    upstreamHost: HOST,
    upstreamPath: PATH,
    httpMethod: 'POST',
    httpStatus: 200,
    respContentType: 'text/event-stream',
    requestBody,
    responseBody,
  });
  const signature = edSign(null, statement, privateKey).toString('base64');
  const proof: TeeProofWire = {
    v: 2,
    alg: 'ed25519',
    public_key: pubB64,
    nonce: NONCE,
    upstream_host: HOST,
    upstream_path: PATH,
    http_method: 'POST',
    http_status: 200,
    resp_content_type: 'text/event-stream',
    request_body_sha256: digests.requestBody.toString('hex'),
    response_body_sha256: digests.responseBody.toString('hex'),
    signature,
    attestation: 'AA==', // 桩忽略内容
    pcr0: PCR0,
  };
  return { proof, pubB64, requestBody, responseBody };
}

function stubAtt(over: Partial<ReturnType<AttestationVerifier>> & { publicKey?: string }): AttestationVerifier {
  return () => ({
    ok: true, sigOk: true, chainOk: true, rootSelf: true, rootPinned: true, timeValid: true,
    leafNotAfter: '2099-01-01T00:00:00Z', moduleId: 'i-test-enc', pcr0: PCR0, nonce: NONCE,
    rootFingerprint: '64:1A:03:21', ...over,
  });
}

describe('verifyTeeExchange v2 (full mode)', () => {
  it('passes every check for a genuine exchange (incl. host + request binding)', () => {
    const { proof, pubB64, requestBody, responseBody } = makeSigned();
    const r = verifyTeeExchange(
      { expectedPcr0: PCR0, expectedHost: HOST, requestBody, responseBody, proof },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64 }) },
    );
    expect(r.mode).toBe('full');
    expect(r.ok, JSON.stringify(r.checks)).toBe(true);
    expect(r.checks.find((c) => c.name === '上游 host')?.ok).toBe(true);
    expect(r.checks.find((c) => c.name === '请求绑定')?.ok).toBe(true);
    expect(r.provenance.upstreamHost).toBe(HOST);
    expect(r.provenance.upstreamPath).toBe(PATH);
  });

  it('fails the signature check when the response body is tampered', () => {
    const { proof, pubB64, requestBody } = makeSigned();
    const tampered = Buffer.from('event: message_stop\ndata: {"evil":1}\n\n', 'utf8');
    const r = verifyTeeExchange(
      { expectedPcr0: PCR0, expectedHost: HOST, requestBody, responseBody: tampered, proof },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64 }) },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === '响应签名')?.ok).toBe(false);
  });

  it('fails request binding when a different request body is presented', () => {
    const { proof, pubB64, responseBody } = makeSigned();
    const otherReq = Buffer.from('{"model":"cheap"}', 'utf8');
    const r = verifyTeeExchange(
      { expectedPcr0: PCR0, expectedHost: HOST, requestBody: otherReq, responseBody, proof },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64 }) },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === '请求绑定')?.ok).toBe(false);
  });

  it('fails host binding when expectedHost differs', () => {
    const { proof, pubB64, requestBody, responseBody } = makeSigned();
    const r = verifyTeeExchange(
      { expectedPcr0: PCR0, expectedHost: 'api.different.com', requestBody, responseBody, proof },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64 }) },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === '上游 host')?.ok).toBe(false);
  });
});

describe('verifyTeeExchange v2 (response-only mode)', () => {
  it('verifies untampered response from captured bytes alone; host is displayed (ok)', () => {
    const { proof, pubB64, responseBody } = makeSigned();
    const r = verifyTeeExchange(
      { expectedPcr0: PCR0, responseBody, proof },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64 }) },
    );
    expect(r.mode).toBe('response-only');
    expect(r.ok, JSON.stringify(r.checks)).toBe(true);
    // response-only 没有请求绑定项
    expect(r.checks.find((c) => c.name === '请求绑定')).toBeUndefined();
    // host 这关只展示(无 expectedHost),ok=true 且 detail 带签名覆盖的 host
    const hostCheck = r.checks.find((c) => c.name === '上游 host');
    expect(hostCheck?.ok).toBe(true);
    expect(hostCheck?.detail).toContain(HOST);
  });

  it('rejects a wrong-image PCR0', () => {
    const { proof, pubB64, responseBody } = makeSigned();
    const r = verifyTeeExchange(
      { expectedPcr0: 'cafe0000', responseBody, proof },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64, pcr0: 'deadbeef' }) },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === 'PCR0 比对')?.ok).toBe(false);
  });

  it('rejects an unbound signing key (attestation endorses a different pubkey)', () => {
    const { proof, responseBody } = makeSigned();
    const r = verifyTeeExchange(
      { expectedPcr0: PCR0, responseBody, proof },
      { verifyAttestationDoc: stubAtt({ publicKey: 'c29tZS1vdGhlci1rZXk=' }) },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === '公钥绑定')?.ok).toBe(false);
  });

  it('rejects a spliced attestation (att.nonce != proof.nonce)', () => {
    const { proof, pubB64, responseBody } = makeSigned();
    const r = verifyTeeExchange(
      { expectedPcr0: PCR0, responseBody, proof },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64, nonce: Buffer.from('other-nonce!!!').toString('base64') }) },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === 'nonce 绑定')?.ok).toBe(false);
  });

  it('fails the attestation chain when the doc does not verify', () => {
    const { proof, pubB64, responseBody } = makeSigned();
    const r = verifyTeeExchange(
      { expectedPcr0: PCR0, responseBody, proof },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64, chainOk: false, sigOk: false }) },
    );
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === '远程证明')?.ok).toBe(false);
  });
});

describe('parseTeeProofEvent', () => {
  it('splits the trailing tee.proof event from the upstream bytes', () => {
    const upstream = 'event: message_start\ndata: {"a":1}\n\nevent: message_stop\ndata: {}\n\n';
    const { proof, pubB64 } = makeSigned();
    const stream = upstream + `event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`;
    const parsed = parseTeeProofEvent(stream);
    expect(parsed.body.toString('utf8')).toBe(upstream); // 逐字节还原上游原文
    expect(parsed.proof?.public_key).toBe(pubB64);
    expect(parsed.proof?.upstream_host).toBe(HOST);
  });

  it('splits proof from buffers without re-encoding the signed upstream bytes', () => {
    const upstream = Buffer.concat([
      Buffer.from('event: response.output_text.delta\r\ndata: {"delta":"', 'utf8'),
      Buffer.from([0xff, 0x00, 0xfe]),
      Buffer.from('"}\r\n\r\n', 'utf8'),
    ]);
    const { proof } = makeSigned({ responseBody: upstream });
    const suffix = Buffer.from(`event: ${TEE_PROOF_EVENT}\r\ndata: ${JSON.stringify(proof)}\r\n\r\n`, 'utf8');
    const parsed = parseTeeProofEvent(Buffer.concat([upstream, suffix]));

    expect(parsed.body).toEqual(upstream);
    expect(parsed.proof?.response_body_sha256).toBe(proof.response_body_sha256);
  });

  it('removes proof-gated transport keepalives before the signed upstream bytes', () => {
    const upstream = Buffer.from('event: message_stop\ndata: {}\n\n', 'utf8');
    const { proof, pubB64 } = makeSigned({ responseBody: upstream });
    const suffix = Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8');
    const keepalives = Buffer.from(WOKEY_SSE_TRANSPORT_KEEPALIVE_V1.repeat(3), 'utf8');

    const parsed = parseTeeProofEvent(Buffer.concat([keepalives, upstream, suffix]));

    expect(parsed.body).toEqual(upstream);
    expect(parsed.ignoredTransportKeepaliveCount).toBe(3);
    expect(parsed.ignoredTransportKeepaliveBytes).toBe(keepalives.byteLength);
    expect(verifyTeeExchange(
      { expectedPcr0: PCR0, responseBody: parsed.body, proof: parsed.proof! },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64 }) },
    ).ok).toBe(true);
  });

  it('keeps an identical leading upstream comment when the signed hash includes it', () => {
    const upstream = Buffer.from(
      WOKEY_SSE_TRANSPORT_KEEPALIVE_V1 + 'event: message_stop\ndata: {}\n\n',
      'utf8',
    );
    const { proof } = makeSigned({ responseBody: upstream });
    const suffix = Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8');

    const parsed = parseTeeProofEvent(Buffer.concat([upstream, suffix]));

    expect(parsed.body).toEqual(upstream);
    expect(parsed.ignoredTransportKeepaliveCount).toBeUndefined();
  });

  it('removes proof-gated transport keepalives between complete SSE records', () => {
    const first = Buffer.from('event: message_start\ndata: {}\n\n', 'utf8');
    const second = Buffer.from('event: message_stop\ndata: {}\n\n', 'utf8');
    const upstream = Buffer.concat([first, second]);
    const { proof } = makeSigned({ responseBody: upstream });
    const suffix = Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8');
    const marker = Buffer.from(WOKEY_SSE_TRANSPORT_KEEPALIVE_V1, 'utf8');

    const parsed = parseTeeProofEvent(Buffer.concat([first, marker, second, suffix]));

    expect(parsed.body).toEqual(upstream);
    expect(parsed.ignoredTransportKeepaliveCount).toBe(1);
    expect(parsed.ignoredTransportKeepaliveBytes).toBe(marker.byteLength);
  });

  it('does not remove near matches or exact marker bytes inside an SSE record', () => {
    const upstream = Buffer.from('event: message_start\ndata: {}\n\n', 'utf8');
    const { proof } = makeSigned({ responseBody: upstream });
    const suffix = Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8');
    const nearMatch = Buffer.from(': wokey-transport-keepalive-v2\n\n', 'utf8');
    const markerInsideRecord = Buffer.from(`event: note\ndata: ${WOKEY_SSE_TRANSPORT_KEEPALIVE_V1}`, 'utf8');

    const nearParsed = parseTeeProofEvent(Buffer.concat([nearMatch, upstream, suffix]));
    const insideParsed = parseTeeProofEvent(Buffer.concat([markerInsideRecord, upstream, suffix]));

    expect(nearParsed.body).toEqual(Buffer.concat([nearMatch, upstream]));
    expect(nearParsed.ignoredTransportKeepaliveCount).toBeUndefined();
    expect(insideParsed.body).toEqual(Buffer.concat([markerInsideRecord, upstream]));
    expect(insideParsed.ignoredTransportKeepaliveCount).toBeUndefined();
  });

  it('does not strip an invalid tee.proof-looking suffix', () => {
    const upstream = Buffer.from('event: response.output_text.delta\ndata: {"delta":"ok"}\n\n', 'utf8');
    const invalidSuffix = Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: {not-json}\n\n`, 'utf8');
    const whole = Buffer.concat([upstream, invalidSuffix]);

    const parsed = parseTeeProofEvent(whole);

    expect(parsed.proof).toBeUndefined();
    expect(parsed.body).toEqual(whole);
  });

  it('does not accept a proof event with unsigned trailing bytes', () => {
    const upstream = Buffer.from('event: response.output_text.delta\ndata: {"delta":"ok"}\n\n', 'utf8');
    const { proof } = makeSigned();
    const suffix = Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8');
    const trailing = Buffer.from('event: response.output_text.delta\ndata: {"delta":"unsigned"}\n\n', 'utf8');
    const whole = Buffer.concat([upstream, suffix, trailing]);

    const parsed = parseTeeProofEvent(whole);

    expect(parsed.proof).toBeUndefined();
    expect(parsed.body).toEqual(whole);
  });

  it('splits the trailing tee-proof comment and removes proof-gated keepalives', () => {
    const upstream = Buffer.from('event: message_start\ndata: {}\n\nevent: message_stop\ndata: {}\n\n', 'utf8');
    const { proof, pubB64 } = makeSigned({ responseBody: upstream });
    const keepalive = Buffer.from(WOKEY_SSE_TRANSPORT_KEEPALIVE_V1, 'utf8');
    const suffix = Buffer.from(`: ${TEE_PROOF_COMMENT} ${JSON.stringify(proof)}\n\n`, 'utf8');

    const parsed = parseTeeProofEvent(Buffer.concat([keepalive, upstream, suffix]));

    expect(parsed.body).toEqual(upstream);
    expect(parsed.ignoredTransportKeepaliveCount).toBe(1);
    expect(verifyTeeExchange(
      { expectedPcr0: PCR0, responseBody: parsed.body, proof: parsed.proof! },
      { verifyAttestationDoc: stubAtt({ publicKey: pubB64 }) },
    ).ok).toBe(true);
    // 终端复制丢了结尾换行也照样识别。
    expect(parseTeeProofEvent(Buffer.concat([upstream, suffix.subarray(0, suffix.length - 2)])).proof?.public_key).toBe(pubB64);
  });

  it('does not accept a tee-proof comment with unsigned trailing bytes', () => {
    const upstream = Buffer.from('event: message_stop\ndata: {}\n\n', 'utf8');
    const { proof } = makeSigned({ responseBody: upstream });
    const whole = Buffer.concat([
      upstream,
      Buffer.from(`: ${TEE_PROOF_COMMENT} ${JSON.stringify(proof)}\n\n`, 'utf8'),
      Buffer.from('event: message_stop\ndata: {"unsigned":true}\n\n', 'utf8'),
    ]);

    const parsed = parseTeeProofEvent(whole);

    expect(parsed.proof).toBeUndefined();
    expect(parsed.body).toEqual(whole);
  });

  it('returns no proof when the stream was not attested', () => {
    const upstream = 'event: message_stop\ndata: {}\n\n';
    const parsed = parseTeeProofEvent(upstream);
    expect(parsed.proof).toBeUndefined();
    expect(parsed.body.toString('utf8')).toBe(upstream);
  });

  it('parses multipart captures with raw response bytes and tee proof', () => {
    const rawBody = Buffer.from('{"id":"msg_1","content":[{"type":"text","text":"ok"}]}\n', 'utf8');
    const { proof } = makeSigned({ responseBody: rawBody });
    const multipart = formatMultipart({
      rawBody,
      rawContentType: 'application/json; charset=utf-8',
      proof,
      boundary: 'proof-observation-test',
    });

    const parsed = parseTeeProofMultipartResponse(multipart.body, multipart.contentType);

    expect(parsed?.body).toEqual(rawBody);
    expect(parsed?.proof?.response_body_sha256).toBe(proof.response_body_sha256);
  });

  it('parses multipart captures by boundary when response Content-Length is stale', () => {
    const originalBody = Buffer.from('{"id":"msg_1","content":[{"type":"text","text":"ok"}]}\n', 'utf8');
    const mutatedBody = Buffer.from('{"id":"msg_1","content":[{"type":"text","text":"xok"}]}\n', 'utf8');
    const { proof } = makeSigned({ responseBody: originalBody });
    const multipart = formatMultipart({
      rawBody: mutatedBody,
      rawContentType: 'application/json; charset=utf-8',
      proof,
      boundary: 'proof-observation-stale-length',
      contentLengthOverride: originalBody.byteLength,
    });

    const parsed = parseTeeProofMultipartResponse(multipart.body, multipart.contentType);

    expect(mutatedBody.byteLength).toBe(originalBody.byteLength + 1);
    expect(parsed?.body).toEqual(mutatedBody);
    expect(parsed?.proof?.response_body_sha256).toBe(proof.response_body_sha256);
  });

  it('infers multipart boundary from the captured body when headers were not saved', () => {
    const rawBody = Buffer.from('event: response.completed\ndata: {"type":"response.completed"}\n\n', 'utf8');
    const { proof } = makeSigned({ responseBody: rawBody });
    const multipart = formatMultipart({
      rawBody,
      rawContentType: 'text/event-stream',
      proof,
      boundary: 'proof-observation-body-boundary',
    });

    const parsed = parseTeeProofCapture(multipart.body);

    expect(parsed.body).toEqual(rawBody);
    expect(parsed.proof?.public_key).toBe(proof.public_key);
  });

  it('skips command text before a full multipart capture', () => {
    const rawBody = Buffer.from('{"id":"msg_1","content":[{"type":"text","text":"ok"}]}', 'utf8');
    const { proof } = makeSigned({ responseBody: rawBody });
    const multipart = formatMultipart({
      rawBody,
      rawContentType: 'application/json',
      proof,
      boundary: 'proof-observation-prefixed-boundary',
    });
    const capture = Buffer.concat([Buffer.from('curl -N https://api.example.com/v1/messages\n', 'utf8'), multipart.body]);

    const parsed = parseTeeProofCapture(capture);

    expect(parsed.body).toEqual(rawBody);
    expect(parsed.proof?.response_body_sha256).toBe(proof.response_body_sha256);
  });

  it('restores CRLF-converted SSE captures to LF only when the signed hash proves it', () => {
    const upstream = Buffer.from(
      'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4-6"}}\n\n'
        + 'event: message_stop\ndata: {"type":"message_stop"}\n\n',
      'utf8',
    );
    const { proof } = makeSigned({ responseBody: upstream });
    const lf = Buffer.concat([upstream, Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8')]);
    const crlf = Buffer.from(lf.toString('utf8').replace(/\n/g, '\r\n'), 'utf8');

    const parsed = parseTeeProofCapture(crlf);

    expect(parsed.body).toEqual(upstream);
    expect(parsed.restoredLfLineEndings).toBe(6);
    expect(verifyTeeExchange(
      { expectedPcr0: PCR0, responseBody: parsed.body, proof: parsed.proof! },
      { verifyAttestationDoc: stubAtt({ publicKey: proof.public_key }) },
    ).ok).toBe(true);
    // 在线代理看到的是原始字节,不做换行还原。
    expect(parseTeeProofEvent(crlf).restoredLfLineEndings).toBeUndefined();
  });

  it('restores CRLF and proof-gated keepalives together', () => {
    const upstream = Buffer.from('event: message_stop\ndata: {}\n\n', 'utf8');
    const { proof } = makeSigned({ responseBody: upstream });
    const lf = Buffer.concat([
      Buffer.from(WOKEY_SSE_TRANSPORT_KEEPALIVE_V1.repeat(2), 'utf8'),
      upstream,
      Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8'),
    ]);
    const parsed = parseTeeProofCapture(Buffer.from(lf.toString('utf8').replace(/\n/g, '\r\n'), 'utf8'));

    expect(parsed.body).toEqual(upstream);
    expect(parsed.ignoredTransportKeepaliveCount).toBe(2);
    expect(parsed.restoredLfLineEndings).toBe(7);
  });

  it('verifies Windows PowerShell 5.1 captures saved as UTF-16 with CRLF line endings', () => {
    const upstream = Buffer.from(
      'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4-6"}}\n\n'
        + 'event: message_stop\ndata: {"type":"message_stop"}\n\n',
      'utf8',
    );
    const { proof } = makeSigned({ responseBody: upstream });
    const text = Buffer.concat([upstream, Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8')])
      .toString('utf8')
      .replace(/\n/g, '\r\n') + '\r\n'; // Out-File 末尾再补一个换行
    const le = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]);
    const be = Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(Buffer.from(text, 'utf16le')).swap16()]);
    const bomless = Buffer.from(text, 'utf16le');

    for (const [capture, encoding] of [[le, 'utf-16le'], [be, 'utf-16be'], [bomless, 'utf-16le']] as const) {
      const parsed = parseTeeProofCapture(capture);
      expect(parsed.savedFileEncoding).toBe(encoding);
      expect(parsed.body).toEqual(upstream);
      expect(parsed.restoredLfLineEndings).toBe(6);
      expect(verifyTeeExchange(
        { expectedPcr0: PCR0, responseBody: parsed.body, proof: parsed.proof! },
        { verifyAttestationDoc: stubAtt({ publicKey: proof.public_key }) },
      ).ok).toBe(true);
    }
  });

  it('drops a leading UTF-8 BOM added by the saving tool', () => {
    const upstream = Buffer.from('event: message_stop\ndata: {}\n\n', 'utf8');
    const { proof } = makeSigned({ responseBody: upstream });
    const capture = Buffer.concat([
      Buffer.from([0xef, 0xbb, 0xbf]),
      upstream,
      Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8'),
    ]);

    const parsed = parseTeeProofCapture(capture);

    expect(parsed.savedFileEncoding).toBe('utf-8-bom');
    expect(parsed.body).toEqual(upstream);
    expect(parsed.restoredLfLineEndings).toBeUndefined();
  });

  it('fails UTF-16 captures whose non-ASCII text was damaged before saving', () => {
    const upstream = Buffer.from('event: message_stop\ndata: {"text":"你好"}\n\n', 'utf8');
    const { proof } = makeSigned({ responseBody: upstream });
    const damaged = Buffer.concat([upstream, Buffer.from(`event: ${TEE_PROOF_EVENT}\ndata: ${JSON.stringify(proof)}\n\n`, 'utf8')])
      .toString('latin1'); // 按控制台代码页误解码
    const parsed = parseTeeProofCapture(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(damaged, 'utf16le')]));

    expect(parsed.savedFileEncoding).toBe('utf-16le');
    expect(parsed.proof?.response_body_sha256).toBe(proof.response_body_sha256);
    expect(verifyTeeExchange(
      { expectedPcr0: PCR0, responseBody: parsed.body, proof: parsed.proof! },
      { verifyAttestationDoc: stubAtt({ publicKey: proof.public_key }) },
    ).ok).toBe(false);
  });

  it('keeps CRLF bytes when restoring LF would not match the signed hash', () => {
    const signed = Buffer.from('event: message_stop\ndata: {"text":"signed"}\n\n', 'utf8');
    const { proof } = makeSigned({ responseBody: signed });
    const tampered = Buffer.from('event: message_stop\r\ndata: {"text":"forged"}\r\n\r\n', 'utf8');
    const parsed = parseTeeProofCapture(Buffer.concat([
      tampered,
      Buffer.from(`event: ${TEE_PROOF_EVENT}\r\ndata: ${JSON.stringify(proof)}\r\n\r\n`, 'utf8'),
    ]));

    expect(parsed.body).toEqual(tampered);
    expect(parsed.restoredLfLineEndings).toBeUndefined();
  });

  it('keeps upstream CRLF bytes that are themselves signed', () => {
    const signed = Buffer.from('event: message_stop\r\ndata: {}\r\n\r\n', 'utf8');
    const { proof } = makeSigned({ responseBody: signed });
    const parsed = parseTeeProofCapture(Buffer.concat([
      signed,
      Buffer.from(`event: ${TEE_PROOF_EVENT}\r\ndata: ${JSON.stringify(proof)}\r\n\r\n`, 'utf8'),
    ]));

    expect(parsed.body).toEqual(signed);
    expect(parsed.restoredLfLineEndings).toBeUndefined();
  });

  it('parses terminal-copied captures that start with raw response then proof part', () => {
    const rawBody = Buffer.from('{"id":"msg_1","content":[{"type":"text","text":"ok"}]}', 'utf8');
    const { proof } = makeSigned({ responseBody: rawBody });
    const capture = formatProofTailCapture({
      rawBody,
      proof,
      boundary: 'proof-observation-tail-boundary',
    });

    const parsed = parseTeeProofCapture(capture);

    expect(parsed.body).toEqual(rawBody);
    expect(parsed.proof?.response_body_sha256).toBe(proof.response_body_sha256);
  });

  it('ignores pasted leading blank lines in body+proof captures only when the signed hash proves it', () => {
    const rawBody = Buffer.from('{"id":"msg_1","content":[{"type":"text","text":"ok"}]}', 'utf8');
    const { proof } = makeSigned({ responseBody: rawBody });
    const capture = Buffer.concat([
      Buffer.from('\n\n', 'utf8'),
      formatProofTailCapture({
        rawBody,
        proof,
        boundary: 'proof-observation-tail-leading-blanks',
      }),
    ]);

    const parsed = parseTeeProofCapture(capture);

    expect(parsed.body).toEqual(rawBody);
    expect(parsed.ignoredLeadingBlankBytes).toBe(2);
    expect(parsed.proof?.response_body_sha256).toBe(proof.response_body_sha256);
  });

  it('returns the raw multipart response body when the proof part says unavailable', () => {
    const rawBody = Buffer.from('{"id":"msg_1","content":[]}', 'utf8');
    const multipart = formatMultipart({
      rawBody,
      rawContentType: 'application/json',
      proof: { type: 'tee.proof_unavailable', code: 'proof_unavailable', message: 'no proof', attested: false },
      boundary: 'proof-observation-unavailable',
    });

    const parsed = parseTeeProofCapture(multipart.body);

    expect(parsed.body).toEqual(rawBody);
    expect(parsed.proof).toBeUndefined();
  });
});

function formatMultipart(params: {
  rawBody: Buffer;
  rawContentType: string;
  proof: TeeProofWire | { type: 'tee.proof_unavailable'; code: string; message: string; attested: false };
  boundary: string;
  contentLengthOverride?: number;
}) {
  const proofBody = Buffer.from(JSON.stringify(params.proof), 'utf8');
  const responseHead = Buffer.from([
    `--${params.boundary}`,
    `Content-Type: ${params.rawContentType}`,
    'Content-Disposition: inline; name="response"',
    'Content-Transfer-Encoding: binary',
    `Content-Length: ${params.contentLengthOverride ?? params.rawBody.byteLength}`,
    '',
    '',
  ].join('\r\n'), 'utf8');
  const proofHead = Buffer.from([
    '',
    `--${params.boundary}`,
    'Content-Type: application/vnd.proof-observation.proof+json',
    'Content-Disposition: attachment; name="proof"',
    'Content-Transfer-Encoding: binary',
    `Content-Length: ${proofBody.byteLength}`,
    '',
    '',
  ].join('\r\n'), 'utf8');
  const end = Buffer.from(`\r\n--${params.boundary}--\r\n`, 'utf8');
  return {
    body: Buffer.concat([responseHead, params.rawBody, proofHead, proofBody, end]),
    contentType: `multipart/mixed; boundary=${params.boundary}`,
  };
}

function formatProofTailCapture(params: {
  rawBody: Buffer;
  proof: TeeProofWire;
  boundary: string;
}) {
  const proofBody = Buffer.from(JSON.stringify(params.proof), 'utf8');
  const proofPart = Buffer.from([
    '',
    `--${params.boundary}`,
    'Content-Type: application/vnd.proof-observation.proof+json',
    'Content-Disposition: attachment; name="proof"',
    'Content-Transfer-Encoding: binary',
    `Content-Length: ${proofBody.byteLength}`,
    '',
    '',
  ].join('\n'), 'utf8');
  const end = Buffer.from(`\n--${params.boundary}--`, 'utf8');
  return Buffer.concat([params.rawBody, proofPart, proofBody, end]);
}

// v3:飞地对上游原样(解开压缩后)的字节哈希、按规则提取;用户收到的可能是网关改过 ID 的版本。
const CLAUDE_HOST = 'api.anthropic.com';
const CLAUDE_RULES = ACCEPTED_EXTRACT_RULES[CLAUDE_HOST]!['/v1/messages']!;
const sseEvent = (obj: unknown) => `event: x\ndata: ${JSON.stringify(obj)}\n\n`;
const claudeStream = (id: string, model: string, text: string[]) => Buffer.from(
  sseEvent({ type: 'message_start', message: { id, model } })
    + text.map((t) => sseEvent({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: t } })).join('')
    + sseEvent({ type: 'content_block_start', index: 1, content_block: { type: 'tool_use', id: `toolu_${id}`, name: 'Bash', input: {} } }),
  'utf8',
);

function makeSignedV3(upstreamBody: Buffer, rules: { model?: string; text?: string } = CLAUDE_RULES) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubB64 = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const x = extractV3(upstreamBody, rules, 'text/event-stream');
  const fields = {
    nonceB64: NONCE,
    upstreamHost: CLAUDE_HOST,
    upstreamPath: '/v1/messages',
    httpMethod: 'POST',
    httpStatus: 200,
    respContentType: 'text/event-stream',
    requestBodySha256Hex: sha256(REQUEST_BODY).toString('hex'),
    responseBodySha256Hex: sha256(upstreamBody).toString('hex'),
  };
  const signature = edSign(null, buildV3Statement(fields, x), privateKey).toString('base64');
  const proof: TeeProofWire = {
    v: 3,
    alg: 'ed25519',
    public_key: pubB64,
    nonce: NONCE,
    upstream_host: CLAUDE_HOST,
    upstream_path: '/v1/messages',
    http_method: 'POST',
    http_status: 200,
    resp_content_type: 'text/event-stream',
    request_body_sha256: fields.requestBodySha256Hex,
    response_body_sha256: fields.responseBodySha256Hex,
    signature,
    attestation: 'AA==',
    pcr0: PCR0,
    model_rule: x.modelRule,
    response_model: x.responseModel,
    text_rule: x.textRule,
    response_text_sha256: x.responseTextSha256Hex,
  };
  return { proof, pubB64 };
}

describe('verifyTeeExchange v3 (model and answer text)', () => {
  const upstream = claudeStream('msg_01UPSTREAM', 'claude-opus-5-6', ['Hel', 'lo']);
  const verify = (proof: TeeProofWire, pubB64: string, responseBody: Buffer) => verifyTeeExchange(
    { expectedPcr0: PCR0, responseBody, proof },
    { verifyAttestationDoc: stubAtt({ publicKey: pubB64 }) },
  );

  it('verifies everything when the client got the upstream bytes', () => {
    const { proof, pubB64 } = makeSignedV3(upstream);
    const r = verify(proof, pubB64, upstream);
    expect(r.ok, JSON.stringify(r.checks)).toBe(true);
    expect(r.answerOk).toBe(true);
    expect(r.answer).toEqual({ model: 'claude-opus-5-6', modelVerified: true, textVerified: true });
  });

  it('still verifies model and text when the gateway replaced the IDs', () => {
    const { proof, pubB64 } = makeSignedV3(upstream);
    const delivered = claudeStream('msg_01GATEWAY0', 'claude-opus-5-6', ['Hel', 'lo']);
    const r = verify(proof, pubB64, delivered);
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === '响应签名')?.ok).toBe(false);
    expect(r.checks.find((c) => c.name === '模型 ID')?.ok).toBe(true);
    expect(r.checks.find((c) => c.name === '回答文字')?.ok).toBe(true);
    expect(r.answerOk).toBe(true);
  });

  it('catches changed answer text', () => {
    const { proof, pubB64 } = makeSignedV3(upstream);
    const r = verify(proof, pubB64, claudeStream('msg_01GATEWAY0', 'claude-opus-5-6', ['Hel', 'p']));
    expect(r.checks.find((c) => c.name === '回答文字')?.ok).toBe(false);
    expect(r.answerOk).toBe(false);
  });

  it('catches a changed model', () => {
    const { proof, pubB64 } = makeSignedV3(upstream);
    const r = verify(proof, pubB64, claudeStream('msg_01GATEWAY0', 'claude-haiku-5-5', ['Hel', 'lo']));
    expect(r.checks.find((c) => c.name === '模型 ID')?.ok).toBe(false);
    expect(r.answerOk).toBe(false);
  });

  it('does not vouch for a rule it does not accept, without failing the rest', () => {
    const { proof, pubB64 } = makeSignedV3(upstream, { model: CLAUDE_RULES.model, text: '[/type=content_block_start]/content_block/name' });
    const untouched = verify(proof, pubB64, upstream);
    expect(untouched.ok, JSON.stringify(untouched.checks)).toBe(true);
    expect(untouched.checks.some((c) => c.name === '模型 ID' || c.name === '回答文字')).toBe(false);
    expect(untouched.checks.find((c) => c.name === '模型 ID 与回答文字')?.detail).toMatch(/未核对/);
    expect(untouched.answerOk).toBe(false);
    expect(untouched.answer).toEqual({ model: 'claude-opus-5-6', modelVerified: false, textVerified: false });
    // With the IDs replaced nothing vouches for the answer any more.
    const delivered = verify(proof, pubB64, claudeStream('msg_01GATEWAY0', 'claude-opus-5-6', ['Hel', 'lo']));
    expect(delivered.ok).toBe(false);
    expect(delivered.answerOk).toBe(false);
  });

  it('fails model and text once the signed values are edited', () => {
    const { proof, pubB64 } = makeSignedV3(upstream);
    const r = verify({ ...proof, response_model: 'claude-haiku-5-5' }, pubB64, upstream);
    expect(r.checks.find((c) => c.name === '响应签名')?.ok).toBe(false);
    expect(r.checks.find((c) => c.name === '模型 ID')?.ok).toBe(false);
    expect(r.answerOk).toBe(false);
  });

  it('adds no model or text check when the enclave covered neither', () => {
    const { proof, pubB64 } = makeSignedV3(upstream, {});
    const r = verify(proof, pubB64, upstream);
    expect(r.ok, JSON.stringify(r.checks)).toBe(true);
    expect(r.checks.some((c) => c.name === '模型 ID' || c.name === '回答文字')).toBe(false);
    expect(r.answerOk).toBe(false);
    expect(r.answer).toBeUndefined();
  });
});

// v4:长连接上的一轮,用户收到的就是被签名的那份 SSE。
describe('verifyTeeExchange v4 (one turn on a WebSocket connection)', () => {
  const [host, path] = ['chatgpt.com', '/backend-api/codex/responses'];
  const RULES = ACCEPTED_TURN_RULES[host]![path]!;
  const event = (value: { type: string }) => `event: ${value.type}\ndata: ${JSON.stringify(value)}\n\n`;
  const answer = Buffer.from([
    { type: 'response.created', response: { id: 'resp_2', model: 'gpt-6.3-astra' } },
    { type: 'response.output_text.delta', delta: 'Hi' },
    { type: 'response.completed', response: { id: 'resp_2' } },
  ].map(event).join(''));

  function verify(received: Buffer, overrides: Partial<TeeProofWire> = {}, edited: Partial<TeeProofWire> = {}) {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const x = extractV3(answer, ACCEPTED_EXTRACT_RULES[host]![path]!, 'text/event-stream');
    const proof: TeeProofWire = {
      v: 4, public_key: publicKey.export({ format: 'der', type: 'spki' }).toString('base64'), nonce: NONCE,
      upstream_host: host, upstream_path: path, http_method: 'GET', http_status: 101, resp_content_type: '',
      request_body_sha256: sha256(REQUEST_BODY).toString('hex'), response_body_sha256: sha256(answer).toString('hex'),
      signature: '', attestation: 'AA==',
      model_rule: x.modelRule, response_model: x.responseModel, text_rule: x.textRule, response_text_sha256: x.responseTextSha256Hex,
      message_rule: RULES.message, context_rule: RULES.context, request_context: 'resp_1', ...overrides,
    };
    proof.signature = edSign(null, buildV4Statement({
      nonceB64: proof.nonce, upstreamHost: host, upstreamPath: path, httpMethod: 'GET', httpStatus: 101, respContentType: '',
      requestBodySha256Hex: proof.request_body_sha256, responseBodySha256Hex: proof.response_body_sha256,
    }, x, { messageRule: proof.message_rule!, contextRule: proof.context_rule!, requestContext: proof.request_context! }), privateKey).toString('base64');
    return verifyTeeExchange(
      { expectedPcr0: PCR0, responseBody: received, proof: { ...proof, ...edited } },
      { verifyAttestationDoc: stubAtt({ publicKey: proof.public_key }) },
    );
  }
  const failed = (r: { checks: Array<{ name: string; ok: boolean }> }) => r.checks.filter((c) => !c.ok).map((c) => c.name);

  it('verifies the answer, its model and text, and says which answer the request goes on from', () => {
    const r = verify(answer);
    expect(failed(r)).toEqual([]);
    expect(r.answer).toEqual({ model: 'gpt-6.3-astra', modelVerified: true, textVerified: true });
    expect(r.checks.find((c) => c.name === '这一轮的范围')?.detail).toContain('resp_1');
    expect(verify(answer, { request_context: '' }).checks.find((c) => c.name === '这一轮的范围')?.detail).toContain('自带全部内容');
  });

  it('fails an answer with an event missing, and one whose missing event the signed rule leaves out', () => {
    const without = Buffer.from(answer.toString().replace(/event: response\.output_text\.delta[^]*?\n\n/, ''));
    expect(failed(verify(without))).toEqual(['响应签名', '回答文字']);
    const r = verify(answer, { message_rule: 'event=/type;send=response.created,response.completed;end=response.completed' });
    expect(failed(r)).toEqual(['这一轮的范围']);
    expect(r.answerOk).toBe(false);
  });

  it('fails once the request context is edited', () => {
    expect(failed(verify(answer, {}, { request_context: '' }))).toContain('响应签名');
  });
});

// v5:飞地从发给上游的请求体里按规则读到的值。验证方不重算,只读签名覆盖的值并核对规则。
describe('verifyTeeExchange v5 (request fields)', () => {
  const upstream = claudeStream('msg_01UPSTREAM', 'claude-opus-5-6', ['Hel', 'lo']);
  const RULES = ACCEPTED_REQUEST_FIELD_RULES[CLAUDE_HOST]!['/v1/messages']!;
  const fieldsOf = (values: Record<string, string>) => Object.entries(values).map(([rule, value]) => ({ rule, value }));
  const FIELDS = fieldsOf({
    '/output_config/effort': 'string:max',
    '/messages/*/output_config/effort': 'string:max',
    '/thinking/type': 'string:adaptive',
    '/thinking/budget_tokens': 'absent',
  });

  function makeSignedV5(requestFields: Array<{ rule: string; value: string }>) {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pubB64 = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    const x = extractV3(upstream, CLAUDE_RULES, 'text/event-stream');
    const fields = {
      nonceB64: NONCE,
      upstreamHost: CLAUDE_HOST,
      upstreamPath: '/v1/messages',
      httpMethod: 'POST',
      httpStatus: 200,
      respContentType: 'text/event-stream',
      requestBodySha256Hex: sha256(REQUEST_BODY).toString('hex'),
      responseBodySha256Hex: sha256(upstream).toString('hex'),
    };
    const proof: TeeProofWire = {
      v: 5, alg: 'ed25519', public_key: pubB64, nonce: NONCE,
      upstream_host: CLAUDE_HOST, upstream_path: '/v1/messages', http_method: 'POST', http_status: 200,
      resp_content_type: 'text/event-stream',
      request_body_sha256: fields.requestBodySha256Hex, response_body_sha256: fields.responseBodySha256Hex,
      signature: edSign(null, buildV5Statement(fields, x, requestFields), privateKey).toString('base64'),
      attestation: 'AA==', pcr0: PCR0,
      model_rule: x.modelRule, response_model: x.responseModel, text_rule: x.textRule, response_text_sha256: x.responseTextSha256Hex,
      request_fields: requestFields,
    };
    return { proof, pubB64 };
  }
  const verify = (proof: TeeProofWire, pubB64: string, responseBody: Buffer = upstream) => verifyTeeExchange(
    { expectedPcr0: PCR0, responseBody, proof },
    { verifyAttestationDoc: stubAtt({ publicKey: pubB64 }) },
  );
  const requestCheck = (r: ReturnType<typeof verify>) => r.checks.find((c) => c.name === '请求参数')!;

  it('shows what the upstream was sent, with a field that was not sent as such', () => {
    expect(RULES).toEqual(expect.arrayContaining(FIELDS.map((field) => field.rule)));
    const { proof, pubB64 } = makeSignedV5(FIELDS);
    const r = verify(proof, pubB64);
    expect(r.ok).toBe(true);
    expect(requestCheck(r).detail).toContain('output_config.effort = max');
    expect(requestCheck(r).detail).toContain('thinking.budget_tokens = 未传递');
    expect(requestCheck(r).detail).not.toContain('注意');
    expect(r.request?.fields.every((field) => field.verified)).toBe(true);
  });

  it('still holds when the gateway rewrote the response, and fails when a value is changed', () => {
    const { proof, pubB64 } = makeSignedV5(FIELDS);
    const delivered = claudeStream('msg_01REWRITTEN', 'claude-opus-5-6', ['Hel', 'lo']);
    const r = verify(proof, pubB64, delivered);
    expect(r.ok).toBe(false);
    expect(r.answerOk).toBe(true);
    expect(requestCheck(r).ok).toBe(true);

    const forged = { ...proof, request_fields: fieldsOf({ ...Object.fromEntries(FIELDS.map((f) => [f.rule, f.value])), '/output_config/effort': 'string:low' }) };
    const bad = verify(forged, pubB64);
    expect(bad.checks.find((c) => c.name === '响应签名')!.ok).toBe(false);
    expect(requestCheck(bad).ok).toBe(false);
    expect(bad.request).toBeUndefined();
  });

  it('refuses fields that are not written the way the enclave writes them', () => {
    const { proof, pubB64 } = makeSignedV5(FIELDS);
    for (const fields of [
      undefined,
      [],
      [{ rule: '/output_config/effort', value: 'string:max\nrequest-field-rule=/x' }],
      [{ rule: '/output_config/effort', value: 'max' }],
      [{ rule: 'output_config', value: 'absent' }],
      [{ rule: '/a', value: 'absent' }, { rule: '/a', value: 'absent' }],
    ]) {
      const r = verify({ ...proof, request_fields: fields as TeeProofWire['request_fields'] }, pubB64);
      expect(r.checks.find((c) => c.name === '响应签名')!.ok).toBe(false);
      expect(requestCheck(r).ok).toBe(false);
    }
  });

  it('fails when the enclave could not read the request, and does not vouch for rules it does not accept', () => {
    const unreadable = makeSignedV5(FIELDS.map((field) => ({ ...field, value: 'unreadable' })));
    const r = verify(unreadable.proof, unreadable.pubB64);
    expect(requestCheck(r).ok).toBe(false);
    expect(r.answerOk).toBe(false);
    expect(r.request?.fields.some((field) => field.verified)).toBe(false);

    const twice = makeSignedV5(fieldsOf({ '/output_config/effort': 'ambiguous', '/thinking/type': 'string:adaptive' }));
    expect(requestCheck(verify(twice.proof, twice.pubB64)).detail).toContain('output_config.effort');
    expect(requestCheck(verify(twice.proof, twice.pubB64)).ok).toBe(false);

    const other = makeSignedV5(fieldsOf({ '/system': 'string:max', '/output_config/effort': 'string:high' }));
    const mixed = verify(other.proof, other.pubB64);
    expect(mixed.ok).toBe(true);
    expect(requestCheck(mixed).detail).not.toContain('system');
    expect(mixed.request?.fields).toEqual([
      { rule: '/system', value: 'string:max', verified: false },
      { rule: '/output_config/effort', value: 'string:high', verified: true },
    ]);

    const none = makeSignedV5(fieldsOf({ '/system': 'string:max' }));
    const unknown = verify(none.proof, none.pubB64);
    expect(unknown.ok).toBe(true);
    expect(requestCheck(unknown).detail).toContain('未核对');
  });

  it('points out a last directive in the conversation that differs from the top-level effort', () => {
    const { proof, pubB64 } = makeSignedV5(fieldsOf({ '/output_config/effort': 'string:max', '/messages/*/output_config/effort': 'string:low' }));
    const r = verify(proof, pubB64);
    expect(requestCheck(r).ok).toBe(true);
    expect(requestCheck(r).detail).toContain('注意');
  });

  it('writes rules and values the way a reader knows them', () => {
    expect(requestFieldName('/messages/*/output_config/effort')).toBe('messages[*].output_config.effort');
    expect(requestFieldName('/a~1b/0/c~0d')).toBe('a/b[0].c~d');
    expect(requestFieldText('number:128000')).toBe('128000');
    expect(requestFieldText('string:')).toBe('');
    expect(requestFieldText('object')).toBe('object');
  });
});
