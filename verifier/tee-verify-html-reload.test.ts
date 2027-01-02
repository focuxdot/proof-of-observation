// docs/tee-verify.html must verify what is in the paste box now, not what was parsed earlier.
// Typing in the box fires no paste event, so clicking "verify" has to notice the change itself.
// Runs the page's own loading code against a minimal DOM stub; signature checks are covered elsewhere.

import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(join(root, 'docs/tee-verify.html'), 'utf8');
const js = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join('\n');

const between = (from: string, to: string): string => {
  const start = js.indexOf(from);
  const end = js.indexOf(to, start);
  if (start < 0 || end < 0) throw new Error(`missing in tee-verify.html: ${from} … ${to}`);
  return js.slice(start, end);
};

const pageSource = [
  between('const te = new TextEncoder();', '// v2 字段分解声明:与'),
  between('let loaded=null', '// 术语词汇表'),
  between('function normalizePcr0', "$('btn-proof').addEventListener"),
  between("$('pasteInput').addEventListener('paste'", '// 卡片里的「怎么做到的」'),
  between('function rerenderVerificationForLanguage', "document.querySelectorAll('[data-lang-choice]')"),
  // Record what would be verified and shown instead of running the checks and the animation.
  `async function runVerification(){
    verificationRendered=true;
    shown.push(working.responseBody_b64?td.decode(b64ToBytes(working.responseBody_b64)):'proof-only:'+working.proof.nonce);
  }
  function showVerdictMessage(kind,title,body){ shown.push({title,body}); }
  return { switchLanguage(){ refreshLoad(); rerenderVerificationForLanguage(); } };`,
].join('\n');

type Shown = string | { title: string; body: string };

function openPage() {
  const elements = new Map<string, any>();
  const $ = (id: string) => {
    if (!elements.has(id)) {
      const listeners: Record<string, (event: unknown) => unknown> = {};
      elements.set(id, {
        value: '', textContent: '', className: '', style: {},
        classList: { add() {}, remove() {}, toggle() {} },
        addEventListener: (type: string, fn: (event: unknown) => unknown) => { listeners[type] = fn; },
        fire: (type: string, event: object = {}) => listeners[type]?.({ preventDefault() {}, ...event }),
      });
    }
    return elements.get(id);
  };
  const shown: Shown[] = [];
  const page = new Function('$', 'tt', 'L', 'shown', pageSource)($, (key: string) => key, (zh: string) => zh, shown) as {
    switchLanguage: () => void;
  };
  const settle = () => new Promise((resolve) => setTimeout(resolve, 40));
  return {
    shown,
    type: (text: string) => { $('pasteInput').value = text; $('pasteInput').fire('input'); },
    paste: async (text: string) => { $('pasteInput').value = text; $('pasteInput').fire('paste'); await settle(); },
    drop: async (...files: string[]) => {
      $('drop').fire('drop', { dataTransfer: { files: files.map((text) => new Blob([text])) } });
      await settle();
    },
    /** Clicks "verify" and returns what the page shows for it. */
    verify: async (): Promise<Shown | undefined> => {
      shown.length = 0;
      await $('play').fire('click');
      return shown.at(-1);
    },
    switchLanguage: page.switchLanguage,
  };
}

const proof = (nonce: string) => JSON.stringify({
  public_key: 'pub', nonce, signature: 'sig', attestation: 'att', upstream_host: 'api.example.com',
  request_body_sha256: '00', response_body_sha256: '11', pcr0: 'aeb9e595',
});
const body = (answer: string) => `event: message_stop\ndata: {"text":"${answer}"}\n\n`;
const sse = (answer: string) => `${body(answer)}: tee-proof ${proof('n')}\n\n`;
const multipart = (answer: string) => [
  '--b', 'Content-Type: application/json', '', `{"text":"${answer}"}`,
  '--b', 'Content-Type: application/vnd.tee-proof+json', '', proof('n'), '--b--', '',
].join('\r\n');
const NOT_A_CAPTURE = 'hello';

describe('docs/tee-verify.html verifies the current paste box content', () => {
  it('parses the box again after a manual edit, and again after the edit is undone', async () => {
    const page = openPage();
    await page.paste(sse('yes'));
    expect(await page.verify()).toBe(body('yes'));
    expect(await page.verify()).toBe(body('yes'));
    page.type(sse('no'));
    expect(await page.verify()).toBe(body('no'));
    page.type(sse('yes'));
    expect(await page.verify()).toBe(body('yes'));
    await page.paste(sse('other'));
    expect(await page.verify()).toBe(body('other'));
  });

  it.each(['typed', 'pasted', 'dropped'])('reports why %s content cannot be parsed instead of reusing the last capture', async (how) => {
    const page = openPage();
    await page.paste(sse('yes'));
    await page.verify();
    if (how === 'typed') page.type(NOT_A_CAPTURE);
    else if (how === 'pasted') await page.paste(NOT_A_CAPTURE);
    else await page.drop(NOT_A_CAPTURE);
    const failure = { title: 'cannotVerifyTitle', body: 'unrecognizedCapture' };
    expect(await page.verify()).toEqual(failure);
    expect(await page.verify()).toEqual(failure);
    page.switchLanguage();
    expect(page.shown.at(-1)).toEqual(failure);
    page.type(sse('fixed'));
    expect(await page.verify()).toBe(body('fixed'));
  });

  it('does not reuse the last capture when the box is emptied', async () => {
    const page = openPage();
    await page.paste(sse('yes'));
    await page.verify();
    page.type('');
    expect(await page.verify()).toEqual({ title: 'noMaterialTitle', body: 'noMaterialBody' });
  });

  it('keeps a dropped file while the box is empty or still holds older text, until the box is edited', async () => {
    const page = openPage();
    await page.drop(sse('file'));
    expect(await page.verify()).toBe(body('file'));
    await page.paste(sse('box'));
    expect(await page.verify()).toBe(body('box'));
    await page.drop(sse('file'));
    expect(await page.verify()).toBe(body('file'));
    page.type('');
    expect(await page.verify()).toBe(body('file'));
    page.type(sse('box'));
    expect(await page.verify()).toBe(body('box'));
  });

  it('re-parses edited multipart captures and proof-only input', async () => {
    const page = openPage();
    await page.paste(multipart('yes'));
    expect(await page.verify()).toBe('{"text":"yes"}');
    page.type(multipart('no'));
    expect(await page.verify()).toBe('{"text":"no"}');
    page.type(proof('first'));
    expect(await page.verify()).toBe('proof-only:first');
    page.type(proof('second'));
    expect(await page.verify()).toBe('proof-only:second');
  });

  it('keeps the loaded response when only a trust anchor is entered afterwards', async () => {
    const page = openPage();
    await page.drop(sse('file'));
    page.type('{"expectedPcr0":"aeb9e595"}');
    expect(await page.verify()).toBe(body('file'));
  });

  it('re-renders the same verified content on a language switch', async () => {
    const page = openPage();
    await page.paste(sse('yes'));
    await page.verify();
    page.switchLanguage();
    expect(page.shown).toEqual([body('yes'), body('yes')]);
  });
});
