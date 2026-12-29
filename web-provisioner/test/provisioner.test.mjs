import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  FORBIDDEN_BUNDLE_KEYS,
  assertNoForbiddenKeys,
  buildPairingBundle,
  hexToBytes,
  splitAndSealPasscode,
  utf8ByteLen,
} from '../assets/crypto.js';
import { DICT } from '../assets/i18n.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '..');
const REPO_DIR = path.resolve(WEB_DIR, '..');

test('CSP strictness: index.html connect-src self, provision.html connect-src none, zero inline scripts/styles/CDN', () => {
  const indexHtml = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
  const provHtml = fs.readFileSync(path.join(WEB_DIR, 'provision.html'), 'utf8');

  // Strict CSP meta tags
  assert.match(indexHtml, /http-equiv="Content-Security-Policy"[^>]*connect-src 'self'/);
  assert.match(provHtml, /http-equiv="Content-Security-Policy"[^>]*connect-src 'none'/);

  for (const [name, html] of [
    ['index.html', indexHtml],
    ['provision.html', provHtml],
  ]) {
    // Must forbid unsafe-inline and external CDNs/resources (allow W3C SVG xmlns and footer GitHub source anchor)
    assert.doesNotMatch(html, /unsafe-inline/i, `${name} must not allow unsafe-inline`);
    const htmlSanitized = html
      .replace(/xmlns="http:\/\/www\.w3\.org\/2000\/svg"/g, '')
      .replace(/<a href="https:\/\/github\.com\/razeencheng\/iosbackup-ble-unlocker" rel="noopener noreferrer" target="_blank">/g, '<a>');
    assert.doesNotMatch(htmlSanitized, /https?:\/\//i, `${name} must have zero external resource / CDN URLs`);
    // No inline <style> blocks
    assert.doesNotMatch(html, /<style[\s>]/i, `${name} must not contain inline <style>`);
    // No inline <script> bodies (only <script type="module" src="...">)
    const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    assert.ok(scriptTags.length >= 1, `${name} must load external module script`);
    for (const [, attrs, body] of scriptTags) {
      assert.match(attrs, /\bsrc="/i, `${name} script tag must have src attribute`);
      assert.equal(body.trim(), '', `${name} script tag must have empty inline body`);
    }
    // No inline event handlers like onclick= / onchange=
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, `${name} must not contain inline event handlers`);
  }

  // Verify self-hosted esptool-js, standalone Apache-2.0 base.css, and brand SVG assets exist locally
  assert.ok(fs.existsSync(path.join(WEB_DIR, 'assets/esptool-js.bundle.js')));
  assert.ok(fs.existsSync(path.join(WEB_DIR, 'assets/base.css')));
  assert.ok(!fs.existsSync(path.join(WEB_DIR, 'assets/ui-system.css')));
  assert.ok(fs.existsSync(path.join(WEB_DIR, 'assets/logo-mark.svg')));
  assert.ok(fs.existsSync(path.join(WEB_DIR, 'assets/favicon.svg')));
  assert.match(indexHtml, /assets\/logo-mark\.svg/);
  assert.match(provHtml, /assets\/logo-mark\.svg/);
});

test('WebCrypto bit-exact Protocol v1 Test Vector #1, 64B/16B split & production DEK omission', async () => {
  const vectors = JSON.parse(
    fs.readFileSync(path.join(REPO_DIR, 'protocol_vectors.json'), 'utf8')
  );
  const v1 = vectors.vector_1;

  const res = await splitAndSealPasscode({
    passcode: v1.passcode,
    deviceIdHash: v1.device_id_hash,
    passcodeMode: v1.passcode_mode,
    keyId: v1.key_id,
    shareA: hexToBytes(v1.share_a_hex),
    shareB: hexToBytes(v1.share_b_hex),
    salt: hexToBytes(v1.salt_hex),
    nonce: hexToBytes(v1.nonce_hex),
    includeDebugDek: true,
  });

  assert.equal(res.dekHex, v1.dek_hex);
  assert.equal(res.ciphertext.length, 64);
  assert.equal(res.tag.length, 16);
  assert.equal(res.ciphertext_b64, v1.ciphertext_b64);
  assert.equal(res.tag_b64, v1.tag_b64);

  // Production call omits dekHex
  const prodRes = await splitAndSealPasscode({
    passcode: v1.passcode,
    deviceIdHash: v1.device_id_hash,
    passcodeMode: v1.passcode_mode,
    keyId: v1.key_id,
    shareA: hexToBytes(v1.share_a_hex),
    shareB: hexToBytes(v1.share_b_hex),
    salt: hexToBytes(v1.salt_hex),
    nonce: hexToBytes(v1.nonce_hex),
  });
  assert.equal('dekHex' in prodRes, false);

  // UTF-8 byte length helper counts multibyte Chinese chars accurately
  assert.equal(utf8ByteLen('家用网络'), 12);
  assert.equal(utf8ByteLen('KeyPad-Unlocker'), 15);
});

test('Bilingual zh-CN and en dictionaries have 100% key parity and cover all HTML data-t keys', () => {
  const zhKeys = Object.keys(DICT['zh-CN']).sort();
  const enKeys = Object.keys(DICT['en']).sort();
  assert.deepEqual(enKeys, zhKeys);

  for (const file of ['index.html', 'provision.html']) {
    const html = fs.readFileSync(path.join(WEB_DIR, file), 'utf8');
    assert.match(html, /class="wp-serial-bar"/, `${file} must render consistent .wp-serial-bar above steps`);
    assert.match(html, /id="bootLedGuide"/, `${file} must expose visible #bootLedGuide card`);
    const used = [...html.matchAll(/data-t="([^"]+)"/g)].map((m) => m[1]);
    assert.ok(used.length > 0);
    for (const k of used) {
      assert.ok(k in DICT['zh-CN'], `Missing zh-CN translation for data-t="${k}" in ${file}`);
      assert.ok(k in DICT['en'], `Missing en translation for data-t="${k}" in ${file}`);
    }
  }
});

test('Exported Pairing Bundle never contains any forbidden secret keys', () => {
  const bundle = buildPairingBundle({
    receiver: 'esp32c3-ble-hid',
    ip: '192.0.2.42',
    spkiSha256: 'sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
    deviceIdHash: 'sha256:c4f95092cdbff9b7535d3842db929eb711cf6d0f79643acca42dd91c56c75c72',
    keyId: 'k1',
    passcodeMode: 'numeric_6',
    shareB_b64: 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=',
    hmacSecret: 'whsec_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=',
  });

  assertNoForbiddenKeys(bundle);
  for (const forbidden of FORBIDDEN_BUNDLE_KEYS) {
    assert.equal(forbidden in bundle, false, `Bundle must not contain ${forbidden}`);
    assert.throws(() => assertNoForbiddenKeys({ ...bundle, [forbidden]: 'leak' }));
  }
});
