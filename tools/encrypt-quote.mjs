#!/usr/bin/env node
// Adds or replaces a client's quote in the client portal, unlocked only by that client's password.
//
// Usage:
//   node tools/encrypt-quote.mjs <password> <path/to/quote.html> [path/to/quote.pdf] [--materials list.json]
//   node tools/encrypt-quote.mjs <password> --payload master-payload.json
//
//   --materials adds the client's Home Depot shopping list (the "Materials estimator" tab).
//   --payload encrypts a ready-made JSON file as-is (used for the master dashboard).
//
// Example:
//   node tools/encrypt-quote.mjs canac ../13rinda-quotes/13R-2026-001/canac.html ../13rinda-quotes/13R-2026-001/13rinda-Quote-13R-2026-001.pdf
//
// How it is stored:
// - client-portal.html holds one small encrypted "key check" per client, with no names or labels.
//   Decrypting it with the right password reveals the name of that client's data file.
// - portal-data/<random>.bin holds the encrypted quote (HTML with images, plus the PDF).
//   It is only downloaded after the right password is entered, so the page stays small.
// - Running the script again with the same password replaces that client's quote (and deletes the old file).
// - Keep the plain quote files OUTSIDE this website folder: anything inside it is published.
// - Encryption: PBKDF2-SHA256 (600,000 iterations) -> AES-256-GCM, decrypted in the visitor's browser.

import { readFileSync, writeFileSync, mkdirSync, existsSync, unlinkSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { basename, dirname, join } from 'node:path';

const args = process.argv.slice(2);
const flag = (name) => { const i = args.indexOf(name); return i < 0 ? undefined : args.splice(i, 2)[1]; };
const materialsPath = flag('--materials'), payloadPath = flag('--payload');
const [password, quotePath, pdfPath] = args;
if (!password || !(quotePath || payloadPath) || (quotePath && payloadPath)) {
  console.error('Usage: node tools/encrypt-quote.mjs <password> <quote.html> [quote.pdf] [--materials list.json]\n' +
                '       node tools/encrypt-quote.mjs <password> --payload file.json');
  process.exit(1);
}

const ITERATIONS = 600000;
const site = join(dirname(fileURLToPath(import.meta.url)), '..');
const portal = join(site, 'client-portal.html');
const dataDir = join(site, 'portal-data');
const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');
const enc = new TextEncoder(), dec = new TextDecoder();

async function deriveKey(salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

let page = readFileSync(portal, 'utf8');
const m = page.match(/\/\*VAULT_START\*\/([\s\S]*?)\/\*VAULT_END\*\//);
if (!m) { console.error('Could not find the VAULT markers in client-portal.html'); process.exit(1); }
let vault = JSON.parse(m[1]);

// Remove any existing entry that this same password unlocks (and its data file).
const kept = [];
for (const e of vault) {
  try {
    const k = await deriveKey(unb64(e.salt), e.iter);
    const info = JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(e.iv) }, k, unb64(e.data))));
    if (info.file && existsSync(join(dataDir, info.file + '.bin'))) unlinkSync(join(dataDir, info.file + '.bin'));
    console.log('Replacing the existing quote for this password.');
  } catch { kept.push(e); }
}
vault = kept;

const salt = crypto.getRandomValues(new Uint8Array(16));
const key = await deriveKey(salt, ITERATIONS);

// 1) the quote itself, in its own file
const file = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('hex');
const payload = payloadPath ? JSON.stringify(JSON.parse(readFileSync(payloadPath, 'utf8'))) : JSON.stringify({
  html: readFileSync(quotePath, 'utf8'),
  ...(pdfPath ? { pdf: b64(readFileSync(pdfPath)), pdfName: basename(pdfPath) } : {}),
  ...(materialsPath ? { materials: JSON.parse(readFileSync(materialsPath, 'utf8')) } : {}),
});
const fiv = crypto.getRandomValues(new Uint8Array(12));
const fct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: fiv }, key, enc.encode(payload));
mkdirSync(dataDir, { recursive: true });
writeFileSync(join(dataDir, file + '.bin'), Buffer.concat([Buffer.from(fiv), Buffer.from(fct)]));

// 2) the small key check in the page, which reveals the file name only to the right password
const iv = crypto.getRandomValues(new Uint8Array(12));
const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify({ file })));
vault.push({ iter: ITERATIONS, salt: b64(salt), iv: b64(iv), data: b64(ct) });

page = page.replace(m[0], '/*VAULT_START*/' + JSON.stringify(vault, null, 2) + '/*VAULT_END*/');
writeFileSync(portal, page);
console.log(`Saved: portal-data/${file}.bin (${(fct.byteLength / 1024).toFixed(0)} KB). ${vault.length} quote(s) in the portal.`);
