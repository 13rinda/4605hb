#!/usr/bin/env node
// Encrypts a client's quote into client-portal.html so it can only be read with that client's password.
//
// Usage:
//   node tools/encrypt-quote.mjs <client-id> <password> <path/to/quote.html> [path/to/quote.pdf]
//
// Example:
//   node tools/encrypt-quote.mjs canac canac ~/Documents/quotes/canac.html ~/Documents/quotes/canac.pdf
//
// - The optional PDF is encrypted too and offered through the portal's "Download PDF" button.
//
// - The quote file is plain HTML (headings, paragraphs, tables). Keep it OUTSIDE this website folder:
//   anything inside the folder gets uploaded with the site.
// - Running it again for the same client-id replaces that client's quote. A new client-id adds a client.
// - Encryption: PBKDF2-SHA256 (600,000 iterations) -> AES-256-GCM, decrypted in the visitor's browser.

import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { basename, dirname, join } from 'node:path';

const [id, password, quotePath, pdfPath] = process.argv.slice(2);
if (!id || !password || !quotePath) {
  console.error('Usage: node tools/encrypt-quote.mjs <client-id> <password> <quote.html> [quote.pdf]');
  process.exit(1);
}

const ITERATIONS = 600000;
const portal = join(dirname(fileURLToPath(import.meta.url)), '..', 'client-portal.html');
const b64 = (buf) => Buffer.from(buf).toString('base64');

const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey(
  { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
  baseKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
);
const payload = JSON.stringify({
  client: id,
  html: readFileSync(quotePath, 'utf8'),
  ...(pdfPath ? { pdf: b64(readFileSync(pdfPath)), pdfName: basename(pdfPath) } : {}),
});
const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(payload));

let page = readFileSync(portal, 'utf8');
const m = page.match(/\/\*VAULT_START\*\/([\s\S]*?)\/\*VAULT_END\*\//);
if (!m) { console.error('Could not find the VAULT markers in client-portal.html'); process.exit(1); }
const vault = JSON.parse(m[1]).filter((e) => e.id !== id);
vault.push({ id, iter: ITERATIONS, salt: b64(salt), iv: b64(iv), data: b64(ct) });
page = page.replace(m[0], '/*VAULT_START*/' + JSON.stringify(vault, null, 2) + '/*VAULT_END*/');
writeFileSync(portal, page);
console.log(`Encrypted quote for "${id}" into client-portal.html (${vault.length} client(s) in the portal).`);
