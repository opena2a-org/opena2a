/**
 * Detect PEM private key blocks embedded in source files.
 *
 * `scanCryptoKeyFiles` flags key material stored in its own `.key` / `.pem`
 * file. A private key pasted into a `.js` / `.py` / `.yaml` file as a string
 * (multi-line, or one line with `\n` escapes) carries no extension signal and
 * no provider prefix the value patterns know, so it went unreported.
 *
 * A finding needs a whole block: a BEGIN line, a body that holds base64, and
 * the END line of the same label. A file that only names the header (a parser
 * that checks `startsWith('-----BEGIN ...')`, documentation) is not a key.
 *
 * protect does not migrate these. No vault backend it writes to takes a file
 * reference, and replacing a multi-line key with an environment variable
 * changes how the program has to parse it, so the finding is reported for a
 * person to move (status MANUAL). The key value itself is never kept in the
 * finding, so a JSON report does not copy the key.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { walkFiles } from './credential-patterns.js';

export interface EmbeddedPrivateKeyFinding {
  /** Absolute path of the file holding the block */
  filePath: string;
  /** Line of the BEGIN marker, 1-based */
  line: number;
  /** Always CRED-PEM-INLINE */
  findingId: 'CRED-PEM-INLINE';
  severity: 'critical';
  /** The label of the block, e.g. "RSA PRIVATE KEY" or "PGP PRIVATE KEY BLOCK" */
  keyType: string;
  title: string;
  explanation: string;
  businessImpact: string;
}

/**
 * The BEGIN marker of every private key PEM / armor label protect knows:
 * PKCS#8 (plain and ENCRYPTED), PKCS#1 RSA, SEC1 EC, DSA, OpenSSH and the
 * OpenPGP armor `PGP PRIVATE KEY BLOCK`. Group 1 is the label. Built from
 * parts so this file never holds a whole marker line.
 */
const DASHES = '-{5}';
export const PEM_PRIVATE_KEY_BEGIN = new RegExp(
  `${DASHES}BEGIN ((?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?)${DASHES}`,
  'g',
);

/** Files `scanCryptoKeyFiles` already reports by extension. */
const KEY_FILE_EXTENSIONS = new Set(['.key', '.pem', '.p12', '.pfx', '.crt', '.cer']);

/** How far past a BEGIN marker the END marker may sit (a 16384-bit RSA key is ~13 KB). */
const MAX_BLOCK_CHARS = 32_768;

/**
 * True when the text between the markers is key material: after removing
 * string escapes, quotes and concatenation it holds at least 64 base64
 * characters, with one unbroken run of 40 or more. Code that only names both
 * markers (a parser) has no run that long.
 */
function looksLikeKeyBody(body: string): boolean {
  const cleaned = body.replace(/\\[nrt]/g, ' ');
  const base64Chars = cleaned.match(/[A-Za-z0-9+/=]/g)?.length ?? 0;
  if (base64Chars < 64) return false;
  return /[A-Za-z0-9+/]{40,}/.test(cleaned);
}

/** Find every whole private key block in `content`. */
export function findEmbeddedPrivateKeys(
  content: string,
  filePath: string,
): EmbeddedPrivateKeyFinding[] {
  const findings: EmbeddedPrivateKeyFinding[] = [];
  const begin = new RegExp(PEM_PRIVATE_KEY_BEGIN.source, 'g');
  let match: RegExpExecArray | null;
  while ((match = begin.exec(content)) !== null) {
    const label = match[1];
    const bodyStart = match.index + match[0].length;
    const endMarker = `${'-'.repeat(5)}END ${label}${'-'.repeat(5)}`;
    const endIndex = content.indexOf(endMarker, bodyStart);
    if (endIndex === -1 || endIndex - bodyStart > MAX_BLOCK_CHARS) continue;
    if (!looksLikeKeyBody(content.slice(bodyStart, endIndex))) continue;

    findings.push({
      filePath,
      line: content.slice(0, match.index).split('\n').length,
      findingId: 'CRED-PEM-INLINE',
      severity: 'critical',
      keyType: label,
      title: `Embedded ${label}`,
      explanation: `A full ${label} block is written into this file. Anyone who can read the file, or the repository history, has the key.`,
      businessImpact: 'Revoke or replace the key with the service that trusts it, then load it at run time from a file outside the repository or from a vault, not from source.',
    });
    begin.lastIndex = endIndex + endMarker.length;
  }
  return findings;
}

/**
 * Walk `targetDir` with the same rules as the credential scan and report each
 * embedded private key block. Files with a key/cert extension are left to
 * `scanCryptoKeyFiles`, which already reports the whole file.
 */
export function scanEmbeddedPrivateKeys(targetDir: string): EmbeddedPrivateKeyFinding[] {
  const findings: EmbeddedPrivateKeyFinding[] = [];
  walkFiles(targetDir, (filePath) => {
    if (KEY_FILE_EXTENSIONS.has(path.extname(filePath).toLowerCase())) return;
    let content: string;
    try {
      content = fs.readFileSync(filePath, 'utf-8');
    } catch {
      return;
    }
    if (!content.includes('PRIVATE KEY')) return;
    findings.push(...findEmbeddedPrivateKeys(content, filePath));
  });
  return findings;
}
