/**
 * Detect PEM private key blocks written into text files.
 *
 * `scanCryptoKeyFiles` reports a key kept in its own `.key` / `.pem` file, by
 * extension. A key pasted into a `.js`, `.py`, `.json` or `.yaml` file, over
 * several lines or on one line with `\n` escapes, has no such extension and
 * no provider prefix the value patterns know, so protect did not report it
 * (#270).
 *
 * A finding is a whole block: a BEGIN line, a body that holds base64 text,
 * and the END line of the same label. A file that only names the markers (a
 * parser, documentation) is not a key and is not reported.
 *
 * A finding carries the place and the label of the block and never the block
 * itself, so no report, stream or error message built from it can hold key
 * material. Nothing here writes to disk.
 */

import * as fs from 'node:fs';
import { walkFiles } from './credential-patterns.js';
import { isPrivateKeyFile } from './crypto-key-files.js';

export interface EmbeddedPrivateKeyFinding {
  /** Absolute path of the file that holds the block */
  filePath: string;
  /** Line of the BEGIN marker, counted from 1 */
  line: number;
  findingId: 'CRED-PEMKEY';
  severity: 'critical';
  /** The label of the block, one of the fixed labels in {@link MARKER} */
  label: string;
  title: string;
  explanation: string;
  /** What protect leaves to a person, and why */
  remediationNote: string;
}

/**
 * A BEGIN or END marker of a private key: PKCS#8 (plain and ENCRYPTED),
 * PKCS#1 RSA, SEC1 EC, DSA, OpenSSH, and the OpenPGP armor with or without
 * `BLOCK`. Group 1 is BEGIN or END, group 2 the label. Every part is a fixed
 * literal or a choice between fixed literals, with no repetition, so matching
 * takes time linear in the length of the text.
 */
const MARKER = /-----(BEGIN|END) ((?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/g;

/**
 * Key material between two markers: one unbroken run of 40 base64 characters.
 * PEM lines are 64 characters, OpenSSH lines 70 and OpenPGP armor lines 64,
 * and a `\n` escape breaks a run as a line break does. Code that names both
 * markers has no such run between them. A key cut into pieces shorter than 40
 * characters is not reported; this check does not try to rebuild one.
 */
const KEY_BODY = /[A-Za-z0-9+/]{40}/;

/** The size limit of `walkFiles`, applied again to what was read. */
const MAX_CONTENT_CHARS = 1_048_576;

/**
 * Every whole private key block in `content`, in the order they appear.
 *
 * One pass over the markers: a BEGIN opens a block, and the next marker
 * closes it when it is the END of the same label. Any other marker (a second
 * BEGIN, an END of another label) drops the open block, so each body is read
 * once and the pass stays linear on a file made of markers alone.
 */
export function findEmbeddedPrivateKeys(content: string): Array<{ line: number; label: string }> {
  const found: Array<{ line: number; label: string }> = [];
  let open: { index: number; bodyStart: number; label: string } | null = null;
  let line = 1;
  let counted = 0;

  for (const marker of content.matchAll(MARKER)) {
    const index = marker.index ?? 0;
    const label = marker[2];
    if (marker[1] === 'BEGIN') {
      open = { index, bodyStart: index + marker[0].length, label };
      continue;
    }
    if (open && open.label === label && KEY_BODY.test(content.slice(open.bodyStart, index))) {
      // Count the line breaks since the last finding, never from the top again.
      for (let i = content.indexOf('\n', counted); i !== -1 && i < open.index; i = content.indexOf('\n', i + 1)) {
        line++;
      }
      counted = open.index;
      found.push({ line, label });
    }
    open = null;
  }
  return found;
}

/**
 * Walk `targetDir` with the rules of the credential scan (`walkFiles`: no
 * dependency, build, test or hidden folders, no file over 1 MB) and report
 * each private key block. A file `scanCryptoKeyFiles` already reports as a
 * private key file by its extension is left to that finding.
 */
export function scanEmbeddedPrivateKeys(targetDir: string): EmbeddedPrivateKeyFinding[] {
  const findings: EmbeddedPrivateKeyFinding[] = [];
  walkFiles(targetDir, (filePath) => {
    if (isPrivateKeyFile(filePath)) return;
    let content: string;
    try {
      content = fs.readFileSync(filePath, 'utf-8');
    } catch {
      return; // unreadable: the credential scan skips it too
    }
    // walkFiles skips a file over 1 MB by the size stat gave; one that grew
    // between that stat and this read is skipped here.
    if (content.length > MAX_CONTENT_CHARS) return;
    for (const { line, label } of findEmbeddedPrivateKeys(content)) {
      findings.push({
        filePath,
        line,
        findingId: 'CRED-PEMKEY',
        severity: 'critical',
        label,
        title: `Private key in a text file (${label})`,
        explanation: `A complete ${label} block is written in this file. Anyone who can read the file, or the history of a repository that holds it, can copy the key.`,
        remediationNote: 'protect leaves the file as it is: its vault backends store a value under a name, and none takes a file reference. Revoke or replace the key with the service that trusts it, then load the new one at run time from a file outside the repository.',
      });
    }
  });
  return findings;
}
