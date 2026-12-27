/**
 * Detect cryptographic key/cert files in the scanned tree, tracked by git or
 * not; the finding says which.
 *
 * `quickCredentialScan` matches text patterns inside files. Private keys
 * stored as `.key` / `.pem` / `.p12` / `.pfx` files are credentials by
 * file type, not by string content — and binary container formats are
 * unreadable as text. We treat the file extension as the finding signal.
 *
 * The malicious-fixture under `opena2a-corpus/repo/malicious/kitchen-sink`
 * carries `fake-private.key` and `fake-cert.pem` in the project root.
 * Without this scanner those surfaces are invisible to `opena2a init`,
 * so the assessment scores artificially high (#116).
 *
 * Severity table (per audit decision 2026-04-29):
 *   .key  / .pem  / .p12 / .pfx — CRITICAL (private-key-bearing)
 *   .crt  / .cer                 — MEDIUM   (cert; usually public, but
 *                                            committing certs leaks chain
 *                                            metadata and may indicate
 *                                            sloppy key handling)
 *
 * `.pem` files can be public certs, but in source-tree context the
 * convention is private-key material, so we keep CRITICAL with a clear
 * verify command so the user can downgrade by inspection.
 *
 * A private key pasted into a source file has none of those extensions, and
 * the text pattern `pem-private-key` is kept out of the migrating scan, so
 * files with a source or config extension (EMBEDDED_KEY_EXTENSIONS) are also
 * read, when under 1 MB, for a private key header. The first header in a file
 * is one CRITICAL CRED-KEYFILE finding at its line. It is reported only: the
 * file is source, so it is never offered `git rm --cached`, a .gitignore rule
 * or a move out of the repository.
 */

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { probeEnv } from './child-env.js';
import type { CredentialMatch } from './credential-patterns.js';
import { SKIP_DIRS } from './credential-patterns.js';
import type { PathSkip } from './project-policy.js';
import { pathFrom, shellPath, shellWord } from './shell-word.js';

const KEY_FILE_SEVERITY: Record<string, 'critical' | 'medium'> = {
  '.key': 'critical',
  '.pem': 'critical',
  '.p12': 'critical',
  '.pfx': 'critical',
  '.crt': 'medium',
  '.cer': 'medium',
};

const TITLE_BY_EXT: Record<string, string> = {
  '.key': 'Private key file',
  '.pem': 'PEM key/cert file',
  '.p12': 'PKCS#12 keystore',
  '.pfx': 'PKCS#12 keystore',
  '.crt': 'X.509 certificate file',
  '.cer': 'X.509 certificate file',
};

/** Extensions of the files read for a private key header in their text. */
const EMBEDDED_KEY_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.py', '.json', '.yaml', '.yml']);

/** A file of this size or more is not read for a private key header. */
const EMBEDDED_KEY_MAX_BYTES = 1024 * 1024;

/**
 * The header line of a PEM private key (plain, RSA, EC, DSA, OPENSSH or
 * ENCRYPTED) or of a PGP private key block. The closing dashes are a
 * quantifier so that neither this file nor its build holds a header.
 */
const PRIVATE_KEY_HEADER = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-{5}|-----BEGIN PGP PRIVATE KEY BLOCK-{5}/;

const EMBEDDED_KEY_TITLE = 'Private key embedded in source';

/**
 * Is `filePath` one of the files read for an embedded private key? No key or
 * certificate extension is among them, so a CRED-KEYFILE finding on such a
 * file is always a key in its text, never the file as a whole.
 */
export function isEmbeddedKeySource(filePath: string): boolean {
  return EMBEDDED_KEY_EXTENSIONS.has(path.extname(filePath).toLowerCase());
}

/**
 * The 1-based line of the first private key header in `full`, or null when
 * it has none, is 1 MB or more, or cannot be read.
 */
function embeddedKeyLine(full: string): number | null {
  let lines: string[];
  try {
    if (fs.statSync(full).size >= EMBEDDED_KEY_MAX_BYTES) return null;
    lines = fs.readFileSync(full, 'utf-8').split('\n');
  } catch {
    return null;
  }
  const index = lines.findIndex(line => PRIVATE_KEY_HEADER.test(line));
  return index === -1 ? null : index + 1;
}

/** What the finding says for a key in the text of a source file, at `line`. */
function describeEmbeddedKey(line: number, tracked: boolean): { explanation: string; businessImpact: string } {
  return tracked
    ? {
      explanation: `Private key header on line ${line} of a source file tracked by git. Anyone with repository access has the key material, in every clone and in the history.`,
      businessImpact: 'Revoke or replace the key with the CA or service that issued it, take the key block out of the file and load the key from outside the repository (env var, vault, KMS). Treat the committed history as leaked.',
    }
    : {
      explanation: `Private key header on line ${line} of a source file in the working tree, not tracked by git. Anyone who can read the file has the key material, and a commit that adds the file includes it.`,
      businessImpact: 'Take the key block out of the file and load the key from outside the repository (env var, vault, KMS). If the file was ever committed or shared, revoke or replace the key with the CA or service that issued it.',
    };
}

/**
 * The key file of the encrypted credential store that `hackmyagent fix-all`
 * writes (its credvault plugin): a hex AES-256-GCM key beside the
 * `secrets.enc` it decrypts. hackmyagent writes no ignore rule for it.
 */
const VAULT_STORE_KEY = '.opena2a/credvault/store.key';

function isVaultStoreKey(relativePath: string): boolean {
  const posix = relativePath.split(path.sep).join('/');
  return posix === VAULT_STORE_KEY || posix.endsWith(`/${VAULT_STORE_KEY}`);
}

/**
 * What the finding says, from what was measured: the file type, whether git
 * tracks the file, and whether it is the vault store key. Severity is by file
 * type only.
 */
function describeKeyFile(
  severity: 'critical' | 'medium',
  tracked: boolean,
  vault: boolean,
): { explanation: string; businessImpact: string } {
  const where = tracked ? 'tracked by git' : 'in the working tree, not tracked by git';
  if (vault) {
    return tracked
      ? {
        explanation: `Store key of the credential vault that hackmyagent fix-all writes to .opena2a/credvault/, ${where}. It decrypts secrets.enc beside it, so anyone with repository access and that file can read the stored credentials.`,
        businessImpact: 'Revoke or replace the credentials the vault holds, remove the key from history, and ignore .opena2a/credvault/store.key so it is not committed again.',
      }
      : {
        explanation: `Store key of the credential vault that hackmyagent fix-all writes to .opena2a/credvault/, ${where}. It decrypts secrets.enc beside it, and hackmyagent writes no ignore rule for it, so a commit that adds the directory includes it.`,
        businessImpact: 'Ignore .opena2a/credvault/store.key so the key is never committed beside the store it decrypts.',
      };
  }
  if (severity === 'critical') {
    return tracked
      ? {
        explanation: `Cryptographic key file ${where}. Anyone with repository access has the key material, in every clone and in the history.`,
        businessImpact: 'Rotate the key, remove the file from history, and store keys outside the repository (env var, vault, KMS).',
      }
      : {
        explanation: `Cryptographic key file ${where}. Anyone who can read this directory has the key material, and a commit that adds the directory includes it unless an ignore rule excludes it.`,
        businessImpact: 'Keep the key out of every commit with an ignore rule, or store it outside the repository (env var, vault, KMS). If it was ever committed or shared, revoke or replace it with the CA or service that issued it.',
      };
  }
  return {
    explanation: tracked
      ? `X.509 certificate ${where}. Certs are usually public, but committing them often signals lax handling of the matching private key.`
      : `X.509 certificate ${where}. Certs are usually public, but a cert beside the source often signals lax handling of the matching private key.`,
    businessImpact: 'Audit cert handling and verify the matching private key is not stored alongside.',
  };
}

export function scanCryptoKeyFiles(targetDir: string, options: { skip?: PathSkip } = {}): CredentialMatch[] {
  const matches: CredentialMatch[] = [];
  const skip = options.skip;
  walk(targetDir, (full) => {
    // Asked only of a file this scan reports, so a file it never looks at
    // is not counted as left out.
    const reported = KEY_FILE_SEVERITY[path.extname(full).toLowerCase()] !== undefined
      || EMBEDDED_KEY_EXTENSIONS.has(path.extname(full).toLowerCase());
    if (reported && skip?.(full, false)) return;
    const ext = path.extname(full).toLowerCase();
    const severity = KEY_FILE_SEVERITY[ext];
    const relativePath = path.relative(targetDir, full);
    if (!severity) {
      if (!EMBEDDED_KEY_EXTENSIONS.has(ext)) return;
      const line = embeddedKeyLine(full);
      if (line === null) return;
      matches.push({
        value: path.basename(full),
        filePath: full,
        line,
        findingId: 'CRED-KEYFILE',
        envVar: '',
        severity: 'critical',
        title: EMBEDDED_KEY_TITLE,
        ...describeEmbeddedKey(line, isTracked(targetDir, relativePath)),
      });
      return;
    }
    const vault = severity === 'critical' && isVaultStoreKey(relativePath);
    matches.push({
      value: path.basename(full),
      filePath: full,
      line: 1,
      findingId: severity === 'critical' ? 'CRED-KEYFILE' : 'CRED-CERTFILE',
      envVar: '',
      severity,
      title: vault ? 'Vault store key' : (TITLE_BY_EXT[ext] ?? 'Key/cert file in source'),
      ...describeKeyFile(severity, isTracked(targetDir, relativePath), vault),
    });
  }, skip);
  return matches;
}

function walk(dir: string, callback: (filePath: string) => void, skip?: PathSkip): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      // Skip on SKIP_DIRS membership only — descend into dot directories
      // like `.ssh/`, `.secrets/`, `.config/`, `.aws/` where private keys
      // conventionally live. A blanket dot-prefix skip would hide those
      // exact files this scanner exists to surface.
      if (SKIP_DIRS.has(entry.name)) continue;
      if (skip?.(full, true)) continue;
      walk(full, callback, skip);
    } else if (entry.isFile()) {
      callback(full);
    }
  }
}

/**
 * One read-only command that prints every private key header in the given
 * files with its line number, each file a single-quoted shell word. `-o`
 * keeps it to the header: the rest of the line can be the key itself, as in
 * a JSON value. It is what a key embedded in a source file gets in place of
 * `git rm --cached`: the file is source and stays tracked, and no command
 * takes the key out of it.
 */
export function embeddedKeyCommand(files: string[]): string {
  return `grep -n -o -e '-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----' -- ${files.map(f => shellWord(f)).join(' ')}`;
}

/**
 * The per-file remediation for a key or certificate file: one `git rm
 * --cached` command and the sentence printed with it. Revoking the key is a
 * step at the CA or service that issued it, which no command here can take,
 * so it is stated in the note and never chained into the command; neither is
 * the `.gitignore` step, which the note names.
 *
 * A key embedded in a source file ({@link isEmbeddedKeySource}) gets neither
 * step: untracking or ignoring the file would drop source from the
 * repository. Its command only prints the header lines, and the note says so.
 */
export function keyFileRemediation(
  findingId: string,
  relativePath: string,
): { remediation: string; remediationNote: string } {
  if (findingId === 'CRED-KEYFILE' && isEmbeddedKeySource(relativePath)) {
    return {
      remediation: embeddedKeyCommand([relativePath]),
      remediationNote: 'No command takes the key out of the file, and no opena2a command rewrites it: revoke or replace the key with the CA or service that issued it, delete the key block and load the key from outside the repository. The command below changes nothing; it prints each private key header with its line number.',
    };
  }
  return {
    remediation: `git rm --cached ${shellWord(literalPathspec(relativePath))}`,
    remediationNote: findingId === 'CRED-KEYFILE'
      ? 'Run after the key is revoked or replaced with the CA or service that issued it, which no opena2a command can do: it stops git tracking the file; add its extension to .gitignore so it is not committed again.'
      : 'This stops git tracking the file and leaves it on disk; add its extension to .gitignore so it is not committed again.',
  };
}

/**
 * `relativePath` as a git pathspec that names exactly that file. A name
 * beginning with `:` would be read as pathspec magic (`:a.key` is `a.key`),
 * and one beginning with `-` as an option, so both get `./`.
 */
function literalPathspec(relativePath: string): string {
  return relativePath.startsWith(':') || relativePath.startsWith('-') ? `./${relativePath}` : relativePath;
}

/**
 * Is `relativePath` in the git index of `dir`? Decided by `git ls-files
 * --error-unmatch`, started without a shell. Not a repository, or not
 * tracked, both answer false.
 */
function isTracked(dir: string, relativePath: string): boolean {
  try {
    execFileSync('git', ['-C', dir, '-c', 'core.fsmonitor=false', 'ls-files', '--error-unmatch', '--', literalPathspec(relativePath)], {
      stdio: 'ignore',
      env: probeEnv(['GIT_']),
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Does git ignore `relativePath` in `dir`? Decided by `git check-ignore -q`
 * (exit 0 when ignored), started without a shell. A tracked file is never
 * reported ignored by it. Not a repository answers false.
 */
export function isIgnored(dir: string, relativePath: string): boolean {
  try {
    execFileSync('git', ['-C', dir, '-c', 'core.fsmonitor=false', 'check-ignore', '-q', '--', literalPathspec(relativePath)], {
      stdio: 'ignore',
      env: probeEnv(['GIT_']),
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * The top level of the git work tree that holds `dir`, as a real path, or
 * null when `dir` is not in one.
 */
function repositoryRoot(dir: string): string | null {
  try {
    const top = execFileSync('git', ['-C', dir, '-c', 'core.fsmonitor=false', 'rev-parse', '--show-toplevel'], {
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'ignore'],
      env: probeEnv(['GIT_']),
    }).trim();
    return top ? fs.realpathSync(top) : null;
  } catch {
    return null;
  }
}

/**
 * One `git rm --cached` command over every given path that git tracks in
 * `dir` (each relative to `dir`), each a single-quoted shell word, in
 * ascending order of relative path. Never truncated: a command that reads
 * complete and leaves files tracked is worse than a long one. Null when none
 * of them is tracked.
 *
 * The command runs from `cwd`, the directory the user pastes it in. Run
 * from the repository root it is `git rm --cached` over paths relative to
 * that root; from anywhere else it is `git -C <root> rm --cached` over the
 * same paths, `<root>` named from `cwd`. `paths` stays relative to `dir`.
 */
export function untrackCommand(
  dir: string,
  relativePaths: string[],
  cwd: string = process.cwd(),
): { command: string; paths: string[] } | null {
  const paths = Array.from(new Set(relativePaths)).sort().filter(p => isTracked(dir, p));
  if (paths.length === 0) return null;
  const root = repositoryRoot(dir);
  if (!root) {
    return { command: `git -C ${shellPath(dir, cwd)} rm --cached ${paths.map(p => shellWord(literalPathspec(p))).join(' ')}`, paths };
  }
  const realDir = fs.realpathSync(dir);
  const fromRoot = paths.map(p => path.relative(root, path.join(realDir, p)));
  const git = pathFrom(root, cwd) === '.' ? 'git' : `git -C ${shellPath(root, cwd)}`;
  return { command: `${git} rm --cached ${fromRoot.map(p => shellWord(literalPathspec(p))).join(' ')}`, paths };
}

/**
 * The .gitignore rule that matches `relativePath` and nothing else: anchored
 * with a leading `/` to the directory of the .gitignore, with the pattern
 * characters `\ * ? [` and trailing spaces escaped so a file name is never a
 * glob.
 */
function ignoreRule(relativePath: string): string {
  const rule = relativePath.split(path.sep).join('/').replace(/[\\*?[]/g, '\\$&');
  return `/${rule.replace(/ +$/, spaces => '\\ '.repeat(spaces.length))}`;
}

/**
 * One command that appends an anchored rule to `dir`/.gitignore for every
 * given path git does not track in `dir`, each a single-quoted shell word, in
 * ascending order of relative path; the files stay on disk. The empty first
 * line keeps the rules on their own lines when .gitignore does not end with a
 * newline. Files git already ignores get no rule, so running it twice never duplicates one. Null when git tracks or ignores all of them; those take {@link untrackCommand}.
 *
 * The command runs from `cwd`, the directory the user pastes it in. Run from
 * `dir` it appends to `.gitignore`; from anywhere else it names
 * `dir`/.gitignore from `cwd`, because the rules are anchored to `dir`: in
 * another directory's .gitignore they name a path in that directory, not the
 * file. `paths` stays relative to `dir`.
 */
export function ignoreCommand(
  dir: string,
  relativePaths: string[],
  cwd: string = process.cwd(),
): { command: string; paths: string[] } | null {
  const paths = Array.from(new Set(relativePaths)).sort().filter(p => !isTracked(dir, p) && !isIgnored(dir, p));
  if (paths.length === 0) return null;
  const gitignore = pathFrom(dir, cwd) === '.' ? '.gitignore' : shellPath(path.join(dir, '.gitignore'), cwd);
  return { command: `printf '%s\\n' '' ${paths.map(p => shellWord(ignoreRule(p))).join(' ')} >> ${gitignore}`, paths };
}

/**
 * One command that moves every given untracked file that git already ignores
 * out of the repository into `~/.opena2a/keys`, the step that changes the
 * outcome when an ignore rule already exists. `mv -n` never overwrites.
 * Null when none of them is untracked and ignored.
 */
export function moveOutCommand(
  dir: string,
  relativePaths: string[],
  cwd: string = process.cwd(),
): { command: string; paths: string[] } | null {
  const paths = Array.from(new Set(relativePaths)).sort().filter(p => !isTracked(dir, p) && isIgnored(dir, p));
  if (paths.length === 0) return null;
  const files = paths.map(p => shellPath(path.join(dir, p), cwd)).join(' ');
  return { command: `mkdir -p ~/.opena2a/keys && chmod 700 ~/.opena2a/keys && mv -n -- ${files} ~/.opena2a/keys/`, paths };
}
