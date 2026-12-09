/**
 * SECURITY.md is the page the README links as the security policy, so it is
 * what a person reads before reporting a vulnerability or checking what an
 * install of the CLI inherits. This suite fails when a statement on it that
 * the repository itself can decide stops being true:
 *
 * 1. Packages: every package the page names in a code span (`name`,
 *    `name@version`, `name: range`) is a workspace package under packages/ or
 *    an entry of the committed package-lock.json, and every bare word in a
 *    code span that is not a package is a field of the root package.json.
 * 2. The advisory chain: each `### <package> (<GHSA id>): ...` heading names
 *    the last package of the "reached transitively through `a` to `b` ..."
 *    chain; the first link is a production dependency of the workspace package
 *    (so `npm audit --omit=dev` sees it) and every later link is a dependency
 *    the lockfile records for the one before; the advisory link carries the
 *    heading's id; no source file under packages/ or scripts/ imports the
 *    package and no package.json declares it.
 * 3. Versions: the version "this CLI pins" is the exact dependency of the
 *    workspace package and the version the lockfile resolves; every "`x@v`
 *    declares `y: r`" is what the lockfile records for x@v, or, for a release
 *    the lockfile does not hold, a version the parent's declared range admits;
 *    "the patched range" starts at the fixed version the consumer-resolution
 *    audit script records for that advisory; the version "a fresh install
 *    resolves" is inside that range, is the root `overrides` pin and the
 *    lockfile's version; the "`npm ls` ... shows `v` or later" minimum is that
 *    same version, and the version said to be still affected is below it.
 * 4. Paths: every path in a code span exists; the consumer-resolution audit is
 *    the script the root `audit:consumer` runs and it records the heading's
 *    advisory; the dates in the section are real dates, none after the
 *    section's "Last checked" date.
 * 5. Change control: everything under `.github/` is the CODEOWNERS rule and
 *    the only one; a workflow under .github/workflows/ judges a pull request
 *    that touches `.github/` by an approval on its current head commit and
 *    posts that verdict as a check run, and lets every other pull request
 *    through.
 * 6. Links and commands: every relative link and heading anchor resolves
 *    (external URLs are not fetched), and the page shows no `opena2a`
 *    invocation: it has none today, so a command added later fails here until
 *    this suite checks it against the built CLI as
 *    __tests__/repo/status-md-claims.test.ts does.
 *
 * Every expected value is read from the repository (package.json files,
 * package-lock.json, scripts/, .github/); none is written here. Statements the
 * repository cannot decide are not checked: the reporting contact and the
 * acknowledgement time, the scope of the policy, the advisory's title, severity
 * and CVSS score, what `onnxruntime-node@1.29.0` declares (the lockfile holds
 * another release), the range GHSA-vwc7-r8mq-g2x9 covers, what the published
 * closure's audit finds today, and that branch protection requires the check.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

/** packages/cli/__tests__/repo/ -> four levels up is the repository root. */
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..', '..');
const PAGE_REL = 'SECURITY.md';
const ADVISORIES_SECTION = 'Known advisories';
const CHANGE_CONTROL_SECTION = 'Change control';

// ---------------------------------------------------------------------------
// Repository files
// ---------------------------------------------------------------------------

function field(value: unknown, key: string): unknown {
  if (typeof value !== 'object' || value === null) return undefined;
  return Reflect.get(value, key);
}

function stringField(value: unknown, key: string): string | undefined {
  const f = field(value, key);
  return typeof f === 'string' ? f : undefined;
}

function stringMap(value: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (typeof value !== 'object' || value === null) return out;
  for (const [k, v] of Object.entries(value)) if (typeof v === 'string') out[k] = v;
  return out;
}

function readText(rel: string): string {
  return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
}

function readJsonFile(rel: string): unknown {
  const text = readText(rel);
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error(`${rel} is not valid JSON: ${String(err)}`);
  }
}

interface WorkspacePackage {
  dir: string;
  name: string;
  dependencies: Record<string, string>;
  devDependencies: Record<string, string>;
}

function readWorkspacePackages(): WorkspacePackage[] {
  const packages: WorkspacePackage[] = [];
  for (const dir of fs.readdirSync(path.join(REPO_ROOT, 'packages')).sort()) {
    const rel = path.posix.join('packages', dir, 'package.json');
    if (!fs.existsSync(path.join(REPO_ROOT, rel))) continue;
    const json = readJsonFile(rel);
    const name = stringField(json, 'name');
    if (name === undefined) throw new Error(`${rel} has no string name`);
    packages.push({
      dir,
      name,
      dependencies: stringMap(field(json, 'dependencies')),
      devDependencies: stringMap(field(json, 'devDependencies')),
    });
  }
  if (packages.length === 0) throw new Error('no package.json under packages/');
  return packages;
}

interface LockEntry {
  key: string;
  version: string | undefined;
  dependencies: Record<string, string>;
}

/** package-lock.json's `packages` map (lockfile v2/v3), keyed by install path. */
function readLock(): Map<string, LockEntry> {
  const lock = readJsonFile('package-lock.json');
  const pkgs = field(lock, 'packages');
  if (typeof pkgs !== 'object' || pkgs === null) throw new Error('package-lock.json has no packages map');
  const out = new Map<string, LockEntry>();
  for (const [key, entry] of Object.entries(pkgs)) {
    out.set(key, {
      key,
      version: stringField(entry, 'version'),
      dependencies: { ...stringMap(field(entry, 'optionalDependencies')), ...stringMap(field(entry, 'dependencies')) },
    });
  }
  return out;
}

/** Where node would resolve `dep` from the install path `fromKey`: nearest node_modules upwards. */
function resolveInLock(lock: Map<string, LockEntry>, fromKey: string, dep: string): LockEntry | undefined {
  let base = fromKey;
  for (;;) {
    const hit = lock.get(base === '' ? `node_modules/${dep}` : `${base}/node_modules/${dep}`);
    if (hit !== undefined) return hit;
    if (base === '') return undefined;
    const cut = base.lastIndexOf('/node_modules/');
    base = cut === -1 ? '' : base.slice(0, cut);
  }
}

function lockHasPackage(lock: Map<string, LockEntry>, name: string): boolean {
  for (const key of lock.keys()) if (key === `node_modules/${name}` || key.endsWith(`/node_modules/${name}`)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Versions: only the forms the page uses (x.y.z and ^x.y.z)
// ---------------------------------------------------------------------------

function parseVersion(v: string): [number, number, number] | undefined {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(v.trim());
  return m === null ? undefined : [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareVersions(a: string, b: string): number {
  const x = parseVersion(a);
  const y = parseVersion(b);
  if (x === undefined || y === undefined) throw new Error(`cannot compare ${a} with ${b}: not x.y.z`);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}

/** npm's caret: >= the base, below the next bump of its left-most non-zero part. */
function caretAdmits(range: string, version: string): boolean {
  const m = /^\^(\d+\.\d+\.\d+)$/.exec(range.trim());
  if (m === null) throw new Error(`${range} is not a ^x.y.z range`);
  const base = parseVersion(m[1]);
  const v = parseVersion(version);
  if (base === undefined || v === undefined) throw new Error(`${version} is not x.y.z`);
  if (compareVersions(version, m[1]) < 0) return false;
  if (base[0] > 0) return v[0] === base[0];
  if (base[1] > 0) return v[0] === 0 && v[1] === base[1];
  return v[0] === 0 && v[1] === 0 && v[2] === base[2];
}

function caretFloor(range: string): string {
  const m = /^\^(\d+\.\d+\.\d+)$/.exec(range.trim());
  if (m === null) throw new Error(`${range} is not a ^x.y.z range`);
  return m[1];
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

interface MdLine {
  line: number;
  text: string;
  /** Inside a fenced block (the fence lines themselves included). */
  fenced: boolean;
  /** The `##` heading the line sits under, '' before the first. */
  section: string;
}

/** Lines with CommonMark fence tracking: a fence closes only on N or more of its own character. */
function mdLines(markdown: string): MdLine[] {
  const out: MdLine[] = [];
  let fence: { char: string; length: number } | undefined;
  let section = '';
  markdown.split('\n').forEach((text, index) => {
    const line = index + 1;
    if (fence === undefined) {
      const open = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(text);
      if (open !== null && !(open[1][0] === '`' && open[2].includes('`'))) {
        fence = { char: open[1][0], length: open[1].length };
        out.push({ line, text, fenced: true, section });
        return;
      }
      const heading = /^ {0,3}##\s+(.*?)\s*#*\s*$/.exec(text);
      if (heading !== null) section = heading[1];
      out.push({ line, text, fenced: false, section });
      return;
    }
    const close = /^ {0,3}(`{3,}|~{3,})\s*$/.exec(text);
    if (close !== null && close[1][0] === fence.char && close[1].length >= fence.length) fence = undefined;
    out.push({ line, text, fenced: true, section });
  });
  return out;
}

/** The text under a `##` heading, lines joined by single spaces so a sentence can wrap. */
function sectionText(markdown: string, heading: string): string {
  const lines = mdLines(markdown).filter((l) => l.section === heading && !/^ {0,3}##\s/.test(l.text));
  if (lines.length === 0) throw new Error(`${PAGE_REL} has no "## ${heading}" section`);
  return lines.map((l) => l.text.trim()).join(' ');
}

interface Advisory {
  pkg: string;
  id: string;
  /** The subsection's text, lines joined by single spaces. */
  body: string;
}

function advisories(markdown: string): Advisory[] {
  const out: Advisory[] = [];
  let current: Advisory | undefined;
  for (const l of mdLines(markdown)) {
    if (l.section !== ADVISORIES_SECTION || l.fenced) {
      current = undefined;
      continue;
    }
    const h = /^ {0,3}###\s+(\S+)\s+\((GHSA(?:-[0-9a-z]{4}){3})\)/.exec(l.text);
    if (h !== null) {
      current = { pkg: h[1], id: h[2], body: '' };
      out.push(current);
      continue;
    }
    if (/^ {0,3}#{1,3}\s/.test(l.text)) current = undefined;
    else if (current !== undefined) current.body += ` ${l.text.trim()}`;
  }
  return out;
}

function codeSpans(markdown: string): Array<{ line: number; span: string }> {
  const out: Array<{ line: number; span: string }> = [];
  for (const l of mdLines(markdown)) {
    if (l.fenced) continue;
    for (const m of l.text.matchAll(/(`+)([^`]+?)\1/g)) out.push({ line: l.line, span: m[2].trim() });
  }
  return out;
}

function withoutCodeSpans(text: string): string {
  return text.replace(/(`+)[^`]*?\1/g, '');
}

/** GitHub's heading slug: lowercased, punctuation dropped, spaces to hyphens. */
function slug(heading: string): string {
  return heading
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/[`*]/g, '')
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

function anchorsOf(markdown: string): Set<string> {
  const anchors = new Set<string>();
  const seen = new Map<string, number>();
  for (const l of mdLines(markdown)) {
    if (l.fenced) continue;
    const heading = /^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$/.exec(l.text);
    if (heading !== null) {
      const base = slug(heading[1]);
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      anchors.add(n === 0 ? base : `${base}-${n}`);
    }
    for (const id of l.text.matchAll(/<a\s+[^>]*(?:name|id)=["']([^"']+)["']/gi)) anchors.add(id[1]);
  }
  return anchors;
}

function extractLinks(markdown: string): Array<{ line: number; target: string }> {
  const links: Array<{ line: number; target: string }> = [];
  for (const l of mdLines(markdown)) {
    if (l.fenced) continue;
    const prose = withoutCodeSpans(l.text);
    for (const m of prose.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)) links.push({ line: l.line, target: m[1] });
    for (const m of prose.matchAll(/<([a-z][a-z0-9+.-]*:[^>\s]+)>/gi)) links.push({ line: l.line, target: m[1] });
    const def = /^ {0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$/.exec(prose);
    if (def !== null) links.push({ line: l.line, target: def[1] });
  }
  return links;
}

function hasScheme(target: string): boolean {
  return /^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//');
}

function linkProblems(fileRel: string, markdown: string): string[] {
  const problems: string[] = [];
  const fileAbs = path.join(REPO_ROOT, fileRel);
  for (const { line, target } of extractLinks(markdown)) {
    if (hasScheme(target)) continue;
    const hash = target.indexOf('#');
    let filePart: string;
    let anchor: string;
    try {
      filePart = decodeURIComponent(hash === -1 ? target : target.slice(0, hash));
      anchor = hash === -1 ? '' : decodeURIComponent(target.slice(hash + 1));
    } catch {
      problems.push(`line ${line}: ${target} is not valid percent-encoding`);
      continue;
    }
    const resolved =
      filePart === '' ? fileAbs : filePart.startsWith('/') ? path.join(REPO_ROOT, filePart) : path.resolve(path.dirname(fileAbs), filePart);
    const rel = path.relative(REPO_ROOT, resolved);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      problems.push(`line ${line}: ${target} points outside the repository`);
      continue;
    }
    if (filePart === '') {
      if (anchor !== '' && !anchorsOf(markdown).has(anchor.toLowerCase())) {
        problems.push(`line ${line}: ${target} has no heading #${anchor} in this page`);
      }
      continue;
    }
    if (!fs.existsSync(resolved)) {
      problems.push(`line ${line}: ${target} resolves to ${rel}, which does not exist`);
      continue;
    }
    if (anchor === '') continue;
    if (!resolved.endsWith('.md') || fs.statSync(resolved).isDirectory()) {
      problems.push(`line ${line}: ${target} carries an anchor into a file that is not markdown`);
      continue;
    }
    const anchors = anchorsOf(fs.readFileSync(resolved, 'utf-8'));
    if (!anchors.has(anchor.toLowerCase()) && !anchors.has(anchor)) {
      problems.push(`line ${line}: ${target} has no heading #${anchor} in ${rel}`);
    }
  }
  return problems;
}

/** An `opena2a` / `npx opena2a-cli` invocation anywhere on the page, prose or fence. */
function opena2aInvocations(markdown: string): Array<{ line: number; text: string }> {
  const out: Array<{ line: number; text: string }> = [];
  const invocation = /(?:^|[\s`$])(?:npx\s+(?:(?:-y|--yes)\s+)?opena2a-cli(?:@\S+)?|opena2a)\s+[a-z-]/;
  for (const l of mdLines(markdown)) {
    const candidates = l.fenced ? [l.text] : codeSpans(l.text).map((c) => c.span);
    for (const c of candidates) if (invocation.test(` ${c}`)) out.push({ line: l.line, text: c });
  }
  return out;
}

// ---------------------------------------------------------------------------
// 1 and 4. Code spans: packages, paths, fields
// ---------------------------------------------------------------------------

const PACKAGE_NAME = /^(@[a-z0-9][\w.-]*\/[a-z0-9][\w.-]*|[a-z0-9][\w.-]*)$/;

function spanProblems(markdown: string, packages: WorkspacePackage[], lock: Map<string, LockEntry>, rootJson: unknown): string[] {
  const problems: string[] = [];
  const known = (name: string): boolean => packages.some((p) => p.name === name) || lockHasPackage(lock, name);
  for (const { line, span } of codeSpans(markdown)) {
    if (parseVersion(span) !== undefined) continue; // a bare version: judged by the claim it belongs to
    if (/^(npm|npx|opena2a)\s/.test(span)) continue; // a command: judged by the command checks
    if (span.includes('/') && !span.startsWith('@')) {
      if (!fs.existsSync(path.join(REPO_ROOT, span))) problems.push(`line ${line}: \`${span}\` is not a path in the repository`);
      continue;
    }
    const withVersion = /^(@?[^@\s:]+)@(\S+)$/.exec(span);
    const withRange = /^(@?[^@\s:]+):\s+(\S+)$/.exec(span);
    const name = withVersion?.[1] ?? withRange?.[1] ?? span;
    if (!PACKAGE_NAME.test(name)) {
      problems.push(`line ${line}: \`${span}\` is neither a package, a version, a path nor a command this suite knows how to judge`);
      continue;
    }
    if (known(name)) continue;
    if (withVersion === null && withRange === null && field(rootJson, name) !== undefined) continue;
    problems.push(`line ${line}: \`${span}\` names ${name}, which is no package under packages/, no package-lock.json entry and no root package.json field`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// 2 and 3. The advisory: chain, pins, declared ranges, resolved version
// ---------------------------------------------------------------------------

interface RepoFacts {
  packages: WorkspacePackage[];
  lock: Map<string, LockEntry>;
  overrides: Record<string, string>;
  /** `<package> <fixed> <GHSA id>` triples the consumer-resolution audit script records. */
  auditFixed: Array<{ pkg: string; fixed: string; id: string }>;
}

function claim(body: string, re: RegExp, what: string, problems: string[]): RegExpExecArray | undefined {
  const m = re.exec(body);
  if (m === null) problems.push(`the advisory no longer says ${what}; reword this suite with the page`);
  return m ?? undefined;
}

function sourceImports(pkg: string): string[] {
  const hits: string[] = [];
  const quoted = pkg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(?:from\\s+|require\\s*\\(\\s*|import\\s*\\(\\s*)['"]${quoted}(?:/[^'"]*)?['"]`);
  const walk = (rel: string): void => {
    for (const entry of fs.readdirSync(path.join(REPO_ROOT, rel), { withFileTypes: true })) {
      const child = path.posix.join(rel, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== 'node_modules' && entry.name !== 'dist') walk(child);
      } else if (/\.(?:[cm]?[jt]s|tsx|jsx)$/.test(entry.name) && re.test(fs.readFileSync(path.join(REPO_ROOT, child), 'utf-8'))) {
        hits.push(child);
      }
    }
  };
  for (const dir of fs.readdirSync(path.join(REPO_ROOT, 'packages')).sort()) {
    const src = path.posix.join('packages', dir, 'src');
    if (fs.existsSync(path.join(REPO_ROOT, src))) walk(src);
  }
  walk('scripts');
  return hits;
}

/**
 * `installed` is the package the section says it is about ("what you inherit
 * by installing `x`"), when the caller has read one.
 */
function advisoryProblems(a: Advisory, repo: RepoFacts, installed?: string): string[] {
  const problems: string[] = [];
  const body = a.body;
  const lock = repo.lock;

  // The advisory link carries the heading's id.
  const link = claim(body, /Advisory:\s*<https:\/\/github\.com\/advisories\/(GHSA(?:-[0-9a-z]{4}){3})>/, 'Advisory: <https://github.com/advisories/...>', problems);
  if (link !== undefined && link[1] !== a.id) problems.push(`the advisory link names ${link[1]}, the heading ${a.id}`);

  // The chain: workspace package -> production dependency -> ... -> the heading's package.
  const chainText = claim(body, /reached transitively through ((?:`[^`]+` to )+`[^`]+`)/, 'which chain reaches the package', problems);
  const chain = chainText === undefined ? [] : [...chainText[1].matchAll(/`([^`]+)`/g)].map((m) => m[1]);
  const ws = repo.packages.find((p) => p.name === chain[0]);
  if (chainText !== undefined) {
    if (chain[chain.length - 1] !== a.pkg) problems.push(`the chain ends at ${chain[chain.length - 1]}, the heading names ${a.pkg}`);
    if (ws === undefined) problems.push(`the chain starts at ${chain[0]}, which is no package under packages/`);
  }
  if (installed !== undefined && installed !== chain[0]) problems.push(`the section is about installing ${installed}, the chain starts at ${chain[0]}`);
  if (ws !== undefined) {
    let fromKey = `packages/${ws.dir}`;
    let declaredDeps = ws.dependencies;
    for (let i = 1; i < chain.length; i++) {
      const parent = chain[i - 1];
      const dep = chain[i];
      if (declaredDeps[dep] === undefined) {
        const devOnly = i === 1 && ws.devDependencies[dep] !== undefined;
        problems.push(`${parent} does not declare ${dep} as a ${i === 1 ? 'production ' : ''}dependency${devOnly ? ' (only as a devDependency, which npm audit --omit=dev skips)' : ''}`);
        break;
      }
      const entry = resolveInLock(lock, fromKey, dep);
      if (entry === undefined) {
        problems.push(`package-lock.json resolves no ${dep} for ${parent}`);
        break;
      }
      fromKey = entry.key;
      declaredDeps = entry.dependencies;
    }
  }

  // No code calls it, and no package.json depends on it directly.
  const noCode = claim(body, /no code in this repository calls `([^`]+)`/, 'that no code in this repository calls the package', problems);
  if (noCode !== undefined) {
    if (noCode[1] !== a.pkg) problems.push(`"no code calls" names ${noCode[1]}, the heading ${a.pkg}`);
    for (const file of sourceImports(noCode[1])) problems.push(`${file} imports ${noCode[1]}`);
    for (const p of repo.packages) {
      if (p.dependencies[noCode[1]] !== undefined || p.devDependencies[noCode[1]] !== undefined) problems.push(`packages/${p.dir}/package.json declares ${noCode[1]}`);
    }
  }

  // "`x@v`, which this CLI pins": the exact dependency, and the lockfile's version.
  const pin = claim(body, /`([^`@]+)@([^`]+)`, which this CLI pins/, 'which version this CLI pins', problems);
  if (pin !== undefined && ws !== undefined) {
    const [, name, version] = pin;
    if (ws.dependencies[name] !== version) problems.push(`the page says ${ws.name} pins ${name}@${version}; packages/${ws.dir}/package.json declares ${name}: ${ws.dependencies[name] ?? '(nothing)'}`);
    const entry = resolveInLock(lock, `packages/${ws.dir}`, name);
    if (entry?.version !== version) problems.push(`the page says ${name}@${version}; package-lock.json resolves ${entry?.version ?? 'nothing'}`);
  }

  // "`x@v` ... declares `y: r`": the lockfile's record, or a release the parent's range admits.
  const declares = [...body.matchAll(/`([^`@\s]+)@([^`]+)`(?:, which this CLI pins,)? declares `([^`:\s]+): ([^`]+)`/g)];
  if (declares.length === 0) problems.push('the advisory no longer says what a release declares; reword this suite with the page');
  let checkedAgainstLock = 0;
  for (const [, name, version, dep, range] of declares) {
    const entry = resolveInLock(lock, '', name);
    if (entry?.version === version) {
      checkedAgainstLock++;
      if (entry.dependencies[dep] !== range) problems.push(`the page says ${name}@${version} declares ${dep}: ${range}; package-lock.json records ${dep}: ${entry.dependencies[dep] ?? '(nothing)'}`);
      continue;
    }
    const at = chain.indexOf(name);
    const parent = at > 0 ? chain[at - 1] : undefined;
    const parentRange = parent === undefined ? undefined : resolveInLock(lock, '', parent)?.dependencies[name];
    if (parentRange === undefined) {
      problems.push(`${name}@${version} is not in package-lock.json and no package of the chain declares a range for it`);
    } else if (!caretAdmits(parentRange, version)) {
      problems.push(`${name}@${version} is outside ${parent}'s declared ${name}: ${parentRange}, so no install reaches it`);
    }
  }
  if (declares.length > 0 && checkedAgainstLock === 0) problems.push('no "declares" statement could be checked against package-lock.json');

  // "the patched range": starts at the fix the consumer-resolution audit records.
  const patched = claim(body, /declares `([^`:\s]+): ([^`]+)`, the patched range/, 'which range is the patched one', problems);
  const audit = repo.auditFixed.find((f) => f.id === a.id);
  if (audit === undefined) problems.push(`scripts/audit-consumer-resolution.mjs records no fixed version for ${a.id}`);
  if (patched !== undefined) {
    if (patched[1] !== a.pkg) problems.push(`the patched range is given for ${patched[1]}, the heading names ${a.pkg}`);
    if (audit !== undefined && (audit.pkg !== a.pkg || caretFloor(patched[2]) !== audit.fixed)) {
      problems.push(`the patched range ${patched[2]} does not start at ${audit.pkg} ${audit.fixed}, the fix the audit script records for ${a.id}`);
    }
  }

  // "a fresh install resolves `x@v`": inside the patched range, the overrides pin and the lockfile's version.
  const resolves = claim(body, /a fresh install resolves `([^`@]+)@([^`]+)`/, 'what a fresh install resolves', problems);
  const pinned = repo.overrides[a.pkg];
  if (pinned === undefined) problems.push(`the root package.json overrides no ${a.pkg}`);
  const locked = resolveInLock(lock, '', a.pkg)?.version;
  if (resolves !== undefined) {
    const [, name, version] = resolves;
    if (name !== a.pkg) problems.push(`a fresh install is said to resolve ${name}, the heading names ${a.pkg}`);
    if (patched !== undefined && !caretAdmits(patched[2], version)) problems.push(`${name}@${version} is outside the patched range ${patched[2]}`);
    if (version !== pinned) problems.push(`a fresh install is said to resolve ${name}@${version}; the root overrides pin ${pinned ?? 'nothing'}`);
    if (version !== locked) problems.push(`a fresh install is said to resolve ${name}@${version}; package-lock.json resolves ${locked ?? 'nothing'}`);
  }
  const overridesClaim = claim(body, /`([^`]+)` is also the version this repository's root `overrides` pins/, 'which version the root overrides pin', problems);
  if (overridesClaim !== undefined && overridesClaim[1] !== pinned) problems.push(`the page says the root overrides pin ${overridesClaim[1]}; package.json pins ${pinned ?? 'nothing'}`);

  // Verify: "`npm ls x` ... shows `v` or later", and the version said to be still affected is below v.
  const verify = claim(body, /`npm ls ([^`\s]+)`[^`]*shows `([^`]+)` or later/, 'what `npm ls` shows', problems);
  if (verify !== undefined) {
    const [, name, minimum] = verify;
    if (name !== a.pkg) problems.push(`Verify lists ${name}, the heading names ${a.pkg}`);
    if (minimum !== pinned) problems.push(`Verify accepts ${minimum} or later; the root overrides pin ${pinned ?? 'nothing'}`);
    if (resolves !== undefined && minimum !== resolves[2]) problems.push(`Verify accepts ${minimum} or later; the page says a fresh install resolves ${resolves[2]}`);
    for (const m of body.matchAll(/`([^`]+)`\s+itself is affected/g)) {
      if (parseVersion(m[1]) === undefined || compareVersions(m[1], minimum) >= 0) problems.push(`${m[1]} is said to be affected, yet Verify accepts ${minimum} or later`);
    }
    if (audit !== undefined && compareVersions(minimum, audit.fixed) < 0) problems.push(`Verify accepts ${minimum}, below the fix ${audit.fixed} for ${a.id}`);
  }

  // The consumer-resolution audit is a script of this repository that records the advisory.
  if (/consumer-resolution audit/.test(body) && audit === undefined) problems.push('the consumer-resolution audit the page cites does not record this advisory');
  return problems;
}

function readAuditFixed(): RepoFacts['auditFixed'] {
  const json = readJsonFile('package.json');
  const script = stringField(field(json, 'scripts'), 'audit:consumer');
  const m = script === undefined ? null : /\bnode\s+(\S+\.mjs)\b/.exec(script);
  if (m === null) throw new Error('the root package.json has no `audit:consumer` script that runs a node .mjs file');
  const rel = m[1];
  if (!fs.existsSync(path.join(REPO_ROOT, rel))) throw new Error(`audit:consumer runs ${rel}, which does not exist`);
  const out: RepoFacts['auditFixed'] = [];
  for (const f of readText(rel).matchAll(/^\s*\*\s+(\S+)\s+<(\d+\.\d+\.\d+)\s+(GHSA(?:-[0-9a-z]{4}){3})\s*$/gm)) out.push({ pkg: f[1], fixed: f[2], id: f[3] });
  return out;
}

const ISO_DATE = /\b(\d{4})-(\d{2})-(\d{2})\b/g;

function dateProblems(section: string): string[] {
  const problems: string[] = [];
  const checked = /Last checked (\d{4}-\d{2}-\d{2})/.exec(section);
  if (checked === null) return ['the section no longer says when it was last checked; reword this suite with the page'];
  for (const m of withoutUrlsAndCode(section).matchAll(ISO_DATE)) {
    const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
    if (d.getUTCFullYear() !== Number(m[1]) || d.getUTCMonth() !== Number(m[2]) - 1 || d.getUTCDate() !== Number(m[3])) {
      problems.push(`${m[0]} is not a calendar date`);
    } else if (m[0] > checked[1]) {
      problems.push(`${m[0]} is after the section's "Last checked ${checked[1]}"`);
    }
  }
  return problems;
}

function withoutUrlsAndCode(text: string): string {
  return withoutCodeSpans(text).replace(/<[a-z][a-z0-9+.-]*:[^>]*>/gi, '').replace(/\b[a-z][a-z0-9+.-]*:\/\/\S+/gi, '');
}

// ---------------------------------------------------------------------------
// 5. Change control
// ---------------------------------------------------------------------------

function changeControlProblems(section: string): string[] {
  const problems: string[] = [];
  const scope = /everything under\s+`([^`]+)`/.exec(section);
  if (scope === null) return ['the change-control section no longer says what it covers; reword this suite with the page'];
  const dir = scope[1];
  if (!fs.existsSync(path.join(REPO_ROOT, dir)) || !fs.statSync(path.join(REPO_ROOT, dir)).isDirectory()) problems.push(`${dir} is not a directory of the repository`);

  // CODEOWNERS: the scope is the one rule, so ordinary pull requests need no approval.
  const owners = path.posix.join(dir, 'CODEOWNERS');
  if (!fs.existsSync(path.join(REPO_ROOT, owners))) {
    problems.push(`${owners} does not exist`);
  } else {
    const rules = readText(owners)
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l !== '' && !l.startsWith('#'))
      .map((l) => l.split(/\s+/)[0]);
    if (rules.length === 0) problems.push(`${owners} has no rule`);
    for (const r of rules) if (r.replace(/^\//, '') !== dir) problems.push(`${owners} also requires an owner for ${r}, so not only ${dir} needs an approval`);
  }

  if (!/current head commit/.test(section)) problems.push('the change-control section no longer says the approval is on the current head commit');
  if (!/status check/.test(section)) problems.push('the change-control section no longer says a status check enforces it');

  // A workflow that judges exactly that: approval on the head commit, posted as a check run.
  const wfDir = path.posix.join(dir, 'workflows');
  const gates = fs.existsSync(path.join(REPO_ROOT, wfDir))
    ? fs
        .readdirSync(path.join(REPO_ROOT, wfDir))
        .filter((f) => /\.ya?ml$/.test(f))
        .map((f) => ({ rel: path.posix.join(wfDir, f), text: readText(path.posix.join(wfDir, f)) }))
        .filter(({ text }) => /^\s*pull_request_review:/m.test(text) && /current head\s+(?:#\s*)?commit/.test(text) && /^\s*checks:\s*write\b/m.test(text))
    : [];
  if (gates.length === 0) problems.push(`no workflow under ${wfDir} judges a review on the current head commit and posts a check run`);
  for (const g of gates) {
    if (!g.text.includes(`file under ${dir}`)) problems.push(`${g.rel} does not scope its gate to files under ${dir}`);
    if (!/touch nothing under \S+ pass immediately/.test(g.text)) problems.push(`${g.rel} no longer passes pull requests that touch nothing under ${dir}`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// The suite
// ---------------------------------------------------------------------------

describe(`${PAGE_REL}: every statement the repository can decide is true`, () => {
  let page = '';
  let repo: RepoFacts;
  let rootJson: unknown;

  beforeAll(() => {
    page = readText(PAGE_REL);
    rootJson = readJsonFile('package.json');
    repo = {
      packages: readWorkspacePackages(),
      lock: readLock(),
      overrides: stringMap(field(rootJson, 'overrides')),
      auditFixed: readAuditFixed(),
    };
  });

  /** The package the advisories section says it is about: "by installing `x`". */
  function installed(): string {
    const m = /by installing `([^`]+)`/.exec(sectionText(page, ADVISORIES_SECTION));
    if (m === null) throw new Error(`${PAGE_REL} no longer says which install the advisories cover; reword this suite with the page`);
    return m[1];
  }

  it('is the security policy the README links', () => {
    const readme = readText('README.md');
    expect(readme).toMatch(/\]\((?:\.\/)?SECURITY\.md\)/);
  });

  it('names no package, path or field the repository does not hold', () => {
    const problems = spanProblems(page, repo.packages, repo.lock, rootJson);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('states each known advisory as the workspace, the lockfile, the overrides and the audit script hold it', () => {
    const list = advisories(page);
    expect(list.length, `${PAGE_REL} has no "### <package> (<GHSA id>)" advisory under ## ${ADVISORIES_SECTION}`).toBeGreaterThan(0);
    const pkg = installed();
    const problems = list.flatMap((a) => advisoryProblems(a, repo, pkg).map((p) => `${a.pkg} (${a.id}): ${p}`));
    expect(repo.packages.some((p) => p.name === pkg), `${pkg} is no package under packages/`).toBe(true);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('gives real dates in the advisories section, none after its "Last checked" date', () => {
    const problems = dateProblems(sectionText(page, ADVISORIES_SECTION));
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('describes the change control the repository runs', () => {
    const problems = changeControlProblems(sectionText(page, CHANGE_CONTROL_SECTION));
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('has no relative link or anchor that resolves to nothing', () => {
    const problems = linkProblems(PAGE_REL, page);
    expect(problems, `${PAGE_REL}:\n${problems.join('\n')}`).toEqual([]);
  });

  it('shows no opena2a command this suite does not check against the CLI', () => {
    expect(opena2aInvocations(page)).toEqual([]);
  });

  describe('the checkers themselves, on synthetic input', () => {
    it('reads npm caret ranges the way npm does for x.y.z', () => {
      expect(caretAdmits('^0.6.0', '0.6.1')).toBe(true);
      expect(caretAdmits('^0.6.0', '0.7.0')).toBe(false);
      expect(caretAdmits('^0.6.1', '0.6.0')).toBe(false);
      expect(caretAdmits('^1.27.0', '1.29.0')).toBe(true);
      expect(caretAdmits('^1.27.0', '2.0.0')).toBe(false);
      expect(caretAdmits('^0.0.3', '0.0.4')).toBe(false);
      expect(caretFloor('^0.6.0')).toBe('0.6.0');
    });

    it('refuses an unknown package, a missing path and an unknown word, and accepts the real ones', () => {
      const cli = repo.packages.find((p) => p.dir === 'cli');
      if (cli === undefined) throw new Error('no packages/cli');
      const good = `\`${cli.name}\`, \`${cli.name}@1.2.3\`, \`${cli.name}: ^1.0.0\`, \`overrides\`, \`packages/cli/\`, \`1.2.3\`, \`npm ls x\``;
      expect(spanProblems(good, repo.packages, repo.lock, rootJson)).toEqual([]);
      const bad = '`no-such-package-xyz`, `no-such-package-xyz@1.0.0`, `packages/no-such-dir-xyz/`, `Not A Package`';
      const problems = spanProblems(bad, repo.packages, repo.lock, rootJson);
      expect(problems).toHaveLength(4);
      expect(problems[0]).toContain('no-such-package-xyz');
      expect(problems[2]).toContain('no-such-dir-xyz');
      expect(problems[3]).toContain('neither a package');
    });

    it('refuses a wrong resolved version, a wrong pin and an affected version at or above the minimum', () => {
      const [real] = advisories(page);
      if (real === undefined) throw new Error('no advisory to mutate');
      const pinned = repo.overrides[real.pkg];
      if (pinned === undefined) throw new Error(`no override for ${real.pkg}`);
      const mutate = (from: RegExp, to: string): string[] => {
        const body = real.body.replace(from, to);
        expect(body, `${from} did not match the page`).not.toBe(real.body);
        return advisoryProblems({ ...real, body }, repo);
      };
      expect(advisoryProblems(real, repo)).toEqual([]);
      expect(mutate(/(a fresh install resolves `[^`@]+@)[^`]+/, '$19.9.9').join('\n')).toContain('overrides pin');
      expect(mutate(/(`[^`@]+@)[^`]+(`, which this CLI pins)/, '$19.9.9$2').join('\n')).toContain('declares');
      expect(mutate(/`[^`]+`(\s+itself is affected)/, `\`${pinned}\`$1`).join('\n')).toContain('is said to be affected');
      expect(mutate(/(shows `)[^`]+(` or later)/, '$19.9.9$2').join('\n')).toContain('Verify accepts 9.9.9');
      expect(mutate(/reached transitively through `[^`]+`/, 'reached transitively through `no-such-package-xyz`').join('\n')).toContain('no package under packages/');
    });

    it('refuses a date after "Last checked" and a date that is not on the calendar', () => {
      const problems = dateProblems('Last checked 2026-01-10. Measured 2026-02-30; again 2026-03-01.');
      expect(problems).toHaveLength(2);
      expect(problems[0]).toContain('not a calendar date');
      expect(problems[1]).toContain('after');
    });

    it('refuses dead links and anchors, and does not fetch external ones', () => {
      const md = ['# Top', '[ok](README.md)', '[ok anchor](#top)', '<https://example.invalid/x>', '[dead](no-such-file.md)', '[dead anchor](#no-such-heading)'].join('\n');
      const problems = linkProblems(PAGE_REL, md);
      expect(problems).toHaveLength(2);
      expect(problems[0]).toContain('no-such-file.md');
      expect(problems[1]).toContain('#no-such-heading');
    });

    it('finds an opena2a invocation in prose code and in a fence', () => {
      const md = ['Run `opena2a scan .`.', '```bash', 'npx -y opena2a-cli check x', '```', 'Install `opena2a-cli`.'].join('\n');
      expect(opena2aInvocations(md).map((i) => i.line)).toEqual([1, 3]);
    });
  });
});
