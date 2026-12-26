#!/usr/bin/env node
/**
 * Write the release manifest of the CLI: `<dist>/manifest.json`.
 *
 * One source for a file that ships in the `opena2a-cli` tarball. release.yml's
 * `build` job writes it before `npm run test` and before `npm pack`, so the
 * tarball a tag publishes carries it; the tests that pack the CLI "from this
 * tree" call this script too, so the tarball they review is the tarball the
 * release job reviews. A tree packed without it is a different subject: that
 * is how `ci.yml` was green on the commit whose release run failed
 * (shared-v0.1.4, 2026-12-26).
 *
 * Content rules, the same as the inline workflow step this script stands for:
 *   - keys, in this order: `version`, `generatedAt`, `algorithm`, `artifacts`;
 *   - `version` is the label given (`--version`, else `REF_NAME`): the tag
 *     name in the release job, not a package version;
 *   - `generatedAt` is the UTC time to the second (`2026-12-26T13:44:29Z`);
 *   - `algorithm` is `sha256`;
 *   - `artifacts` maps the BASE NAME of every regular file under `dist` that
 *     ends `.js` or `.d.ts` to the SHA-256 of its bytes, in lower-case hex.
 *     The files are visited in the order `find dist -type f ... | sort` gives
 *     in the C locale (byte order of the whole path). Several files share a
 *     base name (`index.js`): the key keeps the place of the first one visited
 *     and the digest of the last, as the step's read-modify-write loop did;
 *   - two-space JSON, no newline at the end.
 *
 * Usage:
 *   node scripts/generate-release-manifest.mjs [--version <label>] [--dist <dir>] [--quiet]
 * `--dist` defaults to packages/cli/dist. The manifest is printed after it is
 * written unless `--quiet` is given. Exit 2: no label, or no such directory.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** The name of the manifest inside `dist`. */
export const RELEASE_MANIFEST_NAME = 'manifest.json';

/** True for a file the manifest lists: `*.js` or `*.d.ts`. */
export const isManifestArtifact = (name) => name.endsWith('.js') || name.endsWith('.d.ts');

/**
 * Paths, relative to `distDir` with `/` separators, of every regular file the
 * manifest lists, in the byte order of the path. Links are not followed and
 * not listed, as `find -type f` does neither.
 */
export function listManifestArtifacts(distDir) {
  const found = [];
  const walk = (dir, rel) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const r = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(path.join(dir, entry.name), r);
      else if (entry.isFile() && isManifestArtifact(entry.name)) found.push(r);
    }
  };
  walk(distDir, '');
  return found.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

/** The SHA-256 of a file's bytes, in lower-case hex. */
export function sha256OfFile(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

/** The manifest object for `distDir`. Nothing is written. */
export function buildReleaseManifest({ distDir, version, now = new Date() }) {
  if (typeof version !== 'string' || version === '') {
    throw new Error('the release manifest needs a version label');
  }
  const artifacts = {};
  for (const rel of listManifestArtifacts(distDir)) {
    artifacts[rel.slice(rel.lastIndexOf('/') + 1)] = sha256OfFile(path.join(distDir, ...rel.split('/')));
  }
  return {
    version,
    generatedAt: now.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    algorithm: 'sha256',
    artifacts,
  };
}

/** The bytes of the manifest file for a manifest object. */
export const serializeReleaseManifest = (manifest) => JSON.stringify(manifest, null, 2);

/** Write `<distDir>/manifest.json` and return its path and the manifest. */
export function writeReleaseManifest({ distDir, version, now }) {
  const manifest = buildReleaseManifest({ distDir, version, now });
  const file = path.join(distDir, RELEASE_MANIFEST_NAME);
  writeFileSync(file, serializeReleaseManifest(manifest));
  return { file, manifest };
}

function main(argv) {
  const usage = (msg) => {
    console.error(`generate-release-manifest: ${msg}`);
    console.error('usage: node scripts/generate-release-manifest.mjs [--version <label>] [--dist <dir>] [--quiet]');
    return 2;
  };
  let version = process.env.REF_NAME;
  let distDir = path.join(REPO_ROOT, 'packages', 'cli', 'dist');
  let quiet = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--quiet') quiet = true;
    else if (arg === '--version' || arg === '--dist') {
      const value = argv[i + 1];
      if (value === undefined) return usage(`${arg} needs a value`);
      if (arg === '--version') version = value;
      else distDir = path.resolve(value);
      i += 1;
    } else return usage(`unknown argument ${arg}`);
  }
  if (!version) return usage('no version label: give --version <label> or set REF_NAME');
  if (!existsSync(distDir) || !statSync(distDir).isDirectory()) {
    return usage(`${distDir} is not a directory; build first (npm run build)`);
  }
  const { file } = writeReleaseManifest({ distDir, version });
  if (!quiet) console.log(readFileSync(file, 'utf8'));
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
