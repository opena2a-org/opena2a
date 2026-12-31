/**
 * The Node.js floor, checked before the CLI loads anything else.
 *
 * `engines.node` in package.json only makes npm print a warning. On a Node.js
 * under it, `npx opena2a-cli init my-agent` still started, and the first thing
 * a person read was whatever the first unsupported import or call threw. The
 * entry imports this module first, and on a Node.js under the floor it writes
 * one refusal to stderr and exits before another module is loaded.
 *
 * Everything here has to load on the releases it refuses, or the refusal never
 * appears: this file imports `node:fs` and `node:path` only, and uses nothing
 * newer than Node.js 18 has.
 *
 * Importing this module runs the check. On a Node.js at or above the floor
 * that does nothing, which is why a test can import it for the pure function.
 */
import { readFileSync, writeSync } from 'node:fs';
import { join } from 'node:path';

/**
 * The exit status of a refused start. 1 is the status the entry already gives
 * a start that failed for a reason no command chose, and the status Node.js
 * itself gave the uncaught error this refusal replaces, so a script or a CI
 * step that treated an old Node.js as a failure still does.
 */
export const NODE_FLOOR_EXIT_CODE = 1;

/**
 * The last opena2a-cli release under the previous floor, and that floor: the
 * release CHANGELOG.md tells a reader to stay on. It is named only to a
 * reader whose Node.js that release admits.
 */
export const LAST_RELEASE_ON_PREVIOUS_FLOOR = { release: '0.10.13', nodeFloor: '20.19.0' } as const;

/** `major.minor.patch` as numbers; a leading `v` and a pre-release tag are ignored. */
function parseVersion(text: string): [number, number, number] | undefined {
  const match = /^v?(\d+)\.(\d+)\.(\d+)/.exec(text.trim());
  return match ? [Number(match[1]), Number(match[2]), Number(match[3])] : undefined;
}

/** Whether `version` is lower than `floor`, each part compared as a number. */
function isUnder(version: [number, number, number], floor: [number, number, number]): boolean {
  for (let i = 0; i < 3; i++) {
    if (version[i] !== floor[i]) return version[i] < floor[i];
  }
  return false;
}

/**
 * The refusal for a Node.js under the floor, or undefined when `running` is
 * the floor or later. A version that cannot be read refuses nothing: the
 * check must not stop a CLI that might run.
 *
 * @param running the running Node.js version, as `process.versions.node` gives it
 * @param floor the lowest admitted version, `major.minor.patch`
 */
export function nodeFloorRefusal(running: string, floor: string): string | undefined {
  const runningParts = parseVersion(running);
  const floorParts = parseVersion(floor);
  if (runningParts === undefined || floorParts === undefined) return undefined;
  if (!isUnder(runningParts, floorParts)) return undefined;

  const lines = [
    `opena2a requires Node.js ${floor} or later. This is Node.js ${running}.`,
    `Upgrade Node.js to ${floor} or later, then run the command again.`,
  ];
  const previous = parseVersion(LAST_RELEASE_ON_PREVIOUS_FLOOR.nodeFloor);
  if (previous !== undefined && isUnder(previous, floorParts) && !isUnder(runningParts, previous)) {
    lines.push(
      `To stay on Node.js ${running}, use opena2a-cli@${LAST_RELEASE_ON_PREVIOUS_FLOOR.release}, ` +
        'the last release that supports it.',
    );
  }
  return lines.join('\n');
}

/**
 * The floor `engines.node` of this package's package.json declares, read from
 * the manifest so it is written in one place. Undefined when the manifest is
 * unreadable or the field is not `>=major.minor.patch`.
 */
export function readNodeFloor(): string | undefined {
  try {
    // From dist/ or src/, the package root is one level up.
    const manifest = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf-8'));
    const match = /^>=\s*(\d+\.\d+\.\d+)$/.exec(String(manifest.engines.node).trim());
    return match ? match[1] : undefined;
  } catch {
    return undefined;
  }
}

const refusal = nodeFloorRefusal(process.versions.node, readNodeFloor() ?? '');
if (refusal !== undefined) {
  try {
    // Synchronous, so the text is out before the exit whatever stderr is.
    writeSync(2, `${refusal}\n`);
  } catch {
    process.stderr.write(`${refusal}\n`);
  }
  process.exit(NODE_FLOOR_EXIT_CODE);
}
