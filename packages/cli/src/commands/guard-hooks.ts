/**
 * ConfigGuard pre-commit hook integration.
 *
 * Installs/uninstalls a git pre-commit hook that runs `opena2a guard verify`
 * before each commit, preventing commits when config files have been tampered.
 */

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { buildChildEnv } from '../util/child-env.js';
import { bold, green, yellow, red, dim } from '../util/colors.js';
import { getVersion } from '../util/version.js';

// --- Types ---

export interface InstallResult {
  installed: boolean;
  path: string;
  appended: boolean;
  message: string;
}

// --- Constants ---

const HOOK_NAME = 'pre-commit';
const HOOK_MARKER = '# opena2a-guard pre-commit hook';
const HOOK_END_MARKER = '# end opena2a-guard pre-commit hook';

const VERIFY_ARGS = 'guard verify --ci --format text';

// --- Hook script ---

/**
 * The line of the hook that starts the CLI. It names the package this project
 * publishes, opena2a-cli, at the exact version of the CLI that writes the hook.
 */
function getVerifyLine(): string {
  return `npx opena2a-cli@${getVersion()} ${VERIFY_ARGS}`;
}

function getHookScript(): string {
  return [
    HOOK_MARKER,
    '# Verify config file integrity before committing.',
    '# Set SKIP_GUARD_VERIFY=1 to bypass in emergencies.',
    'if [ "$SKIP_GUARD_VERIFY" = "1" ]; then',
    '  echo "[guard] SKIP_GUARD_VERIFY is set -- skipping config integrity check."',
    'else',
    '  if [ -f ".opena2a/guard/signatures.json" ]; then',
    `    ${getVerifyLine()}`,
    '    GUARD_EXIT=$?',
    '    if [ $GUARD_EXIT -ne 0 ]; then',
    '      echo ""',
    '      echo "[guard] Config integrity check FAILED. Commit blocked."',
    '      echo "[guard] Run: opena2a guard sign   to re-sign after intentional changes."',
    '      echo "[guard] Set SKIP_GUARD_VERIFY=1 to bypass in emergencies."',
    '      exit 1',
    '    fi',
    '  fi',
    'fi',
    HOOK_END_MARKER,
    '',
  ].join('\n');
}

// --- Hook location ---

function sameDirectory(a: string, b: string): boolean {
  try {
    return fs.realpathSync(a) === fs.realpathSync(b);
  } catch {
    return false;
  }
}

/**
 * The environment git is asked in: the base every child gets, and the
 * variables that hand git its configuration, which decide the folder.
 *
 * Those pass by exact name. `GIT_CONFIG_KEY_<n>` reads like a credential to
 * the name guard, and git refuses a `GIT_CONFIG_COUNT` that lacks its keys.
 * They are git's own settings, handed to git, for a query that stays local.
 *
 * GIT_DIR and its like do not pass: set by a calling hook, they would make
 * git answer for another repository than the one at targetDir.
 */
function hooksQueryEnv(): NodeJS.ProcessEnv {
  return buildChildEnv({
    allow: Object.keys(process.env).filter(name => /^GIT_CONFIG_/i.test(name)),
    ignoreOverride: true,
  });
}

/**
 * The folder git runs hooks from for the repository whose top level is
 * `targetDir`, or null when `targetDir` holds no `.git`.
 *
 * Git is asked, because only git knows: the folder is not `.git/hooks` when
 * `core.hooksPath` is set, nor in a linked worktree, where `.git` is a file.
 * A hook written anywhere else never runs and says nothing.
 *
 * `.git/hooks` is the answer only when git gives none for `targetDir` itself
 * (git is not installed, or the `.git` directory is not a repository yet).
 */
function hooksDirOf(targetDir: string): string | null {
  const root = path.resolve(targetDir);
  const dotGit = path.join(root, '.git');
  if (!fs.existsSync(dotGit)) return null;

  try {
    const out = execFileSync(
      'git',
      ['-C', root, '-c', 'core.fsmonitor=false', 'rev-parse', '--show-toplevel', '--git-path', 'hooks'],
      {
        encoding: 'utf-8',
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 10_000,
        env: hooksQueryEnv(),
      },
    );
    const [top, hooks] = out.split(/\r?\n/);
    // A `.git` that is no repository makes git answer for a repository
    // further up. That answer is about another tree, and is not used.
    if (top && hooks && sameDirectory(top, root)) return path.resolve(root, hooks);
  } catch {
    // No answer from git: fall through.
  }

  return fs.statSync(dotGit).isDirectory() ? path.join(dotGit, 'hooks') : null;
}

/** The hook file git runs on a commit in `targetDir`, or null: see hooksDirOf. */
function hookPathOf(targetDir: string): string | null {
  const hooksDir = hooksDirOf(targetDir);
  return hooksDir === null ? null : path.join(hooksDir, HOOK_NAME);
}

// --- Install ---

function installPreCommitHook(targetDir: string): InstallResult {
  const hooksDir = hooksDirOf(targetDir);
  if (hooksDir === null) {
    return {
      installed: false,
      path: '',
      appended: false,
      message: 'No .git directory found. Initialize one: git init',
    };
  }

  fs.mkdirSync(hooksDir, { recursive: true });

  const hookPath = path.join(hooksDir, HOOK_NAME);
  const hookScript = getHookScript();
  let appended = false;

  if (fs.existsSync(hookPath)) {
    const existing = fs.readFileSync(hookPath, 'utf-8');

    // Already installed -- replace with latest version
    if (existing.includes(HOOK_MARKER)) {
      const before = existing.slice(0, existing.indexOf(HOOK_MARKER));
      const afterMarker = existing.indexOf(HOOK_END_MARKER);
      const after = afterMarker >= 0
        ? existing.slice(afterMarker + HOOK_END_MARKER.length).replace(/^\n/, '')
        : '';
      const updated = before + hookScript + after;
      fs.writeFileSync(hookPath, updated, 'utf-8');
      fs.chmodSync(hookPath, 0o755);
      return {
        installed: true,
        path: hookPath,
        appended: false,
        message: 'Pre-commit hook updated.',
      };
    }

    // Foreign hook exists -- append ours
    const separator = existing.endsWith('\n') ? '\n' : '\n\n';
    fs.writeFileSync(hookPath, existing + separator + hookScript, 'utf-8');
    appended = true;
  } else {
    fs.writeFileSync(hookPath, '#!/bin/bash\n\n' + hookScript, 'utf-8');
  }

  fs.chmodSync(hookPath, 0o755);

  return {
    installed: true,
    path: hookPath,
    appended,
    message: appended
      ? 'Pre-commit hook appended to existing hook.'
      : 'Pre-commit hook installed.',
  };
}

// --- Uninstall ---

function uninstallPreCommitHook(targetDir: string): boolean {
  const hookPath = hookPathOf(targetDir);
  if (hookPath === null || !fs.existsSync(hookPath)) return false;

  const content = fs.readFileSync(hookPath, 'utf-8');
  if (!content.includes(HOOK_MARKER)) return false;

  const before = content.slice(0, content.indexOf(HOOK_MARKER));
  const afterMarker = content.indexOf(HOOK_END_MARKER);
  const after = afterMarker >= 0
    ? content.slice(afterMarker + HOOK_END_MARKER.length).replace(/^\n/, '')
    : '';

  const remaining = (before + after).trim();

  if (!remaining || remaining === '#!/bin/bash') {
    // Nothing left -- remove the file entirely
    fs.unlinkSync(hookPath);
  } else {
    fs.writeFileSync(hookPath, remaining + '\n', 'utf-8');
  }

  return true;
}

// --- Status ---

function isHookInstalled(targetDir: string): boolean {
  const hookPath = hookPathOf(targetDir);
  if (hookPath === null || !fs.existsSync(hookPath)) return false;
  const content = fs.readFileSync(hookPath, 'utf-8');
  return content.includes(HOOK_MARKER);
}

/**
 * The lines of a hook block that start `guard verify`: every line that names
 * it and is neither a comment nor an echo.
 */
function verifyLinesOf(block: string): string[] {
  return block
    .split('\n')
    .map(line => line.trim())
    .filter(line => /\bguard\s+verify\b/.test(line) && !/^(#|echo\b)/.test(line));
}

/**
 * True when the installed block starts `guard verify` with exactly the line
 * getHookScript writes today. False when no block is installed.
 */
function isHookCurrent(targetDir: string): boolean {
  const hookPath = hookPathOf(targetDir);
  if (hookPath === null || !fs.existsSync(hookPath)) return false;
  const content = fs.readFileSync(hookPath, 'utf-8');
  const start = content.indexOf(HOOK_MARKER);
  if (start < 0) return false;
  const end = content.indexOf(HOOK_END_MARKER, start);
  const block = end >= 0 ? content.slice(start, end) : content.slice(start);
  const lines = verifyLinesOf(block);
  return lines.length === 1 && lines[0] === getVerifyLine();
}

// --- CLI handler ---

export async function guardHook(
  action: string,
  targetDir: string,
): Promise<number> {
  switch (action) {
    case 'install': {
      const result = installPreCommitHook(targetDir);
      if (!result.installed) {
        process.stderr.write(red(result.message) + '\n');
        return 1;
      }
      process.stdout.write(green(result.message) + '\n');
      process.stdout.write(dim(`  ${result.path}`) + '\n');
      return 0;
    }

    case 'uninstall': {
      const removed = uninstallPreCommitHook(targetDir);
      if (removed) {
        process.stdout.write(green('Pre-commit hook removed.') + '\n');
      } else {
        process.stdout.write(yellow('No ConfigGuard hook found to remove.') + '\n');
      }
      return 0;
    }

    case 'status': {
      const installed = isHookInstalled(targetDir);
      if (installed) {
        process.stdout.write(bold('ConfigGuard pre-commit hook: ') + green('installed') + '\n');
        if (!isHookCurrent(targetDir)) {
          process.stdout.write(
            yellow('The hook is out of date. Update it: opena2a guard hook install') + '\n',
          );
        }
      } else {
        process.stdout.write(bold('ConfigGuard pre-commit hook: ') + yellow('not installed') + '\n');
        process.stdout.write(dim('Install: opena2a guard hook install\n'));
      }
      return 0;
    }

    default:
      process.stderr.write(red(`Unknown hook action: ${action}`) + '\n');
      process.stderr.write('Usage: opena2a guard hook <install|uninstall|status>\n');
      return 1;
  }
}

// --- Testable internals ---

export const _internals = {
  HOOK_NAME,
  HOOK_MARKER,
  HOOK_END_MARKER,
  getVerifyLine,
  getHookScript,
  installPreCommitHook,
  uninstallPreCommitHook,
  isHookInstalled,
  isHookCurrent,
};
