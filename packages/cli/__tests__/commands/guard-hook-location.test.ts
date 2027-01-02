/**
 * Where the guard commit hook is written.
 *
 * Git runs commit hooks from the folder `git rev-parse --git-path hooks`
 * names. That is not `.git/hooks` when the repository sets `core.hooksPath`,
 * nor in a linked worktree, where `.git` is a file. A guard written anywhere
 * else never runs and says nothing. Each case here makes a real repository,
 * installs the hook through the CLI handler, and holds the file with the
 * guard block to the file git names.
 */

import { describe, it, expect, beforeAll, beforeEach, afterEach, afterAll } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { _internals, guardHook } from '../../src/commands/guard-hooks.js';

const {
  HOOK_NAME,
  HOOK_MARKER,
  HOOK_END_MARKER,
  isHookInstalled,
  isHookCurrent,
  uninstallPreCommitHook,
} = _internals;

// Git gets the identity a commit needs on the command line of each command.
const GIT_IDENTITY = [
  '-c', 'user.name=Guard Hook Test',
  '-c', 'user.email=guard-hook-test@example.invalid',
  '-c', 'commit.gpgsign=false',
];

// What the guard block prints when SKIP_GUARD_VERIFY=1: proof that git ran
// the hook, with no CLI started and no network.
const SKIP_LINE = '[guard] SKIP_GUARD_VERIFY is set -- skipping config integrity check.';

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', ['-C', cwd, ...GIT_IDENTITY, ...args], {
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

/** A repository with one commit, made in a new folder `name` of `root`. */
function makeRepo(root: string, name = 'repo'): string {
  const repo = path.join(root, name);
  fs.mkdirSync(repo);
  git(repo, 'init', '-q');
  git(repo, 'commit', '-q', '--allow-empty', '--no-verify', '-m', 'first commit');
  return repo;
}

/** The hook file git runs on a commit in `repo`, as git names it. */
function hookFileGitNames(repo: string): string {
  const named = git(repo, 'rev-parse', '--git-path', `hooks/${HOOK_NAME}`).replace(/\r?\n$/, '');
  expect(named).not.toBe('');
  return path.resolve(repo, named);
}

/** Every regular file under `dir`, git's own store included, that holds `text`. */
function filesHolding(dir: string, text: string): string[] {
  const found: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...filesHolding(full, text));
    } else if (entry.isFile() && fs.readFileSync(full).includes(text)) {
      found.push(fs.realpathSync(full));
    }
  }
  return found.sort();
}

async function install(repo: string): Promise<void> {
  const chunks: string[] = [];
  const origOut = process.stdout.write;
  const origErr = process.stderr.write;
  process.stdout.write = ((chunk: any) => { chunks.push(String(chunk)); return true; }) as any;
  process.stderr.write = ((chunk: any) => { chunks.push(String(chunk)); return true; }) as any;
  let exitCode: number;
  try {
    exitCode = await guardHook('install', repo);
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
  expect(exitCode, chunks.join('')).toBe(0);
}

/**
 * The one file under `root` that holds the guard block is the file git names
 * for a commit in `repo`, it is executable, and the CLI's own status finds it.
 * Returns that file.
 */
function expectGuardWhereGitRunsHooks(root: string, repo: string): string {
  const named = hookFileGitNames(repo);
  expect(fs.existsSync(named), `git runs ${named}, and no file is there`).toBe(true);
  expect(filesHolding(root, HOOK_MARKER)).toEqual([fs.realpathSync(named)]);

  const stat = fs.statSync(named);
  expect(stat.isFile()).toBe(true);
  expect(stat.mode & 0o111).toBe(0o111);

  expect(isHookInstalled(repo)).toBe(true);
  expect(isHookCurrent(repo)).toBe(true);
  return named;
}

/** What a commit in `repo` prints, with the guard block told to skip its check. */
function commitOutput(repo: string): string {
  const result = spawnSync(
    'git',
    ['-C', repo, ...GIT_IDENTITY, 'commit', '--allow-empty', '-m', 'a commit the hook sees'],
    { encoding: 'utf-8', env: { ...process.env, SKIP_GUARD_VERIFY: '1' } },
  );
  const output = `${result.stdout ?? ''}${result.stderr ?? ''}`;
  expect(result.status, output).toBe(0);
  return output;
}

describe('guard hook location', () => {
  const savedEnv: Record<string, string | undefined> = {};
  let configHome: string;
  let root: string;

  beforeAll(() => {
    // The developer's own git configuration is neither read nor changed: git
    // is pointed at an empty file of this test for the length of this file,
    // and loses any repository a calling hook put in its environment.
    configHome = fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-guard-hook-gitconfig-'));
    const emptyConfig = path.join(configHome, 'gitconfig');
    fs.writeFileSync(emptyConfig, '', 'utf-8');

    for (const name of Object.keys(process.env)) {
      if (name.startsWith('GIT_')) {
        savedEnv[name] = process.env[name];
        delete process.env[name];
      }
    }
    for (const name of ['GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM']) {
      if (!(name in savedEnv)) savedEnv[name] = undefined;
    }
    process.env.GIT_CONFIG_GLOBAL = emptyConfig;
    process.env.GIT_CONFIG_NOSYSTEM = '1';
  });

  afterAll(() => {
    for (const [name, value] of Object.entries(savedEnv)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fs.rmSync(configHome, { recursive: true, force: true });
  });

  beforeEach(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'opena2a-guard-hook-location-')));
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('a plain repository', async () => {
    const repo = makeRepo(root);

    await install(repo);

    const hook = expectGuardWhereGitRunsHooks(root, repo);
    expect(hook).toBe(path.join(repo, '.git', 'hooks', HOOK_NAME));
    expect(commitOutput(repo)).toContain(SKIP_LINE);
  });

  it('a repository with core.hooksPath set to a relative folder', async () => {
    const repo = makeRepo(root);
    git(repo, 'config', 'core.hooksPath', '.githooks');

    await install(repo);

    const hook = expectGuardWhereGitRunsHooks(root, repo);
    expect(hook).toBe(path.join(repo, '.githooks', HOOK_NAME));
    expect(fs.existsSync(path.join(repo, '.git', 'hooks', HOOK_NAME))).toBe(false);
    expect(commitOutput(repo)).toContain(SKIP_LINE);

    // Removing the hook reads the same place.
    expect(uninstallPreCommitHook(repo)).toBe(true);
    expect(filesHolding(root, HOOK_MARKER)).toEqual([]);
    expect(isHookInstalled(repo)).toBe(false);
  });

  it('a repository with core.hooksPath set to an absolute folder', async () => {
    const repo = makeRepo(root);
    const hooksDir = path.join(root, 'shared hooks');
    git(repo, 'config', 'core.hooksPath', hooksDir);

    await install(repo);

    const hook = expectGuardWhereGitRunsHooks(root, repo);
    expect(hook).toBe(path.join(hooksDir, HOOK_NAME));
    expect(fs.existsSync(path.join(repo, '.git', 'hooks', HOOK_NAME))).toBe(false);
    expect(commitOutput(repo)).toContain(SKIP_LINE);
  });

  it('a linked worktree made with git worktree add', async () => {
    const repo = makeRepo(root);
    const worktree = path.join(root, 'linked');
    git(repo, 'worktree', 'add', '-q', '-b', 'linked-branch', worktree);
    expect(fs.statSync(path.join(worktree, '.git')).isFile()).toBe(true);

    await install(worktree);

    const hook = expectGuardWhereGitRunsHooks(root, worktree);
    expect(hook).toBe(path.join(repo, '.git', 'hooks', HOOK_NAME));
    expect(commitOutput(worktree)).toContain(SKIP_LINE);
  });

  it('a repository whose hook file already holds lines of the user', async () => {
    const repo = makeRepo(root);
    const shebang = '#!/bin/sh';
    const userCommand = 'echo "the check the user wrote"';
    const existing = hookFileGitNames(repo);
    fs.mkdirSync(path.dirname(existing), { recursive: true });
    fs.writeFileSync(existing, `${shebang}\n${userCommand}\n`, 'utf-8');
    fs.chmodSync(existing, 0o755);

    await install(repo);

    const hook = expectGuardWhereGitRunsHooks(root, repo);
    expect(hook).toBe(existing);

    const lines = fs.readFileSync(hook, 'utf-8').split('\n');
    const at = (line: string): number[] =>
      lines.flatMap((candidate, index) => (candidate === line ? [index] : []));
    // Each of the user's lines is there once, the shebang first in the file.
    expect(at(shebang)).toEqual([0]);
    expect(at(userCommand)).toHaveLength(1);
    expect(at(userCommand)[0]).toBeGreaterThan(0);
    // One guard block, and neither line inside it.
    expect(at(HOOK_MARKER)).toHaveLength(1);
    expect(at(HOOK_END_MARKER)).toHaveLength(1);
    const [blockStart] = at(HOOK_MARKER);
    const [blockEnd] = at(HOOK_END_MARKER);
    expect(blockEnd).toBeGreaterThan(blockStart);
    for (const index of [0, at(userCommand)[0]]) {
      expect(index < blockStart || index > blockEnd).toBe(true);
    }

    // Git runs both on a commit: the user's command and the guard block.
    const output = commitOutput(repo);
    expect(output).toContain('the check the user wrote');
    expect(output).toContain(SKIP_LINE);
  });
});
