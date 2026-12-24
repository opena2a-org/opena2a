import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const shield = vi.hoisted(() => vi.fn());
vi.mock('../src/commands/shield.js', () => ({ shield }));

const { dispatchCommand } = await import('../src/router.js');

describe('dispatchCommand shield', () => {
  let stderr: string;

  beforeEach(() => {
    stderr = '';
    shield.mockReset().mockResolvedValue(0);
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      stderr += String(chunk);
      return true;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("dispatchCommand('shield', ['init']) calls the shield handler", async () => {
    const code = await dispatchCommand('shield', ['init']);

    expect(stderr).not.toContain('Unknown command');
    expect(shield).toHaveBeenCalledTimes(1);
    expect(shield).toHaveBeenCalledWith(expect.objectContaining({ subcommand: 'init', args: [] }));
    expect(code).toBe(0);
  });

  it('passes the remaining arguments, the global options and the exit code through', async () => {
    shield.mockResolvedValue(1);

    const code = await dispatchCommand('shield', ['init', 'project'], {
      ci: true,
      format: 'json',
      verbose: true,
    });

    expect(shield).toHaveBeenCalledWith({
      subcommand: 'init',
      args: ['project'],
      ci: true,
      format: 'json',
      verbose: true,
    });
    expect(code).toBe(1);
  });

  it('runs status when no subcommand is given', async () => {
    await dispatchCommand('shield', []);

    expect(shield).toHaveBeenCalledWith(expect.objectContaining({ subcommand: 'status', args: [] }));
  });
});
