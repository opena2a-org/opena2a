import { describe, it, expect, beforeAll, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  classifyCredentialValue,
  refineCredentialLabel,
  loadCanonicalPatterns,
  quickCredentialScan,
  type CanonicalCredentialPattern,
} from '../../src/util/credential-patterns.js';

// Regression for the `opena2a protect` cosmetic bug: the local CRED-002 pattern
// matches `sk-(?!ant-)…` and labelled EVERY non-Anthropic `sk-` token
// "OpenAI API Key". The label is now routed through the canonical
// `@opena2a/credential-patterns` catalog so anthropic / openai-* / openrouter /
// stripe `sk_` are distinguished. See session-protect-credential-label-shared-catalog.

// Synthetic, non-real key shapes (length-padded to satisfy the catalog regexes).
const ANTHROPIC_KEY = 'sk-ant-api03-' + 'a'.repeat(80);
const OPENAI_PROJ_KEY = 'sk-proj-' + 'a'.repeat(40);
const OPENAI_LEGACY_KEY = 'sk-' + 'a'.repeat(48);
const OPENROUTER_KEY = 'sk-or-v1-' + 'a'.repeat(48);
const STRIPE_LIVE_KEY = 'sk_live_' + 'a'.repeat(24);
const STRIPE_TEST_KEY = 'sk_test_' + 'a'.repeat(24);

let catalog: CanonicalCredentialPattern[];

beforeAll(async () => {
  catalog = await loadCanonicalPatterns();
});

describe('classifyCredentialValue', () => {
  it('loads a non-empty canonical catalog', () => {
    expect(catalog.length).toBeGreaterThan(0);
  });

  it('labels an Anthropic key as Anthropic, not OpenAI', async () => {
    expect(classifyCredentialValue(ANTHROPIC_KEY, catalog)).toEqual({
      title: 'Anthropic API Key',
      envVarPrefix: 'ANTHROPIC_API_KEY',
    });
  });

  it('labels an OpenAI project key as OpenAI', async () => {
    expect(classifyCredentialValue(OPENAI_PROJ_KEY, catalog)).toEqual({
      title: 'OpenAI Project Key',
      envVarPrefix: 'OPENAI_API_KEY',
    });
  });

  it('labels a legacy OpenAI key as OpenAI', async () => {
    expect(classifyCredentialValue(OPENAI_LEGACY_KEY, catalog)).toEqual({
      title: 'OpenAI Legacy Key',
      envVarPrefix: 'OPENAI_API_KEY',
    });
  });

  it('labels an OpenRouter key as OpenRouter (not OpenAI)', async () => {
    expect(classifyCredentialValue(OPENROUTER_KEY, catalog)).toEqual({
      title: 'OpenRouter API Key',
      envVarPrefix: 'OPENROUTER_API_KEY',
    });
  });

  it('labels a Stripe live key as Stripe (not OpenAI)', async () => {
    expect(classifyCredentialValue(STRIPE_LIVE_KEY, catalog)).toEqual({
      title: 'Stripe Live Key',
      envVarPrefix: 'STRIPE_SECRET_KEY',
    });
  });

  it('labels a Stripe test key as Stripe (not OpenAI)', async () => {
    expect(classifyCredentialValue(STRIPE_TEST_KEY, catalog)).toEqual({
      title: 'Stripe Test Key',
      envVarPrefix: 'STRIPE_SECRET_KEY',
    });
  });

  it('returns null for an unrecognised value', () => {
    expect(classifyCredentialValue('not-a-credential-12345', catalog)).toBeNull();
  });
});

describe('refineCredentialLabel', () => {
  const fallback = { title: 'OpenAI API Key', envVarPrefix: 'OPENAI_API_KEY' };

  it('refines the CRED-002 catch-all to the precise provider, with matching prose', () => {
    const refined = refineCredentialLabel('CRED-002', OPENROUTER_KEY, fallback, catalog);
    expect(refined.title).toBe('OpenRouter API Key');
    expect(refined.envVarPrefix).toBe('OPENROUTER_API_KEY');
    // Prose is provider-neutral and must NOT name a different provider than the title.
    expect(refined.explanation).toContain('OpenRouter API Key');
    expect(refined.explanation).not.toMatch(/OpenAI/);
    expect(refined.businessImpact).not.toMatch(/OpenAI/);
  });

  it('refines a CRED-004 generic assignment value (Stripe) to the precise provider, with matching prose', () => {
    const generic = { title: 'Generic API Key in Assignment', envVarPrefix: 'API_KEY' };
    const refined = refineCredentialLabel('CRED-004', STRIPE_LIVE_KEY, generic, catalog);
    expect(refined.title).toBe('Stripe Live Key');
    expect(refined.envVarPrefix).toBe('STRIPE_SECRET_KEY');
    // The generic "Generic API key …" prose must be replaced so it names Stripe.
    expect(refined.explanation).toContain('Stripe Live Key');
    expect(refined.explanation).not.toMatch(/Generic API key/i);
  });

  it('does not name a provider in the prose that contradicts the refined title', () => {
    // Found in the 0.10.8 release test: refined Type "OpenRouter API Key" shipped
    // with "Why: OpenAI API key … grants full OpenAI API access" — a self-contradiction.
    // For every refinable catch-all whose value resolves to a DIFFERENT provider,
    // the refined prose must reference the refined title and no other vendor.
    const cases: Array<{ id: string; value: string; expectTitle: string; forbid: RegExp }> = [
      { id: 'CRED-002', value: OPENROUTER_KEY, expectTitle: 'OpenRouter API Key', forbid: /OpenAI/ },
      { id: 'CRED-004', value: STRIPE_LIVE_KEY, expectTitle: 'Stripe Live Key', forbid: /OpenAI|Generic API key/i },
      { id: 'CRED-004', value: STRIPE_TEST_KEY, expectTitle: 'Stripe Test Key', forbid: /OpenAI|Generic API key/i },
    ];
    for (const c of cases) {
      const refined = refineCredentialLabel(c.id, c.value, { title: 'OpenAI API Key', envVarPrefix: 'OPENAI_API_KEY' }, catalog);
      expect(refined.title).toBe(c.expectTitle);
      expect(refined.explanation).toBeDefined();
      expect(refined.explanation).toContain(c.expectTitle);
      expect(refined.explanation).not.toMatch(c.forbid);
      expect(refined.businessImpact).not.toMatch(/OpenAI/);
    }
  });

  it('leaves prose absent (caller keeps local copy) when the title is unchanged', () => {
    // CRED-002 fallback already titled "OpenAI API Key"; a value the catalog also
    // calls "OpenAI API Key" produces no title change, so no prose override.
    const same = refineCredentialLabel('CRED-002', 'sk-test-short', fallback, catalog);
    expect(same).toEqual(fallback);
    expect((same as { explanation?: string }).explanation).toBeUndefined();
  });

  it('keeps the local label for non-refinable specific patterns', () => {
    // DRIFT-002 carries deliberate "(Bedrock drift risk)" framing the catalog lacks.
    const aws = { title: 'AWS Access Key (Bedrock drift risk)', envVarPrefix: 'AWS_ACCESS_KEY_ID' };
    expect(refineCredentialLabel('DRIFT-002', 'AKIA' + 'A'.repeat(16), aws, catalog)).toEqual(aws);
  });

  it('keeps the fallback when the value matches nothing in the catalog', () => {
    expect(refineCredentialLabel('CRED-002', 'sk-test-short', fallback, catalog)).toEqual(fallback);
  });
});

describe('quickCredentialScan label routing (integration)', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-label-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function write(rel: string, body: string): void {
    const abs = path.join(tmpDir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, body);
  }

  it('labels a hardcoded Anthropic key as Anthropic, not OpenAI', async () => {
    write('config.js', `const apiKey = "${ANTHROPIC_KEY}";`);
    const matches = await quickCredentialScan(tmpDir);
    const m = matches.find(x => x.value === ANTHROPIC_KEY);
    expect(m).toBeDefined();
    expect(m!.title).toBe('Anthropic API Key');
    expect(m!.envVar).toBe('ANTHROPIC_API_KEY');
  });

  it('labels a hardcoded Stripe key in an assignment as Stripe, not OpenAI', async () => {
    write('billing.js', `const apiKey = "${STRIPE_LIVE_KEY}";`);
    const matches = await quickCredentialScan(tmpDir);
    const m = matches.find(x => x.value === STRIPE_LIVE_KEY);
    expect(m).toBeDefined();
    expect(m!.title).toBe('Stripe Live Key');
    expect(m!.envVar).toBe('STRIPE_SECRET_KEY');
  });

  it('labels a hardcoded OpenRouter key as OpenRouter, not OpenAI', async () => {
    write('llm.js', `const apiKey = "${OPENROUTER_KEY}";`);
    const matches = await quickCredentialScan(tmpDir);
    const m = matches.find(x => x.value === OPENROUTER_KEY);
    expect(m).toBeDefined();
    expect(m!.title).toBe('OpenRouter API Key');
    expect(m!.envVar).toBe('OPENROUTER_API_KEY');
  });

  it('still labels a real OpenAI key as OpenAI', async () => {
    write('openai.js', `const apiKey = "${OPENAI_PROJ_KEY}";`);
    const matches = await quickCredentialScan(tmpDir);
    const m = matches.find(x => x.value === OPENAI_PROJ_KEY);
    expect(m).toBeDefined();
    expect(m!.title).toMatch(/OpenAI/);
    expect(m!.envVar).toBe('OPENAI_API_KEY');
  });

  it('renders explanation/impact prose that matches the refined title', async () => {
    // The rendered "Why:"/"Impact:" come from match.explanation/businessImpact.
    // An OpenRouter key must not carry "OpenAI" rationale.
    write('llm.js', `const apiKey = "${OPENROUTER_KEY}";`);
    const matches = await quickCredentialScan(tmpDir);
    const m = matches.find(x => x.value === OPENROUTER_KEY);
    expect(m).toBeDefined();
    expect(m!.title).toBe('OpenRouter API Key');
    expect(m!.explanation).toBeDefined();
    expect(m!.explanation).toContain('OpenRouter API Key');
    expect(m!.explanation).not.toMatch(/OpenAI/);
    expect(m!.businessImpact).not.toMatch(/OpenAI/);
  });

  it('keeps rich local Anthropic prose (no refinement → no neutralization)', async () => {
    write('anthropic.js', `const apiKey = "${ANTHROPIC_KEY}";`);
    const matches = await quickCredentialScan(tmpDir);
    const m = matches.find(x => x.value === ANTHROPIC_KEY);
    expect(m).toBeDefined();
    // CRED-001 is not refinable; its specific copy is preserved verbatim.
    expect(m!.explanation).toContain('Claude models');
  });

  // Issue #184: a short sk-ant-api03- key (under the old 80-char floor) was
  // silently skipped while the OpenAI key on the same line was flagged. The
  // prefix is specific enough that a 20+ char body must be detected too.
  it('detects a short sk-ant-api03- key alongside an OpenAI key (#184)', async () => {
    const shortAnthropic = ['sk-ant-', 'api03-FAKE_VERIFY_XYZ_NOT_REAL_KEY'].join(''); // 28-char body
    write('.env', `ANTHROPIC_API_KEY=${shortAnthropic}\nOPENAI_API_KEY=sk-FAKE_NOT_REAL_KEY_VERIFY_XYZ\n`);
    const matches = await quickCredentialScan(tmpDir);
    const anth = matches.find(x => x.value === shortAnthropic);
    expect(anth).toBeDefined();
    expect(anth!.findingId).toBe('CRED-001');
    expect(anth!.title).toBe('Anthropic API Key');
    expect(anth!.envVar).toBe('ANTHROPIC_API_KEY');
    // The OpenAI sibling is still detected (no regression).
    expect(matches.some(x => x.findingId === 'CRED-002')).toBe(true);
  });

  it('does not flag a bare sk-ant-api03- prefix with no key body (#184 no-FP)', async () => {
    write('doc.js', `const note = 'set the sk-ant-api03- prefix';`);
    const matches = await quickCredentialScan(tmpDir);
    expect(matches.some(x => x.findingId === 'CRED-001')).toBe(false);
  });
});

// A Slack or GitHub OAuth token assigned to a CRED-004 name (`api_key`,
// `apikey`, `secret_key`) is captured whole by the generic local rule. The
// breadth pass then matches the same value with the catalog `slack` /
// `github-oauth` entry and drops its own high finding as a duplicate, so only
// the medium CRED-004 finding remained and `review` exited 0 on a live token.
// The local finding now carries the catalog severity whenever the catalog span
// covers the whole value. The values below are marked FAKE; CRED-004 is not
// name-gated, so on this path only exact known-example keys are suppressed.
const SLACK_FAKE = ['xoxb-', '1234567890-1234567890-', 'FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE'].join('');
const GITHUB_OAUTH_FAKE = ['gho_', 'FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1234'].join('');
const GENERIC_ASSIGNMENT = { title: 'Generic API Key in Assignment', envVarPrefix: 'API_KEY', severity: 'medium' };

describe('refineCredentialLabel severity for a catalog token in a generic assignment', () => {
  it('carries the catalog severity when a breadth-pass entry covers the whole value', () => {
    const slack = refineCredentialLabel('CRED-004', SLACK_FAKE, GENERIC_ASSIGNMENT, catalog);
    expect(slack.title).toBe('Slack Token');
    expect(slack.severity).toBe('high');
    const gho = refineCredentialLabel('CRED-004', GITHUB_OAUTH_FAKE, GENERIC_ASSIGNMENT, catalog);
    expect(gho.title).toBe('GitHub OAuth Token');
    expect(gho.severity).toBe('high');
  });

  it('leaves the local severity alone when the catalog span covers only part of the value', () => {
    // CRED-004 captures the `-v2` tail too; the catalog gho_ span stops at the
    // hyphen. The label says nothing on severity for a part: the breadth pass
    // drops the span as a part of this value and raises this finding there.
    const partial = refineCredentialLabel('CRED-004', `${GITHUB_OAUTH_FAKE}-v2`, GENERIC_ASSIGNMENT, catalog);
    expect(partial.title).toBe('GitHub OAuth Token');
    expect(partial.severity).toBeUndefined();
  });

  it('leaves the local severity alone for a catalog entry the breadth pass does not run', () => {
    // huggingface is outside BREADTH_DETECT_IDS, so no catalog finding was dropped.
    const hf = refineCredentialLabel('CRED-004', 'hf_FAKEFAKEFAKEFAKEFAKEFAKE', GENERIC_ASSIGNMENT, catalog);
    expect(hf.title).toBe('Hugging Face Token');
    expect(hf.severity).toBeUndefined();
  });

  it('never lowers a local severity', () => {
    const critical = { ...GENERIC_ASSIGNMENT, severity: 'critical' };
    expect(refineCredentialLabel('CRED-004', SLACK_FAKE, critical, catalog).severity).toBeUndefined();
  });
});

describe('quickCredentialScan severity for a catalog token in a generic assignment (integration)', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-sev-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('reports a Slack token assigned to SLACK_API_KEY once, as high', async () => {
    fs.writeFileSync(path.join(tmpDir, 'slack.js'), `export const SLACK_API_KEY = "${SLACK_FAKE}";\n`);
    const matches = await quickCredentialScan(tmpDir);
    const forValue = matches.filter(x => x.value === SLACK_FAKE);
    expect(forValue).toHaveLength(1);
    expect(forValue[0].findingId).toBe('CRED-004');
    expect(forValue[0].title).toBe('Slack Token');
    expect(forValue[0].severity).toBe('high');
  });

  it('reports a GitHub OAuth token assigned to GITHUB_API_KEY once, as high', async () => {
    fs.writeFileSync(path.join(tmpDir, 'github.js'), `export const GITHUB_API_KEY = "${GITHUB_OAUTH_FAKE}";\n`);
    const matches = await quickCredentialScan(tmpDir);
    const forValue = matches.filter(x => x.value === GITHUB_OAUTH_FAKE);
    expect(forValue).toHaveLength(1);
    expect(forValue[0].findingId).toBe('CRED-004');
    expect(forValue[0].title).toBe('GitHub OAuth Token');
    expect(forValue[0].severity).toBe('high');
  });
});

// The widened `aws-access` catalog entry (AWS access key ids of 16 to 128
// characters) comes before the Stripe, Slack and GitHub entries. A token whose
// body holds `AKIA` and twelve to fifteen upper-case letters and digits, with a
// lower-case letter on each side, now matches it too. With the first matching
// entry as the label, such a Stripe live key assigned to an `api_key` name was
// relabelled "AWS Access Key" at the medium of the generic rule, and the
// breadth pass dropped its own critical Stripe finding as a duplicate. The
// label is now the entry that gives the highest severity. Values are assembled
// from parts so the source never holds a contiguous token shape.
const AWS_RUN = ['AK', 'IA', 'Q7RT2MZ9KX4B'].join('');
const STRIPE_WITH_AWS_RUN = ['sk_', 'live_', 'x9fG2h', AWS_RUN, 'pq8w3e7r'].join('');
const SLACK_WITH_AWS_RUN = ['xox', 'b-', '1234567890-', '1234567890-', 'tq3nh', AWS_RUN, 'pzw8vk'].join('');
const GITHUB_OAUTH_WITH_AWS_RUN = ['gh', 'o_', 'tq3nh', AWS_RUN, 'pzw8vk3m9r7d4b2y5g'].join('');

describe('a catalog token holding an AWS-looking run keeps its own label and severity', () => {
  const CASES: Array<[string, string, string, string]> = [
    ['Stripe live key', STRIPE_WITH_AWS_RUN, 'Stripe Live Key', 'critical'],
    ['Slack token', SLACK_WITH_AWS_RUN, 'Slack Token', 'high'],
    ['GitHub OAuth token', GITHUB_OAUTH_WITH_AWS_RUN, 'GitHub OAuth Token', 'high'],
  ];

  it('the fixtures hold a run the widened aws-access entry matches', () => {
    const aws = catalog.find(p => p.id === 'aws-access')!;
    for (const [, value] of CASES) expect(value.match(aws.regex)?.[0]).toBe(AWS_RUN);
  });

  for (const [label, value, title, severity] of CASES) {
    it(`refineCredentialLabel keeps a ${label} at ${severity}`, () => {
      const refined = refineCredentialLabel('CRED-004', value, GENERIC_ASSIGNMENT, catalog);
      expect(refined.title).toBe(title);
      expect(refined.severity).toBe(severity);
    });

    it(`classifyCredentialValue labels a ${label} by its own entry`, () => {
      expect(classifyCredentialValue(value, catalog)?.title).toBe(title);
    });
  }

  it('never lowers the local severity when only a partial catalog match is left', () => {
    // A value only aws-access matches, in part: the label changes, the severity does not.
    const refined = refineCredentialLabel('CRED-002', ['sk-', 'abcd', AWS_RUN, 'wxyz'].join(''),
      { title: 'OpenAI API Key', envVarPrefix: 'OPENAI_API_KEY', severity: 'critical' }, catalog);
    expect(refined.severity).toBeUndefined();
  });

  describe('quickCredentialScan (integration)', () => {
    let tmpDir: string;
    beforeEach(() => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-aws-run-'));
    });
    afterEach(() => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    for (const [label, value, title, severity] of CASES) {
      it(`reports a ${label} assigned to api_key once, as ${title} at ${severity}`, async () => {
        fs.writeFileSync(path.join(tmpDir, 'config.js'), `const api_key = "${value}";\n`);
        const matches = await quickCredentialScan(tmpDir);
        const hits = matches.filter(x => x.value === value);
        expect(hits).toHaveLength(1);
        expect(hits[0].title).toBe(title);
        expect(hits[0].severity).toBe(severity);
      });
    }
  });
});
