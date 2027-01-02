/**
 * Shared credential detection patterns used by protect and init commands.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { PathSkip } from './project-policy.js';

// --- Types ---

export interface CredentialPattern {
  id: string;
  title: string;
  pattern: RegExp;
  envVarPrefix: string;
  severity: string;
  explanation: string;
  businessImpact: string;
  /**
   * Name-gated patterns match a prefix-less value (e.g. a 40-char AWS secret
   * access key) only by the credential NAME, so the captured value must pass a
   * placeholder / low-entropy check — otherwise the AWS docs example
   * (`wJalr…EXAMPLEKEY`) and sentinels (`xxxx…`) would be flagged as real.
   */
  nameGated?: boolean;
}

export interface CredentialMatch {
  /** Original matched value (e.g., "sk-ant-api03-...") */
  value: string;
  /** File where the credential was found */
  filePath: string;
  /** Line number in the file */
  line: number;
  /** Finding ID (e.g., "CRED-001", "DRIFT-001") */
  findingId: string;
  /** Suggested environment variable name */
  envVar: string;
  /** Severity from the scanner */
  severity: string;
  /** Human-readable title */
  title: string;
  /** Plain-language explanation of the risk */
  explanation?: string;
  /** Business impact description */
  businessImpact?: string;
}

// --- Patterns ---

export const CREDENTIAL_PATTERNS: CredentialPattern[] = [
  {
    id: 'CRED-001',
    title: 'Anthropic API Key',
    // The `sk-ant-api\d{2}-` prefix is highly specific to Anthropic, so a 20+ char
    // body is enough signal — matching the OpenAI floor (CRED-002 below) instead of
    // requiring the full ~95-char production length. A shorter floor catches the
    // realistic fake/short keys that 80+ silently skipped while OpenAI's sibling key
    // was flagged on the same line (issue #184: asymmetric coverage). No legitimate
    // non-credential string carries this prefix, so the lower floor adds no FPs.
    pattern: /sk-ant-api\d{2}-[A-Za-z0-9_-]{20,}/g,
    envVarPrefix: 'ANTHROPIC_API_KEY',
    severity: 'critical',
    explanation: 'Anthropic API key hardcoded in source. Anyone who reads this file can use your Anthropic account and access Claude models.',
    businessImpact: 'Grants full Anthropic API access. Migrate to environment variables and rotate the key.',
  },
  {
    id: 'CRED-002',
    title: 'OpenAI API Key',
    pattern: /sk-(?!ant-)(?:proj-|test-|svcacct-|live-)?[A-Za-z0-9_-]{20,}/g,
    envVarPrefix: 'OPENAI_API_KEY',
    severity: 'critical',
    explanation: 'OpenAI API key hardcoded in source. Grants full API access to anyone with the source code.',
    businessImpact: 'Grants full OpenAI API access. Migrate to environment variables and rotate the key.',
  },
  {
    id: 'DRIFT-001',
    title: 'Google API Key (Gemini drift risk)',
    pattern: /AIza[0-9A-Za-z_-]{35,}/g,
    envVarPrefix: 'GOOGLE_API_KEY',
    severity: 'high',
    explanation: 'Google API key may have been provisioned for Maps but also grants Gemini AI access. Scope drift means the key can do more than intended.',
    businessImpact: 'Key may access more Google services than intended. Review IAM scoping and restrict to required APIs.',
  },
  {
    id: 'DRIFT-002',
    title: 'AWS Access Key (Bedrock drift risk)',
    pattern: /AKIA[0-9A-Z]{16}/g,
    envVarPrefix: 'AWS_ACCESS_KEY_ID',
    severity: 'high',
    explanation: 'AWS access key may grant Bedrock LLM access beyond its intended S3/EC2 scope. IAM policies often over-provision.',
    businessImpact: 'Key may access more AWS services than intended. Review IAM policies and restrict to required services.',
  },
  {
    id: 'CRED-005',
    title: 'AWS Secret Access Key',
    // Name-gated (the value has no prefix). Two anchors ending in `key`:
    // `aws … secret|private … key` and the AWS-specific full phrase
    // `secret[_ ]access[_ ]key` (covers JS-SDK `secretAccessKey` and Terraform
    // `secret_access_key` with no nearby `aws`). The `key` token rejects
    // `aws secretsmanager arn:` / etag FPs; value captured in group 1. The
    // placeholder/low-entropy suppression (nameGated) drops the AWS docs
    // example + sentinel values. Mirrors HMA's canonical scanner.
    pattern: /(?:aws.{0,16}(?:secret|private).{0,16}key|secret[_\s.-]?access[_\s.-]?key)["'\s]*[:=]+>?\s*['"]?([A-Za-z0-9+/]{40})(?![A-Za-z0-9+/])/gi,
    envVarPrefix: 'AWS_SECRET_ACCESS_KEY',
    severity: 'critical',
    nameGated: true,
    explanation: 'AWS Secret Access Key hardcoded in source. Combined with an Access Key ID, this grants full programmatic AWS access to all authorized services.',
    businessImpact: 'Full AWS API access. Migrate to environment variables and rotate the key pair immediately.',
  },
  {
    id: 'CRED-003',
    title: 'GitHub Token',
    pattern: /gh[psu]_[A-Za-z0-9_]{36,}/g,
    envVarPrefix: 'GITHUB_TOKEN',
    severity: 'high',
    explanation: 'GitHub token hardcoded in source. Grants repository access, potentially including private repos and org resources.',
    businessImpact: 'Grants repository access. Migrate to environment variables and rotate the token.',
  },
  {
    id: 'CRED-004',
    title: 'Generic API Key in Assignment',
    pattern: /(?:api[_-]?key|apikey|secret[_-]?key)\s*[:=]\s*['"]([A-Za-z0-9_\-/.]{20,})['"]/gi,
    envVarPrefix: 'API_KEY',
    severity: 'medium',
    explanation: 'Generic API key found in a variable assignment. The pattern suggests a secret intended for environment variables, not source code.',
    businessImpact: 'Access level depends on the service. Migrate to environment variables and rotate.',
  },
];

// Files/dirs to skip during scanning
export const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'coverage',
  '.next', '.nuxt', '__pycache__', '.venv', 'venv',
  '.tox', '.mypy_cache', '.pytest_cache',
  '__tests__', 'test', 'tests', 'spec', 'specs',
  'fixtures', 'testdata', 'test-data',
  'e2e',
  // VHS recording assets — convention is to embed placeholder credentials
  // for terminal-recording demos. Matches `docs/vhs/`, `vhs/` etc.
  'vhs',
]);

/**
 * Filename patterns that indicate test or demo files where credential-shaped
 * strings are intentional placeholders, not real exposures. Matches files
 * that live alongside source (e.g. `src/dlp/dlp.test.ts`) and aren't caught
 * by the SKIP_DIRS directory walk.
 *
 * Tradeoff: a real credential committed into a `*.test.ts` or `demo-*.sh`
 * file will not be flagged by this scanner. Real-credential exposure in
 * those paths is the wrong layer to fix — use git pre-commit hooks or
 * `git secrets`. The scanner's job here is composite-score correctness.
 */
export const SKIP_FILENAME_PATTERNS: RegExp[] = [
  /\.(test|spec)\.(?:tsx?|jsx?|mjs|cjs|py)$/i,
  /_test\.(?:go|py)$/i,
  /^demo[-_].*\.(?:sh|ts|js|py)$/i,
];

/**
 * Canonical list of template env files. They hold PLACEHOLDER values by
 * convention (e.g. `OPENAI_API_KEY=sk-your-key-here`), are meant to be
 * committed and edited, and per the project Secretless policy are explicitly
 * NOT credential surfaces — scanning them produces noisy CRITICAL false
 * positives (a `sk-…` placeholder is not a real exposure).
 *
 * Enforcement: these names are simply omitted from `SCAN_DOTFILES` in
 * `walkFiles`, so the existing "dot-name not in the allowlist is skipped" rule
 * excludes them — no separate skip branch (which would also have skipped a
 * directory of the same name). Real env files (`.env`, `.env.local`,
 * `.env.production`, …) stay in the allowlist and still scan. Detecting a real
 * secret accidentally pasted into a template is the wrong layer (use
 * git-secrets / a pre-commit hook), not the migration scanner. Exported so
 * callers/tests share one source of truth for "what is a template env file".
 */
export const TEMPLATE_ENV_FILES = new Set([
  '.env.example', '.env.sample', '.env.template', '.env.dist',
]);

/**
 * True when a name-gated credential value is a placeholder/sentinel rather than
 * a real secret. Used for prefix-less patterns (e.g. AWS secret access key)
 * where the value alone can't be trusted: catches the AWS docs example
 * (`wJalr…EXAMPLEKEY`), `YOUR_…`/`REPLACE_ME` templates, and low-entropy fillers
 * (`xxxx…`, `0000…`). A real 40-char base64 key has ~30+ distinct chars, far
 * above the entropy floor, so this never suppresses a genuine key.
 */
export function isPlaceholderSecretValue(value: string): boolean {
  if (/FAKE|EXAMPLE|PLACEHOLDER|DUMMY|YOUR[_-]?(?:KEY|SECRET|TOKEN)|REPLACE[_-]?ME|INSERT[_-]?HERE|SAMPLE|CHANGE[_-]?ME|TEST[_-]?(?:KEY|SECRET)/i.test(value)) {
    return true;
  }
  // Low-entropy fillers (40 `x`s, 40 `0`s, repeated short runs).
  if (new Set(value).size <= 6) return true;
  return false;
}

/** Signature of the package's exact-match known-example key set. */
type KnownExampleKeys = ReadonlySet<string>;

let _knownExampleKeys: Promise<KnownExampleKeys> | null = null;

/**
 * Lazily import the canonical KNOWN_EXAMPLE_KEYS set -- published credential
 * values from vendor documentation (AWS's `AKIAIOSFODNN7EXAMPLE` and its
 * paired secret, OpenAI's `sk-proj-abc123`), each source-verified in the
 * package. Falls back to an empty set, which suppresses nothing.
 */
export function loadKnownExampleKeys(): Promise<KnownExampleKeys> {
  if (!_knownExampleKeys) {
    _knownExampleKeys = import('@opena2a/credential-patterns')
      .then(m => (m.KNOWN_EXAMPLE_KEYS as KnownExampleKeys) ?? new Set<string>())
      .catch(() => new Set<string>());
  }
  return _knownExampleKeys;
}

/**
 * The single suppression rule for the migration scanner, applied to every
 * pattern -- but with the evidence each pattern class actually justifies.
 *
 * The defect (#258) was that the AWS documentation pair was split across two
 * rules: the secret half is name-gated and was suppressed, the id half is not
 * and was reported, so the pair produced exactly one finding -- the harmless
 * identifier -- and a user acting on it migrated the wrong half.
 *
 * `nameGated` patterns match a prefix-less value purely because a credential
 * NAME sits next to it, so the value alone carries no evidence and the broad
 * placeholder + entropy guard is warranted.
 *
 * Prefix-bearing patterns (`AKIA…`, `sk-ant-api03-…`, `ghp_…`) get EXACT
 * membership in the canonical known-example set and nothing more. A substring
 * test here would be a credential-laundering bypass: every one of those
 * patterns admits `_`/`-` in its body, so `<live key>-SAMPLE` would match the
 * pattern greedily, contain a placeholder word, and be dropped -- while
 * `.replace('-SAMPLE','')` restores the key at runtime. It would also blind
 * the scanner to the project's own malicious corpus, whose fixture credentials
 * are deliberately marked `FAKE` (`ghp_FAKEexfil…`, `AKIAFAKE0EXFIL000000`),
 * and put this scanner in direct disagreement with `hackmyagent`, which still
 * reports them and prints `opena2a protect .` as the remediation.
 *
 * Exact match cannot be laundered: a value that equals a published example IS
 * that example.
 */
export function isSuppressedCredentialValue(
  value: string,
  pattern: { nameGated?: boolean },
  knownExampleKeys?: KnownExampleKeys,
): boolean {
  if (pattern.nameGated) return isPlaceholderSecretValue(value);
  return knownExampleKeys?.has(value) ?? false;
}

/**
 * Curated, high-precision credential patterns for the template-env-leak POSTURE
 * scan (`scanTemplateEnvLeaks`), separate from the migration `CREDENTIAL_PATTERNS`
 * so scanning a template can never feed the `protect` rewrite path.
 *
 * Every pattern here is ALNUM-BODY after a rigid, credential-specific literal
 * prefix — the shape a real leaked key has and a hand-authored placeholder does
 * not. The OpenAI/Stripe entries are the alnum-only forms HMA's `secure` scan
 * uses (CONFIG-004); they match a real `sk-proj-…` / `sk_live_…` key but reject
 * hyphenated placeholders like `sk-your-openai-api-key-goes-here`. The broad
 * migration OpenAI pattern (`sk-(?!ant-)…[A-Za-z0-9_-]{20,}`) is intentionally
 * NOT reused here precisely because it matches those placeholders. Keeping this
 * set aligned with HMA's env-file patterns is what makes `init` and `secure`
 * agree in DIRECTION on a real template leak.
 */
export const TEMPLATE_SCAN_PATTERNS: { id: string; title: string; pattern: RegExp }[] = [
  { id: 'CRED-001', title: 'Anthropic API Key', pattern: /sk-ant-api\d{2}-[A-Za-z0-9_-]{20,}/g },
  { id: 'CRED-002', title: 'OpenAI API Key',    pattern: /sk-proj-[A-Za-z0-9]{20,}/g },
  { id: 'CRED-002', title: 'OpenAI API Key',    pattern: /sk-[A-Za-z0-9]{48,}/g },
  { id: 'DRIFT-001', title: 'Google API Key',   pattern: /AIza[0-9A-Za-z_-]{35,}/g },
  { id: 'DRIFT-002', title: 'AWS Access Key',   pattern: /AKIA[0-9A-Z]{16}/g },
  { id: 'CRED-003', title: 'GitHub Token',      pattern: /gh[psu]_[A-Za-z0-9_]{36,}/g },
  { id: 'CRED-STRIPE', title: 'Stripe Secret Key', pattern: /sk_live_[0-9a-zA-Z]{24,}/g },
];

/**
 * True when a template-env value is a placeholder rather than a real-shaped
 * secret, so `scanTemplateEnvLeaks` should NOT flag it (empower-never-shame — a
 * documented example key is not a leak the user must rotate).
 *
 * This gates on the placeholder conventions real benign templates actually use
 * — the documentation words AWS/GitHub/Google/cookiecutter templates print
 * (`EXAMPLE`, `YOUR_KEY`, `SAMPLE`, `REPLACE_ME`, …) plus low-entropy filler.
 * It is deliberately a SUBSET of {@link isPlaceholderSecretValue}: it OMITS the
 * `FAKE` token, which is not a real-world template convention but the
 * opena2a-corpus's internal fixture-safety marker (its adversarial
 * `.env.example` fixtures embed `FAKE` inside otherwise real-shaped values).
 * Gating on `FAKE` would blind this posture check to the very regression
 * fixtures it exists to catch, at no real-world precision cost. A markerless,
 * high-entropy, real-shaped value (e.g. `ghp_` + 36 random chars) is NOT a
 * placeholder and correctly still fires.
 */
export function isTemplateEnvPlaceholder(value: string): boolean {
  if (/EXAMPLE|PLACEHOLDER|DUMMY|YOUR[_-]?(?:KEY|SECRET|TOKEN)|REPLACE[_-]?ME|INSERT[_-]?HERE|SAMPLE|CHANGE[_-]?ME|TEST[_-]?(?:KEY|SECRET)/i.test(value)) {
    return true;
  }
  if (new Set(value).size <= 6) return true;
  return false;
}

/**
 * Local finding IDs whose label is a generic/catch-all bucket and so should be
 * refined against the canonical `@opena2a/credential-patterns` catalog:
 *
 *   - CRED-002 ("OpenAI API Key") matches `sk-(?!ant-)…` — a broad rule that
 *     labels EVERY non-Anthropic `sk-` token "OpenAI API Key", which is wrong for
 *     OpenRouter (`sk-or-v1-`) and any future `sk-`-prefixed provider.
 *   - CRED-004 ("Generic API Key in Assignment") captures whatever sits inside
 *     `api_key = "…"`, so the value may be a Stripe (`sk_live_…`), Slack, etc.
 *
 * The other local patterns are intentionally specific (Anthropic, GitHub) or
 * carry deliberate framing the catalog lacks — DRIFT-001/002 say "(Gemini drift
 * risk)" / "(Bedrock drift risk)" — so they are NOT refined.
 */
const REFINABLE_FINDING_IDS = new Set(['CRED-002', 'CRED-004']);

/**
 * Minimal shape of a `@opena2a/credential-patterns` catalog entry. Declared
 * locally so this CommonJS module needs no static (type) import from that
 * ESM-only package — the catalog is pulled in at runtime via a dynamic
 * `import()` (see {@link loadCanonicalPatterns}).
 */
export interface CanonicalCredentialPattern {
  id: string;
  name: string;
  regex: RegExp;
  envPrefix: string;
  category?: string;
}

/**
 * Lazily import the canonical catalog from the ESM-only
 * `@opena2a/credential-patterns` package. This CLI is CommonJS, so a static
 * `import` would emit a `require()` that fails on an ESM target — the dynamic
 * `import()` is the supported bridge. The resolved array is memoised, so the
 * package is loaded at most once per process. On any import failure (e.g. the
 * dependency is absent in a degraded install) it resolves to `[]`, and every
 * caller falls back to its local label rather than crashing.
 */
let _canonicalPatterns: Promise<CanonicalCredentialPattern[]> | null = null;
export function loadCanonicalPatterns(): Promise<CanonicalCredentialPattern[]> {
  if (!_canonicalPatterns) {
    _canonicalPatterns = import('@opena2a/credential-patterns')
      .then(m => m.CREDENTIAL_PATTERNS as CanonicalCredentialPattern[])
      .catch(() => []);
  }
  return _canonicalPatterns;
}

/**
 * Map a raw credential value onto the canonical catalog to recover the precise
 * provider label and env-var prefix, chosen as {@link matchCatalogEntry}
 * chooses it with no local severity.
 *
 * Returns null when nothing in the catalog matches — callers keep their local
 * label. Detection is unchanged: this only relabels values the local scanner
 * already flagged, never widens or narrows what gets flagged.
 */
export function classifyCredentialValue(
  value: string,
  catalog: CanonicalCredentialPattern[],
): { title: string; envVarPrefix: string } | null {
  const hit = matchCatalogEntry(value, catalog);
  return hit ? { title: hit.pattern.name, envVarPrefix: hit.pattern.envPrefix } : null;
}

/**
 * The catalog entry that labels `value`, with its match so a caller can tell
 * whether the catalog span covers the whole value.
 *
 * Every entry whose regex matches is a candidate, not only the first: a value
 * can hold a run another entry also matches (a Stripe live key whose body
 * holds `AKIA` and twelve upper-case letters and digits matches the widened
 * `aws-access` entry, which comes first in the catalog), and the first match
 * would then relabel the Stripe key and drop it from critical to the local
 * severity. The label is the candidate that gives the finding the highest
 * severity ({@link catalogLabelSeverity}); among equals the one whose match
 * is longest; among those the first in catalog order.
 */
function matchCatalogEntry(
  value: string,
  catalog: CanonicalCredentialPattern[],
  localSeverity?: string,
): { pattern: CanonicalCredentialPattern; match: RegExpExecArray } | null {
  let best: { pattern: CanonicalCredentialPattern; match: RegExpExecArray; rank: number } | null = null;
  for (const p of catalog) {
    // The catalog regexes are non-global, but clone defensively so a stray `g`
    // flag can't leak `lastIndex` state across calls.
    const re = new RegExp(p.regex.source, p.regex.flags.replace('g', ''));
    const match = re.exec(value);
    if (!match) continue;
    const rank = SEVERITY_RANK[catalogLabelSeverity(p, match, value, localSeverity)] ?? -1;
    if (!best || rank > best.rank || (rank === best.rank && match[0].length > best.match[0].length)) {
      best = { pattern: p, match, rank };
    }
  }
  return best && { pattern: best.pattern, match: best.match };
}

/**
 * The severity a local finding has when it carries the label of catalog entry
 * `pattern`: the catalog severity when the breadth pass ({@link BREADTH_DETECT_IDS})
 * runs that entry and its match covers the whole value, and that is higher than
 * the local severity; otherwise the local severity. See {@link refineCredentialLabel}.
 */
function catalogLabelSeverity(
  pattern: CanonicalCredentialPattern,
  match: RegExpExecArray,
  value: string,
  localSeverity?: string,
): string {
  const local = localSeverity ?? '';
  const span = match[1] ?? match[0];
  if (span !== value || !BREADTH_DETECT_IDS.has(pattern.id)) return local;
  const catalogSeverity = catalogSeverityForCategory(pattern.category);
  return (SEVERITY_RANK[catalogSeverity] ?? -1) > (SEVERITY_RANK[local] ?? -1) ? catalogSeverity : local;
}

/** Severity rank for the catalog-vs-local comparison in {@link refineCredentialLabel}. */
const SEVERITY_RANK: Record<string, number> = { critical: 3, high: 2, medium: 1, low: 0 };

/**
 * A (possibly refined) credential label. `explanation`/`businessImpact` are only
 * populated when a refinement actually changed the title, in which case they
 * carry provider-neutral prose; otherwise they are absent and the caller keeps
 * the local pattern's richer provider-specific copy. `severity` is only
 * populated when the catalog entry would have been reported by the breadth pass
 * on its own (see {@link refineCredentialLabel}); otherwise the caller keeps the
 * local pattern's severity.
 */
export interface RefinedCredentialLabel {
  title: string;
  envVarPrefix: string;
  explanation?: string;
  businessImpact?: string;
  severity?: string;
}

/**
 * Relabel a local match from the catalog ({@link matchCatalogEntry}, given
 * the local severity), but only for the generic/catch-all buckets in
 * {@link REFINABLE_FINDING_IDS}. When more than one catalog entry matches the
 * value, the label is the one that gives the highest severity, so a relabel
 * never lowers the severity the finding would have had.
 *
 * When the catalog recovers a DIFFERENT provider than the local pattern's title
 * (e.g. "OpenRouter API Key" in place of CRED-002's "OpenAI API Key", or "Stripe
 * Live Key" in place of CRED-004's "Generic API Key in Assignment"), the local
 * pattern's `explanation`/`businessImpact` prose now names the wrong provider or
 * is generic. To avoid shipping a label that contradicts its own rationale
 * ("OpenRouter API Key … grants full OpenAI API access"), this also returns
 * provider-neutral prose keyed off the refined title. The catalog carries no
 * prose of its own, so neutral-but-correct is the safe choice over inventing
 * provider-specific copy.
 *
 * When the catalog agrees with the local title (no real change) or nothing
 * matches, the fallback is returned unchanged and the caller keeps its local
 * prose.
 *
 * Severity: when the catalog entry is one the breadth pass
 * ({@link BREADTH_DETECT_IDS}) reports on its own and its match covers the whole
 * value, the breadth pass would have surfaced this same value as a catalog
 * finding with {@link catalogSeverityForCategory} severity, and the value dedup
 * in {@link collectCatalogMatches} then drops that finding in favour of this
 * local one. So this local finding carries the catalog severity whenever it is
 * the higher of the two (a Slack token or GitHub OAuth token assigned to an
 * `api_key` name is high, not the medium of the generic CRED-004 bucket). A
 * partial catalog match leaves the local severity alone here: the breadth pass
 * decides that case on the line it reads, where it drops the catalog span as a
 * part of this value and gives this finding the catalog severity when that is
 * the higher one ({@link localFindingHolding}).
 */
export function refineCredentialLabel(
  findingId: string,
  value: string,
  fallback: { title: string; envVarPrefix: string; severity?: string },
  catalog: CanonicalCredentialPattern[],
): RefinedCredentialLabel {
  if (!REFINABLE_FINDING_IDS.has(findingId)) return fallback;
  const hit = matchCatalogEntry(value, catalog, fallback.severity);
  if (!hit || hit.pattern.name === fallback.title) return fallback;
  const refined: RefinedCredentialLabel = {
    title: hit.pattern.name,
    envVarPrefix: hit.pattern.envPrefix,
    explanation: `${hit.pattern.name} hardcoded in source. Anyone who can read this file can use it to access the associated account.`,
    businessImpact: 'Grants access to the associated service. Migrate to an environment variable and rotate the credential.',
  };
  // Never lower than the local severity: catalogLabelSeverity returns the
  // local one unless the catalog one is higher.
  const severity = catalogLabelSeverity(hit.pattern, hit.match, value, fallback.severity);
  if (severity !== (fallback.severity ?? '')) refined.severity = severity;
  return refined;
}

/**
 * Severity for a canonical-catalog credential, keyed by its `category`. The
 * `@opena2a/credential-patterns` catalog carries no severity, so protect/review
 * derive one here. Account-takeover-class secrets (LLM keys, cloud/infra,
 * payment, auth) are critical; repo/registry and messaging tokens are high;
 * observability keys are medium. Changing a row changes the severity, and so
 * the score and exit code, of every catalog match in that category.
 */
export const CATALOG_CATEGORY_SEVERITY: Record<string, string> = {
  'ai-ml': 'critical',
  'cloud': 'critical',
  'payment': 'critical',
  'auth': 'critical',
  'developer': 'high',
  'communication': 'high',
  'database': 'high',
  'monitoring': 'medium',
};

/** Severity for a catalog category; unknown/absent categories default to `high`. */
export function catalogSeverityForCategory(category?: string): string {
  return CATALOG_CATEGORY_SEVERITY[category ?? ''] ?? 'high';
}

/**
 * Catalog pattern IDs the migration scanner surfaces — a fail-SAFE, opt-in
 * allowlist (NOT an exclude-list). `protect` auto-migrates (rewrites files), so
 * a new catalog pattern must be reviewed before it can drive that flow; an
 * exclude-list would auto-enrol every future addition.
 *
 * INCLUDED: patterns whose match is a STRONG, near-unique credential signal by
 * itself (distinctive prefix/structure). EXCLUDED on purpose:
 *   - Value-shape-only patterns that match benign content:
 *     `supabase` (any HS256 JWT incl. PUBLIC anon keys, mislabelled "Service
 *     Key"), `telegram-bot` (`numeric:35char` cache keys/snowflakes), `twilio`
 *     (`SK`+32hex == any MD5/etag), `grafana` (`glc_`+base64 blob), and the
 *     connection strings `mongodb`/`postgres`/`mysql`/`redis` (`://[^\s]{10,}`
 *     matches even a credential-LESS `postgres://localhost/db`). These need
 *     name/context gating only HMA's semantic layer has — they stay HMA-only.
 *   - Patterns a dedicated local scanner already owns with richer framing:
 *     `aws-access`/`aws-secret` (local DRIFT-002/CRED-005), `google` (local
 *     DRIFT-001 "Gemini drift"), `anthropic`/`openai-legacy` (local CRED-001/2).
 *     Keeping them here would only risk severity drift vs the local decision.
 *   - Name-gated patterns whose match[0] is `Name=value` (NOT a bare secret) and
 *     that ship no capture group, so `m[1] ?? m[0]` is the whole
 *     `AccountKey=<base64>=` span: `azure`. protect would vault the wrong value
 *     AND corrupt the surrounding `;`-delimited connection string on rewrite.
 *     Same rationale as `aws-secret`: HMA's semantic
 *     layer owns name-gated values. EVERY included pattern below is a pure
 *     value-shape prefix whose m[0] IS the migratable secret.
 *   - `pem-private-key` (key material — {@link scanCryptoKeyFiles}, extension-
 *     based) and `gcp-service-account` (structural JSON marker, not migratable).
 *   - Short underscore vendor prefixes with a loose floor — `groq` (gsk_),
 *     `replicate` (r8_), `huggingface` (hf_), `fireworks` (fw_), all
 *     `<prefix>[alnum]{20,}` — match a separator-free mixedCase identifier of
 *     that vendor's SDK (a benign `hf_modelDownloadProgressBar` fires). The
 *     floor sits far below the real key length, so for an AUTO-MIGRATING
 *     scanner the FP-rewrite risk outweighs the breadth gain; `scan` (HMA
 *     semantic) still surfaces them. Tightening the catalog floors to the real
 *     key length would let them back in safely (package-side follow-up).
 *
 * The kept prefixes are either hyphenated (rare in identifiers: `sk-proj-`,
 * `sk-or-v1-`, `pplx-`, `glpat-`), long (`dckr_pat_`, `lin_api_`, `sntrys_`),
 * carry a high length floor (`nfp_`{40,}, `npm_`{36}), or are anchored on the
 * token's macaroon prefix (`pypi` matches `pypi-` only when the pypi.org or
 * test.pypi.org prefix follows it), so a benign identifier of that exact shape
 * is implausible. The prefixes whose body takes `_` and `-` (`HRKU-`, `fo1_`,
 * `glpat-`, `GR1348941`, `dckr_pat_`) do not match a run of two or more
 * lowercase words joined by `-` or `_` after them, so a file name that holds
 * one of them is not reported or migrated.
 */
export const BREADTH_DETECT_IDS = new Set([
  // ai-ml (anthropic/openai-legacy owned by local; groq/replicate/huggingface/
  // fireworks excluded — loose-floor short underscore prefixes, see above)
  'openai-proj', 'openrouter', 'perplexity',
  // cloud (aws-access/aws-secret owned by local; azure name-gated; supabase a JWT FP)
  'aws-sts', 'digitalocean', 'heroku', 'fly-io', 'netlify',
  // communication (telegram-bot/twilio are shape-only FPs)
  'slack', 'slack-webhook', 'slack-app', 'discord-bot', 'discord-webhook', 'sendgrid',
  // developer (github-pat/app `gh[ps]_` owned by local CRED-003; gho_/ghr_/fine are
  // not; github-user-to-server `ghu_` is matched by CRED-003 too, and the value dedup
  // keeps the local finding, so listing it here only adds a fallback)
  'github-fine', 'github-oauth', 'github-user-to-server', 'github-refresh', 'gitlab', 'gitlab-pipeline',
  'gitlab-runner', 'npm', 'pypi', 'dockerhub', 'bitbucket',
  // payment
  'stripe-test', 'stripe-restricted', 'stripe', 'stripe-webhook', 'square',
  // auth (google AIza owned by local DRIFT-001; pem-private-key is key material)
  'google-oauth', 'firebase-fcm',
  // monitoring (grafana glc_ blob is a shape-only FP)
  'newrelic', 'newrelic-insight', 'sentry', 'linear',
]);

/**
 * Signature of the package's `isKnownExample` allowlist predicate. The third
 * argument is the pattern the match came from; with it, a placeholder word
 * glued to the end of a value that is a complete match on its own does not
 * suppress that value. A package version without the argument ignores it.
 */
export type IsKnownExample = (line: string, match: RegExpMatchArray, pattern?: { regex: RegExp }) => boolean;

/**
 * Lazily import the package's allowlist predicate (`isKnownExample`), which
 * recognises the SAME known-example / placeholder / low-entropy / localhost+demo
 * values the catalog ships. Memoised; resolves to `null` if the ESM-only package
 * can't be loaded so callers degrade to local-pattern-only detection rather than
 * crash.
 */
let _isKnownExample: Promise<IsKnownExample | null> | null = null;
export function loadCanonicalAllowlist(): Promise<IsKnownExample | null> {
  if (!_isKnownExample) {
    _isKnownExample = import('@opena2a/credential-patterns')
      .then(m => (m.isKnownExample as IsKnownExample) ?? null)
      .catch(() => null);
  }
  return _isKnownExample;
}

/** True when the matched value is already an env-var reference (process.env.X, ${X}, …). */
export function isEnvVarReference(line: string, matchIndex: number): boolean {
  const before = line.slice(0, matchIndex);
  return /process\.env\.\w*$/.test(before) ||
    /\$\{?\w*$/.test(before) ||
    /os\.environ\[['"]?\w*$/.test(before) ||
    /getenv\(['"]?\w*$/.test(before);
}

/** Derive a unique env-var name from a prefix, numbering collisions (BASE, BASE_2, …). */
export function deriveEnvVarName(base: string, existingMatches: CredentialMatch[]): string {
  const existing = existingMatches.filter(m => m.envVar.startsWith(base));
  return existing.length === 0 ? base : `${base}_${existing.length + 1}`;
}

/** The start of the finding ID of every catalog match (`CRED-CAT-<catalog id>`). */
const CATALOG_FINDING_PREFIX = 'CRED-CAT-';

/**
 * The one rule for a credential a local pattern and a catalog entry both match
 * with spans of different length: the local finding that already holds catalog
 * value `value` of `line`, or undefined when there is none.
 *
 * A local pattern can take more of a credential than the catalog entry of the
 * same provider does. The body of CRED-002 takes `-` and `_`, the `openai-proj`
 * entry takes letters and digits only, so of a project key whose body goes on
 * after a `-` the entry takes a leading span; CRED-004 takes everything between
 * the quotes of an assignment, of which a token can be a part. The value dedup
 * (`seen`) compares whole values and does not see that the two are one
 * credential, so the shorter span became a second finding, which protect
 * stored under a second name and could not replace: the first finding had
 * taken the whole value out of the file.
 *
 * The holder is a finding of a local pattern in `matches`, of the same file,
 * whose value contains `value` and is a match of a local pattern in `line`
 * itself. A local match that was dropped (a published example, a placeholder,
 * an env-var reference) is no finding and holds nothing, so the catalog match
 * is then reported as before. A second occurrence of a value the file-wide
 * dedup already counted is held by the finding of the first. Two different
 * credentials on one line are not parts of each other and are both reported.
 *
 * Used by {@link collectCatalogMatches}, which the source walk runs on every
 * line and the MCP config scan on every env value (its one-line input).
 */
export function localFindingHolding(
  value: string,
  line: string,
  filePath: string,
  matches: CredentialMatch[],
): CredentialMatch | undefined {
  const holders = matches.filter(m =>
    m.filePath === filePath && !m.findingId.startsWith(CATALOG_FINDING_PREFIX) && m.value.includes(value));
  if (holders.length === 0) return undefined;
  for (const pattern of CREDENTIAL_PATTERNS) {
    const flags = pattern.pattern.flags.includes('g') ? pattern.pattern.flags : pattern.pattern.flags + 'g';
    for (const m of line.matchAll(new RegExp(pattern.pattern.source, flags))) {
      const local = m[1] ?? m[0];
      const holder = holders.find(h => h.value === local);
      if (holder) return holder;
    }
  }
  return undefined;
}

/**
 * Detect credentials in `lines` using the canonical `@opena2a/credential-patterns`
 * catalog (issue #130: protect/review/init detected only ~7 local patterns while
 * `scan` finds ~57). Additive + deduped against `seen` (`value:filePath`), so a
 * value the local patterns already flagged keeps its richer local label and is
 * NOT re-reported here. A catalog match that is only a part of a value a local
 * pattern took from the same line is not reported either: the local finding
 * stands for the whole credential ({@link localFindingHolding}), and takes the
 * catalog severity when that is the higher one. Mutates `matches` and `seen`
 * in place.
 *
 * Only patterns in the fail-safe {@link BREADTH_DETECT_IDS} allowlist run, so
 * value-shape-only FP-prone matchers (Supabase JWTs, telegram `id:hash`, twilio
 * `SK`+hex, bare connection strings, grafana blobs) are left to HMA's semantic
 * layer. ALL real matches per line are surfaced (not just the first), each
 * filtered through the package's `isKnownExample` allowlist (known-example /
 * placeholder / low-entropy / localhost+demo values). Degrades to a no-op if the
 * allowlist predicate failed to load.
 */
export function collectCatalogMatches(
  lines: string[],
  filePath: string,
  catalog: CanonicalCredentialPattern[],
  isKnownExample: IsKnownExample | null,
  seen: Set<string>,
  matches: CredentialMatch[],
  suppressed?: Set<string>,
): void {
  if (!isKnownExample || catalog.length === 0) return;
  const breadth = catalog.filter(cp => BREADTH_DETECT_IDS.has(cp.id));
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const cp of breadth) {
      // Promote to /g so matchAll yields EVERY occurrence on the line — two real
      // secrets of the same pattern on one line must both surface (the local
      // pass iterates exhaustively too; the breadth pass must not under-report).
      const re = cp.regex.flags.includes('g')
        ? cp.regex
        : new RegExp(cp.regex.source, cp.regex.flags + 'g');
      re.lastIndex = 0;
      for (const m of line.matchAll(re)) {
        if (isKnownExample(line, m, cp)) {
          suppressed?.add(`${m[1] ?? m[0]}:${filePath}`);
          continue;
        }
        const value = m[1] ?? m[0];
        const dedupKey = `${value}:${filePath}`;
        if (seen.has(dedupKey)) continue;
        // Already an env-var reference (process.env.X / ${X}) — not an exposure.
        if (m.index != null && isEnvVarReference(line, m.index)) continue;
        const severity = catalogSeverityForCategory(cp.category);
        // A part of a credential a local pattern took whole from this line:
        // one credential is one finding, and the local one stands. It is not
        // less severe than the finding this pass would have added.
        const holder = localFindingHolding(value, line, filePath, matches);
        if (holder) {
          if ((SEVERITY_RANK[severity] ?? -1) > (SEVERITY_RANK[holder.severity] ?? -1)) holder.severity = severity;
          continue;
        }
        seen.add(dedupKey);
        const envVar = deriveEnvVarName(cp.envPrefix, matches);
        matches.push({
          value,
          filePath,
          line: i + 1,
          findingId: `${CATALOG_FINDING_PREFIX}${cp.id}`,
          envVar,
          severity,
          title: cp.name,
          // The catalog ships no prose, so neutral-but-correct copy keyed off the
          // precise provider name (vs inventing provider-specific claims).
          explanation: `${cp.name} hardcoded in source. Anyone who can read this file can use it to access the associated account.`,
          businessImpact: 'Grants access to the associated service. Migrate to an environment variable and rotate the credential.',
        });
      }
    }
  }
}

const CASE_INSENSITIVE_FS = process.platform === 'darwin' || process.platform === 'win32';

/**
 * Absolute path of the opena2a-cli package root, resolved at module load.
 * Used to skip the CLI's own source tree during scanning so that regex
 * pattern examples and replacement templates don't trigger self-scan findings.
 *
 * Resolved by walking up from this file's __dirname looking for a package.json
 * whose name is "opena2a-cli". Returns null if the walk fails, in which case
 * no self-exemption is applied (false positives on dev scans are preferable
 * to a silent substring-match bypass that skips user code sharing the path).
 */
const CLI_SELF_ROOT: string | null = (() => {
  try {
    let dir = __dirname;
    const root = path.parse(dir).root;
    while (dir && dir !== root) {
      const pkgPath = path.join(dir, 'package.json');
      if (fs.existsSync(pkgPath)) {
        try {
          const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8'));
          if (pkg && pkg.name === 'opena2a-cli') return dir;
        } catch {
          // unreadable package.json — keep walking
        }
      }
      dir = path.dirname(dir);
    }
  } catch {
    // __dirname unavailable or fs error — fall through
  }
  return null;
})();

export const SKIP_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.webp',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.zip', '.tar', '.gz', '.bz2', '.7z',
  '.mp3', '.mp4', '.avi', '.mov', '.wav',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx',
  '.exe', '.dll', '.so', '.dylib', '.o',
  '.lock', '.map',
]);

// --- File walker ---

export function walkFiles(
  dir: string,
  callback: (filePath: string) => void,
  onSkippedDir?: (name: string) => void,
  skip?: PathSkip,
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }

  // Skip the CLI's own source/dist tree to prevent false positives from
  // regex pattern examples and replacement templates. The exemption matches
  // only when `dir` is physically inside the opena2a-cli install directory
  // (anchored absolute-path prefix), not via substring — a substring check
  // would silently skip any user project whose path contains "packages/cli/src".
  // On case-insensitive filesystems (APFS/HFS+ on darwin, NTFS on win32) the
  // comparison is also case-insensitive so that a user-typed lowercase path
  // still matches the real install location.
  if (CLI_SELF_ROOT) {
    const abs = path.resolve(dir);
    const a = CASE_INSENSITIVE_FS ? abs.toLowerCase() : abs;
    const r = CASE_INSENSITIVE_FS ? CLI_SELF_ROOT.toLowerCase() : CLI_SELF_ROOT;
    if (a === r || a.startsWith(r + path.sep)) return;
  }

  // Dot-files to scan (credential sources). This is an explicit allowlist:
  // any dot-name NOT listed here is skipped by the rule below (files AND
  // directories alike — hidden dirs like .git/.vscode/.config are never
  // recursed). Template env files (TEMPLATE_ENV_FILES: .env.example/.sample/
  // .template/.dist) are deliberately OMITTED — they hold placeholders, not
  // live secrets, so a `sk-…` value in them is not a real exposure. Do NOT
  // add a template name here: it would re-introduce the .env.example CRITICAL
  // false positive (opena2a-cli 0.10.8 fresh-user finding).
  const SCAN_DOTFILES = new Set(['.env', '.env.local', '.env.development', '.env.production', '.env.staging', '.env.test']);

  for (const entry of entries) {
    if (entry.name.startsWith('.') && !SCAN_DOTFILES.has(entry.name)) {
      if (entry.isDirectory()) onSkippedDir?.(entry.name);
      continue;
    }

    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) {
        onSkippedDir?.(entry.name);
        continue;
      }
      // The project file's path rule, after the walk's own: it removes only
      // what the walk would otherwise have entered.
      if (skip?.(path.join(dir, entry.name), true)) continue;
      walkFiles(path.join(dir, entry.name), callback, onSkippedDir, skip);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (SKIP_EXTENSIONS.has(ext)) continue;
      if (SKIP_FILENAME_PATTERNS.some(re => re.test(entry.name))) continue;
      if (skip?.(path.join(dir, entry.name), false)) continue;
      // Skip large files (>1MB)
      try {
        const stat = fs.statSync(path.join(dir, entry.name));
        if (stat.size > 1_048_576) continue;
      } catch {
        continue;
      }
      callback(path.join(dir, entry.name));
    }
  }
}

// --- Quick scan (used by init) ---

export async function quickCredentialScan(targetDir: string): Promise<CredentialMatch[]> {
  return (await scanCredentialsWithCoverage(targetDir)).matches;
}

/** What a credential scan found, together with how much it actually read. */
export interface CredentialScanResult {
  matches: CredentialMatch[];
  /** Files the scan opened and read. Zero means nothing under the directory
   *  was examined, so an empty `matches` is not a clean result. */
  filesScanned: number;
  /** Distinct value-and-file pairs that a pattern matched and that were then
   *  dropped as a published example or a placeholder (`example`, `fake`, low
   *  entropy). Counted, never kept. */
  placeholdersSkipped: number;
  /** Names of the folders the walk did not enter (dependency, build, test and
   *  hidden folders), sorted. */
  skippedDirs: string[];
}

export interface CredentialScanOptions {
  /** True for a file the caller wrote itself. Such a file is still scanned
   *  for credentials but is left out of `filesScanned`, so reading it does
   *  not turn "nothing examined" into a clean result. */
  notCounted?: (filePath: string, content: string) => boolean;
  /** The project file's path rule: a path it answers true for is not read. */
  skip?: PathSkip;
}

export async function scanCredentialsWithCoverage(
  targetDir: string,
  options: CredentialScanOptions = {},
): Promise<CredentialScanResult> {
  const matches: CredentialMatch[] = [];
  let filesScanned = 0;
  const seen = new Set<string>();
  const suppressed = new Set<string>();
  const skippedDirs = new Set<string>();
  // Loaded once before the walk so per-value label refinement + catalog
  // detection stay synchronous inside the walkFiles callback.
  const catalog = await loadCanonicalPatterns();
  const isKnownExample = await loadCanonicalAllowlist();
  const knownExampleKeys = await loadKnownExampleKeys();

  walkFiles(targetDir, (filePath) => {
    let content: string;
    try {
      content = fs.readFileSync(filePath, 'utf-8');
    } catch {
      return;
    }
    if (!options.notCounted?.(filePath, content)) filesScanned++;

    const lines = content.split('\n');

    for (const pattern of CREDENTIAL_PATTERNS) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const re = new RegExp(pattern.pattern.source, pattern.pattern.flags);
        let match: RegExpExecArray | null;
        while ((match = re.exec(line)) !== null) {
          const value = match[1] ?? match[0];
          // One placeholder rule for every pattern: a value that announces
          // itself as an example is not an exposure, whatever matched it.
          // Name-gated patterns also get the entropy floor (see
          // isSuppressedCredentialValue).
          if (isSuppressedCredentialValue(value, pattern, knownExampleKeys)) {
            suppressed.add(`${value}:${filePath}`);
            continue;
          }
          const dedupKey = `${value}:${filePath}`;

          if (seen.has(dedupKey)) continue;
          seen.add(dedupKey);

          // Skip if it looks like an env var reference already
          const before = line.slice(0, match.index);
          if (/process\.env\.\w*$/.test(before) ||
            /\$\{?\w*$/.test(before) ||
            /os\.environ\[['"]?\w*$/.test(before) ||
            /getenv\(['"]?\w*$/.test(before)) continue;

          // Refine the catch-all label (CRED-002/CRED-004) against the canonical
          // catalog so a `sk-or-v1-…` / Stripe `sk_live_…` value isn't surfaced
          // as "OpenAI API Key". Specific patterns keep their local label.
          const refined = refineCredentialLabel(pattern.id, value, {
            title: pattern.title,
            envVarPrefix: pattern.envVarPrefix,
            severity: pattern.severity,
          }, catalog);
          const base = refined.envVarPrefix;
          const existing = matches.filter(m => m.envVar.startsWith(base));
          const envVar = existing.length === 0 ? base : `${base}_${existing.length + 1}`;

          matches.push({
            value,
            filePath,
            line: i + 1,
            findingId: pattern.id,
            envVar,
            // The catalog severity when the breadth pass would have reported this
            // same value and the dedup below then dropped it (see refineCredentialLabel).
            severity: refined.severity ?? pattern.severity,
            title: refined.title,
            // Refined prose is present only when the title changed; otherwise
            // keep the local pattern's richer provider-specific copy.
            explanation: refined.explanation ?? pattern.explanation,
            businessImpact: refined.businessImpact ?? pattern.businessImpact,
          });
        }
      }
    }

    // Breadth pass: catch the catalog credential types the local patterns miss
    // (Slack, Stripe, Groq, GitLab, …), deduped against the local matches above
    // so overlapping providers keep their richer local label (#130).
    collectCatalogMatches(lines, filePath, catalog, isKnownExample, seen, matches, suppressed);
  }, (name) => skippedDirs.add(name), options.skip);

  // A value one pattern dropped and another reported is a finding, not a skip.
  let placeholdersSkipped = 0;
  for (const key of suppressed) if (!seen.has(key)) placeholdersSkipped++;

  return { matches, filesScanned, placeholdersSkipped, skippedDirs: [...skippedDirs].sort() };
}

// --- Template env leak posture scan (used by init, NOT by protect) ---

/** A credential-shaped value found inside a template env file. */
export interface TemplateEnvLeak {
  /** Absolute path of the template env file (`.env.example`, …). */
  filePath: string;
  /** 1-indexed line where the credential-shaped value sits. */
  line: number;
  /** Clean provider label (drift-risk parenthetical stripped). */
  title: string;
  /** The pattern id that matched, for provenance. */
  patternId: string;
}

/**
 * Posture scan for credential-shaped values committed inside TEMPLATE env files
 * (`.env.example` / `.sample` / `.template` / `.dist`).
 *
 * The migration scanner (`quickCredentialScan` / `protect`) deliberately does
 * NOT scan these files — a `sk-your-key-here` placeholder is not a migration
 * target and rewriting a template would corrupt it. But a template that carries
 * a value shaped like a REAL credential (an `AKIA…` access key, a `ghp_…`
 * token) is a genuine exposure: onboarding docs routinely say "rename
 * `.env.example` to `.env` and you're done", which activates whatever is there,
 * and the committed template is readable by anyone with repo access. HMA's
 * `secure` scan flags exactly this (CONFIG-004), and the shared corpus manifest
 * ratifies it as `critical`. This function restores that signal to `init`'s
 * lightweight posture score WITHOUT touching the migration path.
 *
 * Precision comes from PATTERN SELECTION plus a placeholder gate, not from
 * scanning value content for the leak: every {@link TEMPLATE_SCAN_PATTERNS}
 * entry is a rigid credential prefix + alnum body (the shape a real key has and
 * a hand-authored placeholder does not), and {@link isTemplateEnvPlaceholder}
 * drops the documentation-placeholder conventions real benign templates use
 * (`EXAMPLE`, `YOUR_KEY`, `SAMPLE`, low-entropy filler). The alnum-only
 * OpenAI/Stripe patterns keep this aligned with HMA's env-file scan so `init`
 * and `secure` agree in direction on a real leak, while `AKIAIOSFODNN7EXAMPLE`
 * (AWS's own docs example) and `AIza…EXAMPLE…` are suppressed rather than
 * shaming a user to "rotate" a non-secret.
 */
export function scanTemplateEnvLeaks(targetDir: string): TemplateEnvLeak[] {
  return scanTemplateEnvLeaksWithCoverage(targetDir).leaks;
}

/** {@link scanTemplateEnvLeaks}, together with how many template files it read. */
export function scanTemplateEnvLeaksWithCoverage(
  targetDir: string,
  options: { skip?: PathSkip } = {},
): { leaks: TemplateEnvLeak[]; filesScanned: number } {
  const leaks: TemplateEnvLeak[] = [];
  let filesScanned = 0;
  const seen = new Set<string>();

  const walk = (dir: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        // Recurse hidden dirs too (a `.config/.env.example` can still leak),
        // but never the version-control store.
        if (entry.name === '.git') continue;
        if (options.skip?.(full, true)) continue;
        walk(full);
        continue;
      }
      if (!entry.isFile() || !TEMPLATE_ENV_FILES.has(entry.name)) continue;
      if (options.skip?.(full, false)) continue;
      let content: string;
      try {
        if (fs.statSync(full).size > 1_048_576) continue;
        content = fs.readFileSync(full, 'utf-8');
        // Defense-in-depth against a stat/read TOCTOU: re-check the read size
        // so a file that grew after statSync still can't blow past the cap.
        if (content.length > 1_048_576) continue;
      } catch {
        continue;
      }
      filesScanned++;
      const lines = content.split('\n');
      for (const pattern of TEMPLATE_SCAN_PATTERNS) {
        for (let i = 0; i < lines.length; i++) {
          const re = new RegExp(pattern.pattern.source, pattern.pattern.flags);
          let match: RegExpExecArray | null;
          while ((match = re.exec(lines[i])) !== null) {
            const value = match[0];
            // Documented placeholder (EXAMPLE/YOUR_KEY/…) or low-entropy filler
            // is not a leak — do not shame the user into rotating a non-secret.
            if (isTemplateEnvPlaceholder(value)) continue;
            const dedupKey = `${value}:${full}`;
            if (seen.has(dedupKey)) continue;
            seen.add(dedupKey);
            leaks.push({
              filePath: full,
              line: i + 1,
              title: pattern.title,
              patternId: pattern.id,
            });
          }
        }
      }
    }
  };

  walk(targetDir);
  return { leaks, filesScanned };
}

// --- Detection coverage ---

/**
 * The number of distinct credential types the protect/init scan looks for:
 * the local `CREDENTIAL_PATTERNS` plus the canonical catalog's breadth pass,
 * counted once per name (case-insensitive) so a provider both lists is not
 * counted twice. With an empty catalog (a degraded install) this is the local
 * pattern count, which is exactly what the scan then covers.
 */
export function credentialTypeCount(catalog: CanonicalCredentialPattern[]): number {
  const names = new Set<string>();
  for (const p of CREDENTIAL_PATTERNS) names.add(p.title.toLowerCase());
  for (const p of catalog) names.add(p.name.toLowerCase());
  return names.size;
}

/**
 * The line protect prints after a migration whose re-scan found nothing.
 * It states what was migrated and how wide detection is, and never claims
 * the source is free of credentials: the scan only finds the types it knows
 * (#270).
 */
export function describeMigrationOutcome(migrated: number, detected: number, typeCount: number): string {
  const noun = detected === 1 ? 'credential' : 'credentials';
  const types = typeCount === 1 ? 'type' : 'types';
  return `Migrated ${migrated} of ${detected} detected ${noun}. ` +
    `Detection covers ${typeCount} credential ${types}; review the source for credentials of other types.`;
}
