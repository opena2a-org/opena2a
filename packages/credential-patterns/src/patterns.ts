/**
 * @opena2a/credential-patterns — canonical credential regex catalog for OpenA2A tools.
 *
 * Pure relocation of secretless-ai's pattern catalog so secretless-ai (PR 2) and
 * hackmyagent (PR 3) consume one source of truth. Add new patterns here, not in
 * downstream tools — duplicating regexes was the drift source behind issue #64.
 *
 * ORDERING RULE: More specific prefixes (e.g. sk-ant-, sk-proj-, sk-or-v1-)
 * MUST precede catch-all patterns (e.g. openai-legacy sk-[a-zA-Z0-9]{48,})
 * because scanners break on first match.
 */

export interface CredentialPattern {
  id: string;
  name: string;
  regex: RegExp;
  envPrefix: string;
  category?: string;
}

/**
 * Negative lookahead placed directly after a token prefix whose body takes
 * `_` and `-`: the run after the prefix must not be two or more lowercase
 * words joined by `-` or `_`, a kebab-case or snake-case name such as a file
 * name that holds the prefix (`<prefix>rotation-runbook-for-the-team.md`).
 * The run is read to its end, so the match cannot stop early to get past it.
 * A token is random base62 or base64url text: a body of 20 such characters
 * with no capital letter and no digit comes up about once in fifteen million,
 * and less often as the body grows, so real tokens still match. One run of
 * letters with no separator is not a name and still matches.
 *
 * The run is read for at most 255 characters, the longest file name common
 * file systems allow, so a line that repeats a prefix stays linear-time; a
 * longer lowercase run is matched as before. The literal prefix stays first
 * in the source, so `CREDENTIAL_PREFIX_QUICK_CHECK` still extracts it.
 */
const NOT_A_WORD_RUN = '(?!(?=[a-z_-]{1,255}(?![a-zA-Z0-9_-]))[-_]*[a-z]+[-_]+[a-z])';

/**
 * Words at which the AWS access key ID body stops once it is past 20
 * characters, the length of every key AWS issues today: the next `AKIA`, and
 * each `PLACEHOLDER_INDICATORS` entry written in the body's alphabet. Kept
 * equal to that list by a test (PLACEHOLDER_INDICATORS is declared below the
 * catalog, so it cannot be read here).
 */
const AWS_ACCESS_STOP_WORDS = ['AKIA', 'EXAMPLE', 'PLACEHOLDER', 'XXX', 'FAKE', 'DUMMY', 'SAMPLE', 'TODO'];

/**
 * One body character of an AWS access key ID past its 20th character, taken
 * only when no stop word covers it: no stop word begins at it or in the
 * characters just before it and runs on to it. The body therefore ends where
 * the first such word begins, or at 20 characters when a word begins inside
 * the first 20 and runs past them, which is where the 20-character pattern
 * ended. So a word glued after a key (`AKIA<16 characters>EXAMPLE`, or a key
 * ending `F` then `AKE`) stays outside the match, as it did, and the key is
 * reported whether or not the caller passes the pattern to `isKnownExample`;
 * and a key glued after an example key (`AKIA…EXAMPLE` then `AKIA…`) is a
 * match of its own, as it was.
 */
const AWS_ACCESS_TAIL_CHAR = `(?<!${AWS_ACCESS_STOP_WORDS.map(w => `(?=${w})[0-9A-Z]{0,${w.length - 1}}`).join('|')})[0-9A-Z]`;

export const CREDENTIAL_PATTERNS: CredentialPattern[] = [
  // ── AI/ML (category: ai-ml) ──────────────────────────────────────────
  { id: 'anthropic', name: 'Anthropic API Key', regex: /sk-ant-api\d{2}-[a-zA-Z0-9_-]{20,}/, envPrefix: 'ANTHROPIC_API_KEY', category: 'ai-ml' },
  { id: 'openai-proj', name: 'OpenAI Project Key', regex: /sk-proj-[a-zA-Z0-9]{20,}/, envPrefix: 'OPENAI_API_KEY', category: 'ai-ml' },
  { id: 'openrouter', name: 'OpenRouter API Key', regex: /sk-or-v1-[a-zA-Z0-9]{48,}/, envPrefix: 'OPENROUTER_API_KEY', category: 'ai-ml' },
  { id: 'openai-legacy', name: 'OpenAI Legacy Key', regex: /sk-[a-zA-Z0-9]{48,}/, envPrefix: 'OPENAI_API_KEY', category: 'ai-ml' },
  { id: 'groq', name: 'Groq API Key', regex: /gsk_[a-zA-Z0-9]{20,}/, envPrefix: 'GROQ_API_KEY', category: 'ai-ml' },
  { id: 'replicate', name: 'Replicate API Token', regex: /r8_[a-zA-Z0-9]{20,}/, envPrefix: 'REPLICATE_API_TOKEN', category: 'ai-ml' },
  { id: 'huggingface', name: 'Hugging Face Token', regex: /hf_[a-zA-Z0-9]{20,}/, envPrefix: 'HUGGING_FACE_HUB_TOKEN', category: 'ai-ml' },
  { id: 'perplexity', name: 'Perplexity API Key', regex: /pplx-[a-zA-Z0-9]{48,}/, envPrefix: 'PERPLEXITY_API_KEY', category: 'ai-ml' },
  { id: 'fireworks', name: 'Fireworks AI Key', regex: /fw_[a-zA-Z0-9]{20,}/, envPrefix: 'FIREWORKS_API_KEY', category: 'ai-ml' },

  // ── Cloud Providers (category: cloud) ─────────────────────────────────
  // AWS access key ID: the IAM API gives AccessKeyId a length of 16 to 128
  // characters (https://docs.aws.amazon.com/IAM/latest/APIReference/API_AccessKey.html),
  // so `AKIA` and 12 to 124 more. Keys issued today are 20 characters; up to
  // there the body is read as before, and past it the body stops at a
  // placeholder word or the next `AKIA` (see AWS_ACCESS_TAIL_CHAR).
  { id: 'aws-access', name: 'AWS Access Key', regex: new RegExp(`AKIA[0-9A-Z]{12,16}(?:${AWS_ACCESS_TAIL_CHAR}){0,108}`), envPrefix: 'AWS_ACCESS_KEY_ID', category: 'cloud' },
  { id: 'aws-sts', name: 'AWS STS Temporary Key', regex: /ASIA[0-9A-Z]{16}/, envPrefix: 'AWS_ACCESS_KEY_ID', category: 'cloud' },
  // AWS secret access key: 40-char [A-Za-z0-9/+] with NO prefix, so it must be
  // name-gated or it floods on every base64 blob/hash. The credential NAME is
  // matched first and the VALUE is captured in group 1 (a forward scan — a
  // variable-width lookbehind was measured >50ms on adversarial input). Two name
  // anchors, both ending in `key`: `aws … secret|private … key`, and the
  // AWS-specific full phrase `secret[_ ]access[_ ]key` (catches JS-SDK
  // `secretAccessKey` and Terraform `secret_access_key` with no nearby `aws`).
  // The `key` token rejects `aws secretsmanager arn:` / etag false positives.
  // Consumers that need just the value read match[1]; `.replace`-based maskers
  // over-mask the name token (fail-safe). The `wJalr…EXAMPLEKEY` docs value
  // (which contains EXAMPLE) and `xxx`/`example`/… placeholders are caught by
  // PLACEHOLDER_INDICATORS, so isKnownExample suppresses them.
  { id: 'aws-secret', name: 'AWS Secret Access Key', regex: /(?:aws.{0,16}(?:secret|private).{0,16}key|secret[_\s.-]?access[_\s.-]?key)["'\s]*[:=]+>?\s*["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/i, envPrefix: 'AWS_SECRET_ACCESS_KEY', category: 'cloud' },
  { id: 'gcp-service-account', name: 'GCP Service Account JSON', regex: /"type"\s*:\s*"service_account"/, envPrefix: 'GOOGLE_APPLICATION_CREDENTIALS', category: 'cloud' },
  { id: 'digitalocean', name: 'DigitalOcean PAT', regex: /dop_v1_[a-f0-9]{64}/, envPrefix: 'DIGITALOCEAN_TOKEN', category: 'cloud' },
  { id: 'heroku', name: 'Heroku API Key', regex: new RegExp(`HRKU-${NOT_A_WORD_RUN}[a-zA-Z0-9_-]{30,}`), envPrefix: 'HEROKU_API_KEY', category: 'cloud' },
  { id: 'fly-io', name: 'Fly.io Token', regex: new RegExp(`fo1_${NOT_A_WORD_RUN}[a-zA-Z0-9_-]{20,}`), envPrefix: 'FLY_API_TOKEN', category: 'cloud' },
  { id: 'netlify', name: 'Netlify PAT', regex: /nfp_[a-zA-Z0-9]{40,}/, envPrefix: 'NETLIFY_AUTH_TOKEN', category: 'cloud' },
  // Azure Storage account keys are 512-bit (https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage):
  // base64 of 64 bytes is 88 characters ending in `==`. The 44-character shape
  // ending in one `=` (32 bytes) is the Service Bus and Event Hubs
  // SharedAccessKey. Both are live, so the value is 43 key characters, any
  // further key characters, then one or two `=`. `{43}` followed by an open
  // run matches exactly what `{43,}` would, and keeps the exact-length
  // quantifier that consumers read as a fixed-structure signal when scoring
  // confidence.
  { id: 'azure', name: 'Azure Key', regex: /(?:AccountKey|SharedAccessKey|azure[_-]?(?:storage|key|account))\s*[=:]\s*[a-zA-Z0-9+/]{43}[a-zA-Z0-9+/]*={1,2}/i, envPrefix: 'AZURE_API_KEY', category: 'cloud' },
  { id: 'supabase', name: 'Supabase Service Key', regex: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9_-]{50,}/, envPrefix: 'SUPABASE_SERVICE_ROLE_KEY', category: 'cloud' },

  // ── Communication (category: communication) ───────────────────────────
  // Slack (https://docs.slack.dev/authentication/tokens): bot tokens begin
  // `xoxb-`, user tokens `xoxp-`, and the last dash-separated segment is the
  // secret. The page does not state how many numeric groups precede it; user
  // tokens issued today carry three, bot tokens two, so a third is optional.
  // It does state the secret length has changed before (6 or 10 characters
  // for user tokens created before August 2016, 32 since), so the secret is a
  // floor, not a pinned length. `{24}` plus open run is `{24,}` written with
  // an exact quantifier (see azure).
  { id: 'slack', name: 'Slack Token', regex: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-(?:[0-9]{10,13}-)?[a-zA-Z0-9]{24}[a-zA-Z0-9]*/, envPrefix: 'SLACK_TOKEN', category: 'communication' },
  { id: 'slack-webhook', name: 'Slack Webhook URL', regex: /hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[a-zA-Z0-9]{24}/, envPrefix: 'SLACK_WEBHOOK_URL', category: 'communication' },
  { id: 'slack-app', name: 'Slack App Token', regex: /xapp-[0-9]+-[A-Z0-9]+-[0-9]+-[a-z0-9]+/, envPrefix: 'SLACK_APP_TOKEN', category: 'communication' },
  { id: 'telegram-bot', name: 'Telegram Bot Token', regex: /[0-9]{8,10}:[A-Za-z0-9_-]{35}/, envPrefix: 'TELEGRAM_BOT_TOKEN', category: 'communication' },
  { id: 'discord-bot', name: 'Discord Bot Token', regex: /[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,}/, envPrefix: 'DISCORD_BOT_TOKEN', category: 'communication' },
  { id: 'discord-webhook', name: 'Discord Webhook URL', regex: /discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+/, envPrefix: 'DISCORD_WEBHOOK_URL', category: 'communication' },
  { id: 'twilio', name: 'Twilio API Key', regex: /SK[0-9a-fA-F]{32}/, envPrefix: 'TWILIO_API_KEY', category: 'communication' },
  { id: 'sendgrid', name: 'SendGrid Key', regex: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/, envPrefix: 'SENDGRID_API_KEY', category: 'communication' },

  // ── Developer Platforms (category: developer) ─────────────────────────
  // GitHub token prefixes (https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats):
  // ghp_ personal, gho_ OAuth, ghu_ GitHub App user access, ghs_ installation,
  // ghr_ refresh. GitHub states tokens "will likely increase in length" and
  // that integrators should "plan to support tokens up to 255 characters"
  // (https://github.blog/changelog/2021-03-04-authentication-token-format-updates/),
  // so 36 is a floor. `{36}` plus open run is `{36,}` with an exact quantifier
  // (see azure).
  { id: 'github-pat', name: 'GitHub Token', regex: /ghp_[a-zA-Z0-9]{36}[a-zA-Z0-9]*/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'github-fine', name: 'GitHub Fine-Grained PAT', regex: /github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'github-oauth', name: 'GitHub OAuth Token', regex: /gho_[a-zA-Z0-9]{36}[a-zA-Z0-9]*/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'github-app', name: 'GitHub App Installation Token', regex: /ghs_[a-zA-Z0-9]{36}[a-zA-Z0-9]*/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'github-user-to-server', name: 'GitHub App User Access Token', regex: /ghu_[a-zA-Z0-9]{36}[a-zA-Z0-9]*/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'github-refresh', name: 'GitHub Refresh Token', regex: /ghr_[a-zA-Z0-9]{36,}/, envPrefix: 'GITHUB_TOKEN', category: 'developer' },
  { id: 'gitlab', name: 'GitLab PAT', regex: new RegExp(`glpat-${NOT_A_WORD_RUN}[a-zA-Z0-9_-]{20,}`), envPrefix: 'GITLAB_TOKEN', category: 'developer' },
  { id: 'gitlab-pipeline', name: 'GitLab Pipeline Trigger', regex: /glptt-[a-f0-9]{40,}/, envPrefix: 'GITLAB_TOKEN', category: 'developer' },
  { id: 'gitlab-runner', name: 'GitLab Runner Token', regex: new RegExp(`GR1348941${NOT_A_WORD_RUN}[a-zA-Z0-9_-]{20,}`), envPrefix: 'GITLAB_TOKEN', category: 'developer' },
  { id: 'npm', name: 'npm Access Token', regex: /npm_[a-zA-Z0-9]{36}/, envPrefix: 'NPM_TOKEN', category: 'developer' },
  { id: 'pypi', name: 'PyPI API Token', regex: /pypi-(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)[A-Za-z0-9_-]{50,}/, envPrefix: 'PYPI_API_TOKEN', category: 'developer' },
  { id: 'dockerhub', name: 'Docker Hub PAT', regex: new RegExp(`dckr_pat_${NOT_A_WORD_RUN}[a-zA-Z0-9_-]{20,}`), envPrefix: 'DOCKER_TOKEN', category: 'developer' },
  { id: 'bitbucket', name: 'Bitbucket App Password', regex: /ATBB[a-zA-Z0-9]{32,}/, envPrefix: 'BITBUCKET_TOKEN', category: 'developer' },

  // ── Payment (category: payment) ───────────────────────────────────────
  { id: 'stripe-test', name: 'Stripe Test Key', regex: /sk_test_[0-9a-zA-Z]{24,}/, envPrefix: 'STRIPE_SECRET_KEY', category: 'payment' },
  { id: 'stripe-restricted', name: 'Stripe Restricted Key', regex: /rk_live_[0-9a-zA-Z]{24,}/, envPrefix: 'STRIPE_RESTRICTED_KEY', category: 'payment' },
  { id: 'stripe', name: 'Stripe Live Key', regex: /sk_live_[0-9a-zA-Z]{24,}/, envPrefix: 'STRIPE_SECRET_KEY', category: 'payment' },
  { id: 'stripe-webhook', name: 'Stripe Webhook Secret', regex: /whsec_[a-zA-Z0-9]{32,}/, envPrefix: 'STRIPE_WEBHOOK_SECRET', category: 'payment' },
  { id: 'square', name: 'Square API Key', regex: /sq0[a-z]{3}-[a-zA-Z0-9_-]{22,}/, envPrefix: 'SQUARE_ACCESS_TOKEN', category: 'payment' },
  // Square access tokens: the traditional access token example at
  // https://developer.squareup.com/docs/oauth-api/receive-and-manage-tokens
  // begins `EAAA` and is 64 characters. `EAAA` is also four ordinary base64
  // characters, so the token must stand alone: no base64 or base64url
  // character on either side. That keeps image data in a `data:` URI and
  // `sha512-` integrity strings out; it also means an unquoted value directly
  // after `=` (`SQUARE_ACCESS_TOKEN=EAAA...`) is not matched, while a quoted
  // one, or one after `:`, a space or `Bearer `, is. The lookbehind sits after
  // the literal (equivalent to a leading one) so the quick-check still derives
  // `EAAA`. Square's JWT access tokens (`eyJ...`) are not matched here.
  { id: 'square-access-token', name: 'Square Access Token', regex: /EAAA(?<![A-Za-z0-9+/_=-]EAAA)[a-zA-Z0-9_-]{60}(?![A-Za-z0-9+/_=-])/, envPrefix: 'SQUARE_ACCESS_TOKEN', category: 'payment' },

  // ── Database (category: database) ─────────────────────────────────────
  // Connection strings flag only when they embed a secret: a userinfo password
  // (user:pass@ / :pass@ — and for redis, any single userinfo token, since
  // pre-ACL Redis has no usernames) or a password=/pwd=/sslpassword= query
  // param. A credential-free URI (postgresql://localhost/db — the canonical MCP
  // server layout) is topology, not a credential exposure. Character classes
  // exclude quotes and commas so a match can never cross a JSON string boundary
  // on minified content, and every run is length-bounded so a line stuffed with
  // scheme literals stays linear-time (both adversarially verified).
  // The user/password classes additionally exclude $ { } | ; so an
  // env-var-interpolated password (postgres://app:${DB_PASSWORD}@db — the
  // recommended secure shape) and markdown-table/compound-env lines never read
  // as literal secrets; hosts keep $ { } (an interpolated HOST next to a real
  // password must still flag). Redis carves out the literal `default@` — the
  // standard Redis 6+ ACL username — from its single-token rule.
  { id: 'mongodb', name: 'MongoDB Connection String', regex: /mongodb(?:\+srv)?:\/\/(?:[^\s:@\/"',${}|;]{0,64}:[^\s@"',${}|;]{1,256}@[^\s"',]{1,512}|[^\s"']{0,512}[?&](?:password|pwd|sslpassword)=[^\s&"'${}]{1,256})/i, envPrefix: 'MONGODB_URI', category: 'database' },
  { id: 'postgres', name: 'PostgreSQL Connection String', regex: /postgres(?:ql)?:\/\/(?:[^\s:@\/"',${}|;]{0,64}:[^\s@"',${}|;]{1,256}@[^\s"',]{1,512}|[^\s"']{0,512}[?&](?:password|pwd|sslpassword)=[^\s&"'${}]{1,256})/i, envPrefix: 'DATABASE_URL', category: 'database' },
  { id: 'mysql', name: 'MySQL Connection String', regex: /mysql:\/\/(?:[^\s:@\/"',${}|;]{0,64}:[^\s@"',${}|;]{1,256}@[^\s"',]{1,512}|[^\s"']{0,512}[?&](?:password|pwd|sslpassword)=[^\s&"'${}]{1,256})/i, envPrefix: 'DATABASE_URL', category: 'database' },
  { id: 'redis', name: 'Redis Connection String', regex: /rediss?:\/\/(?:(?:[^\s:@\/"',${}|;]{0,64}:)?(?!default@)[^\s@"',${}|;]{1,256}@[^\s"',]{1,512}|[^\s"']{0,512}[?&](?:password|pwd|sslpassword)=[^\s&"'${}]{1,256})/i, envPrefix: 'REDIS_URL', category: 'database' },

  // ── Auth & Crypto (category: auth) ────────────────────────────────────
  { id: 'google', name: 'Google API Key', regex: /AIza[0-9A-Za-z_-]{35}/, envPrefix: 'GOOGLE_API_KEY', category: 'auth' },
  { id: 'google-oauth', name: 'Google OAuth Access Token', regex: /ya29\.[a-zA-Z0-9_-]{50,}/, envPrefix: 'GOOGLE_ACCESS_TOKEN', category: 'auth' },
  { id: 'pem-private-key', name: 'PEM Private Key', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/, envPrefix: 'PRIVATE_KEY', category: 'auth' },
  { id: 'firebase-fcm', name: 'Firebase FCM Server Key', regex: /AAAA[a-zA-Z0-9_-]{7}:[a-zA-Z0-9_-]{140,}/, envPrefix: 'FIREBASE_SERVER_KEY', category: 'auth' },

  // ── Monitoring (category: monitoring) ──────────────────────────────────
  { id: 'newrelic', name: 'New Relic API Key', regex: /NRAK-[A-Z0-9]{27}/, envPrefix: 'NEW_RELIC_API_KEY', category: 'monitoring' },
  { id: 'newrelic-insight', name: 'New Relic Insights Key', regex: /NRIQ-[A-Z0-9]{27,}/, envPrefix: 'NEW_RELIC_API_KEY', category: 'monitoring' },
  { id: 'sentry', name: 'Sentry Auth Token', regex: /sntrys_[a-zA-Z0-9]{40,}/, envPrefix: 'SENTRY_AUTH_TOKEN', category: 'monitoring' },
  { id: 'grafana', name: 'Grafana Cloud API Key', regex: /glc_[a-zA-Z0-9_+/]{32,}=*/, envPrefix: 'GRAFANA_API_KEY', category: 'monitoring' },
  { id: 'linear', name: 'Linear API Key', regex: /lin_api_[a-zA-Z0-9]{40,}/, envPrefix: 'LINEAR_API_KEY', category: 'monitoring' },
];

/**
 * Quick-check regex: if a line contains ${VAR} but no credential prefix, skip it.
 * Auto-generated from pattern prefixes so it stays in sync as patterns are added.
 */
export const CREDENTIAL_PREFIX_QUICK_CHECK = new RegExp(
  CREDENTIAL_PATTERNS.map(p => {
    const src = p.regex.source;
    // Extract leading literal prefix (up to first quantifier or alternation)
    const m = src.match(/^([a-zA-Z0-9_\-.+:/]{3,})/);
    if (!m) return null;
    // A trailing X? quantifier makes the last extracted char optional
    // (rediss? must yield 'redis', not 'rediss') — trim it, or the
    // quick-check would exclude lines the real pattern matches.
    const lit = src[m[1].length] === '?' ? m[1].slice(0, -1) : m[1];
    return lit.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  })
  .filter(Boolean)
  // Deduplicate prefixes (e.g. multiple sk- patterns)
  .filter((v, i, a) => a.indexOf(v) === i)
  .join('|')
);

/**
 * Known example/placeholder credentials used in documentation and tutorials.
 * These are NOT real secrets and should be excluded from scan results.
 */
export const KNOWN_EXAMPLE_KEYS = new Set([
  // AWS (official docs)
  // Access keys: from IAM User Guide / SigV4 references.
  'AKIAIOSFODNN7EXAMPLE',
  'AKIAI44QH8DHBEXAMPLE',
  // Secret access key paired with AKIAIOSFODNN7EXAMPLE in the canonical
  // AWS docs example. Source verified 2026-05-21 against
  // docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
  // ("Access keys consist of two parts: an access key ID (for example,
  // AKIAIOSFODNN7EXAMPLE) and a secret access key (for example,
  // wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY).") Closes #127 item 4 (AWS leg).
  'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  // OpenAI (from docs)
  'sk-proj-abc123',
]);

/**
 * Substrings that indicate a credential is a placeholder, not a real secret.
 * Case-insensitive check against the matched credential value.
 */
export const PLACEHOLDER_INDICATORS = [
  'example', 'placeholder', 'your_', 'your-', 'insert_', 'insert-',
  'xxx', 'XXXX', 'test_key', 'test_secret', 'fake',
  'dummy', 'sample', 'replace_me', 'change_me', 'todo', '<your',
  'not-a-real', 'not_a_real', 'just-for-testing', 'supabase-demo',
];

/** File patterns that should never be read by AI tools */
export const SECRET_FILE_PATTERNS: string[] = [
  '.env',
  '.env.local',
  '.env.development',
  '.env.production',
  '.env.staging',
  '*.key',
  '*.pem',
  '*.p12',
  '*.pfx',
  '*.crt',
  '.aws/credentials',
  '.ssh/*',
  '.docker/config.json',
  '.git-credentials',
  '.npmrc',
  '.pypirc',
  '*.tfstate',
  '*.tfvars',
  'secrets/',
  'credentials/',
  '.opena2a/secretless-ai/',
];

/** Config files that may contain hardcoded secrets */
export const CONFIG_FILES = [
  'config.json', 'config.yaml', 'config.yml',
  '.env', '.env.local',
  'package.json', 'mcp.json', '.mcp.json', '.mcp/config.json',
  'CLAUDE.md',
  '.openclaw/config.json', '.moltbot/config.json',
  'openclaw.json', 'moltbot.json',
  '.cursor/mcp.json', '.vscode/mcp.json', '.windsurf/mcp.json',
  '.claude/settings.json', '.claude/settings.local.json',
  '.cursor/settings.json',
  '.github/copilot-instructions.md',
  // Nanobot variants
  '.nanobot/config.json', 'nanobot.yaml', 'nanobot.yml',
  // Docker/containers
  'docker-compose.yml', 'docker-compose.yaml', 'docker-compose.override.yml',
  // Terraform
  'terraform.tfvars', 'terraform.tfvars.json',
  // Other AI tools
  '.codeium/config.json', '.tabnine/config.json',
  // Kubernetes
  'kubeconfig.yaml', '.kube/config',
];

/** Source file extensions to scan for hardcoded credentials */
export const SOURCE_FILE_EXTENSIONS = new Set([
  '.js', '.jsx', '.mjs', '.cjs',
  '.ts', '.tsx', '.mts', '.cts',
  '.py',
  '.go',
  '.java',
  '.rb',
  '.rs',
  '.cs',
  '.php',
  '.swift',
  '.kt', '.kts',
  '.scala',
  '.sh', '.bash', '.zsh',
]);

/** Directories to skip when walking source files */
export const SOURCE_SKIP_DIRS = new Set([
  'node_modules', '.git', '.svn', '.hg',
  'vendor', 'dist', 'build', 'out', '.next',
  '__pycache__', '.venv', 'venv', 'env',
  '.tox', '.mypy_cache', '.pytest_cache',
  'target', 'bin', 'obj',
  '.gradle', '.maven',
  'coverage', '.nyc_output',
]);
