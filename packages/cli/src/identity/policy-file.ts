/**
 * Reads the capability policy file `opena2a identity policy --file` loads.
 *
 * A YAML file and a JSON file go through one check, so the same policy
 * written in either format is the same policy once loaded. The check is
 * exact: a file holding anything this reader does not know (a key it has no
 * name for, a value of the wrong kind, a rule without a capability) is
 * refused whole. Skipping the part that was not understood is how a rule
 * loses the list of plugins it was written for and comes to apply to all of
 * them, so nothing is skipped and nothing is guessed.
 */

import * as yaml from 'js-yaml';
import { printable } from '../util/printable.js';

export type PolicyAction = 'allow' | 'deny';

export interface PolicyRule {
  capability: string;
  action: PolicyAction;
  /** The plugins the rule is for. Absent: the rule is for every plugin. */
  plugins?: string[];
}

export interface Policy {
  version: string;
  defaultAction: PolicyAction;
  rules: PolicyRule[];
}

export type PolicyFileFormat = 'json' | 'yaml';

/** Why a policy file was refused, in one line that is safe to print. */
export class PolicyFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyFileError';
  }
}

const POLICY_KEYS: readonly string[] = ['version', 'defaultAction', 'rules'];
const RULE_KEYS: readonly string[] = ['capability', 'action', 'effect', 'plugins'];

/** The format a policy file is read as, by its extension; null for any other. */
export function policyFileFormat(filePath: string): PolicyFileFormat | null {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.json')) return 'json';
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'yaml';
  return null;
}

/**
 * The policy a file holds. Throws PolicyFileError when the text does not
 * parse or holds anything other than a policy; it never returns part of one.
 */
export function parsePolicyFile(content: string, format: PolicyFileFormat): Policy {
  return toPolicy(format === 'json' ? parseJson(content) : parseYaml(content));
}

function parseJson(content: string): unknown {
  try {
    return JSON.parse(content) as unknown;
  } catch (err) {
    throw new PolicyFileError(`not valid JSON: ${oneLine(err instanceof Error ? err.message : String(err))}`);
  }
}

function parseYaml(content: string): unknown {
  try {
    // Every scalar is read as text, the way aim-core reads the stored policy,
    // so a name such as `yes` or `123` is the name that was written. This
    // schema has no merge keys and no tagged types; js-yaml itself refuses a
    // repeated key and a second document.
    return yaml.load(content, { schema: yaml.FAILSAFE_SCHEMA });
  } catch (err) {
    if (err instanceof yaml.YAMLException) {
      const line = err.mark ? ` (line ${err.mark.line + 1})` : '';
      throw new PolicyFileError(`not valid YAML: ${oneLine(err.reason)}${line}`);
    }
    throw new PolicyFileError(`not valid YAML: ${oneLine(err instanceof Error ? err.message : String(err))}`);
  }
}

function toPolicy(value: unknown): Policy {
  if (!isMapping(value)) {
    throw new PolicyFileError('the file must hold one mapping with the keys version, defaultAction and rules');
  }
  refuseUnknownKeys(value, POLICY_KEYS, 'the policy');

  // A file with no rules key has no rules. A rules key with nothing under it
  // (or with a mapping) is not a list, and is not taken for an empty one.
  const rules: unknown = hasOwn(value, 'rules') ? value.rules : [];
  if (!Array.isArray(rules)) {
    throw new PolicyFileError('rules must be a list of rules (write "rules: []" for none)');
  }

  return {
    version: hasOwn(value, 'version') ? toVersion(value.version) : '1',
    defaultAction: hasOwn(value, 'defaultAction') ? toAction(value.defaultAction, 'defaultAction') : 'deny',
    rules: rules.map((rule: unknown, index: number) => toRule(rule, `rule ${index + 1}`)),
  };
}

function toVersion(value: unknown): string {
  if (typeof value === 'string' && value !== '') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  throw new PolicyFileError('version must be text or a number');
}

function toRule(value: unknown, where: string): PolicyRule {
  if (!isMapping(value)) {
    throw new PolicyFileError(`${where} must be a mapping with the keys capability and action`);
  }
  refuseUnknownKeys(value, RULE_KEYS, where);

  const capability: unknown = hasOwn(value, 'capability') ? value.capability : undefined;
  if (typeof capability !== 'string' || capability === '') {
    throw new PolicyFileError(`${where}: capability must be text that is not empty, for example "db:read"`);
  }

  // aim-core reads `effect` where a rule has no `action`, so both spell the
  // same thing here; a rule that gives both and has them disagree says two
  // things, and is refused.
  const hasAction = hasOwn(value, 'action');
  const hasEffect = hasOwn(value, 'effect');
  if (!hasAction && !hasEffect) {
    throw new PolicyFileError(`${where}: action must be "allow" or "deny"`);
  }
  const action = toAction(hasAction ? value.action : value.effect, `${where}: ${hasAction ? 'action' : 'effect'}`);
  if (hasAction && hasEffect && toAction(value.effect, `${where}: effect`) !== action) {
    throw new PolicyFileError(`${where}: action and effect disagree; give one of them`);
  }

  const rule: PolicyRule = { capability, action };
  if (hasOwn(value, 'plugins')) rule.plugins = toPlugins(value.plugins, where);
  return rule;
}

function toAction(value: unknown, where: string): PolicyAction {
  if (value === 'allow' || value === 'deny') return value;
  throw new PolicyFileError(`${where} must be "allow" or "deny"`);
}

function toPlugins(value: unknown, where: string): string[] {
  if (!Array.isArray(value)) {
    throw new PolicyFileError(`${where}: plugins must be a list of plugin names`);
  }
  // aim-core applies a rule with an empty list to every plugin. A list that
  // names nobody does not say that, so the file has to: by leaving the key out.
  if (value.length === 0) {
    throw new PolicyFileError(
      `${where}: plugins must name at least one plugin (leave the key out for a rule that applies to every plugin)`,
    );
  }
  return value.map((plugin: unknown) => {
    if (typeof plugin !== 'string' || plugin === '') {
      throw new PolicyFileError(`${where}: each entry of plugins must be a plugin name, as text that is not empty`);
    }
    return plugin;
  });
}

function refuseUnknownKeys(value: Record<string, unknown>, known: readonly string[], where: string): void {
  const unknown = Object.keys(value).find((key) => !known.includes(key));
  if (unknown !== undefined) {
    throw new PolicyFileError(`${where} has the unknown key ${quoted(unknown)}; the keys it may have are ${known.join(', ')}`);
  }
}

/** A plain mapping: an object that is neither null nor a list. */
function isMapping(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Whether the mapping itself carries the key, whatever its prototype holds. */
function hasOwn(value: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(value, key);
}

/** A key from the file, cut to a length and made safe to print. */
function quoted(key: string): string {
  const shown = oneLine(key);
  return JSON.stringify(shown.length > 40 ? `${shown.slice(0, 40)}...` : shown);
}

/** Text from the file or its parser on one terminal line, without control characters. */
function oneLine(text: string): string {
  return printable(text.replace(/\s+/g, ' ')).trim();
}
