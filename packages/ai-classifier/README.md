# @opena2a/ai-classifier

Sorts a package into a trust-relevance tier (`"native"`, `"adjacent"`, `"unrelated"` or `"unknown"`) from its name and, when known, the `package_type` the OpenA2A Registry stores for it. It is for OpenA2A trust tooling that has to tell AI packages apart from general-purpose libraries.

## Install

The package is published to npm (its package.json does not mark it `private`):

```sh
npm install @opena2a/ai-classifier
```

It is an ES module only (its package.json sets `type` to `module`), with no CommonJS build. Its package.json has no `engines` field, so it states no Node.js version.

## Usage

```ts
import { classify, isAiTrustScope, isHmaRoute, tierLabel } from "@opena2a/ai-classifier";

const result = classify({ name: "express", packageType: "library" });
// { tier: "unrelated", reasons: [], reasoning: "Registered as a general-purpose library" }

console.log(tierLabel(result.tier)); // library

if (isAiTrustScope(result)) {
  // tier is "native"
} else if (isHmaRoute(result)) {
  // tier is "unrelated"
}
```

## Input

`classify` takes one `ClassifyInput` object:

- `name` — the package name, for example `@modelcontextprotocol/server-filesystem` or `chalk`.
- `packageType` — optional; the `package_type` the Registry stores for the package, for example `"mcp_server"` or `"library"`.

## Result

`classify` returns a `ClassificationResult` object:

- `tier` — one of `"native"`, `"adjacent"`, `"unrelated"`, `"unknown"`.
- `reasons` — a list of reason tags; `classify` always returns it empty (`[]`) in this version.
- `reasoning` — a short sentence for people to read, not to parse.

## How `classify` decides

The first rule that matches wins:

1. `packageType` is one of `"mcp_server"`, `"a2a_agent"`, `"skill"`, `"ai_tool"`, `"llm"`: the tier is `"native"` and `reasoning` is `Registered as <packageType> in the OpenA2A Registry`.
2. `packageType` is `"library"`: the tier is `"unrelated"` and `reasoning` is `"Registered as a general-purpose library"`.
3. `name` is on the built-in list of general-purpose libraries (an exact match, such as `chalk` or `typescript`) or starts with one of the prefixes `@types/`, `@typescript-eslint/`, `@babel/`, `@rollup/`, `@vitejs/`, `@webpack/`: the tier is `"unrelated"` and `reasoning` is `Recognized as a general-purpose library (<name>)`.
4. Anything else, including a `packageType` value not named above: the tier is `"unknown"` and `reasoning` is `"No registry classification or allowlist match"`.

So a `packageType` given by the Registry wins over the name, and a name that is not on the list comes back `"unknown"`, never `"unrelated"`. `classify` never returns the tier `"adjacent"`: the type holds it for a later release, and today such packages come back `"unknown"`.

## Tiers and labels

| Tier | `tierLabel` | `isAiTrustScope` | `isHmaRoute` |
|---|---|---|---|
| `"native"` | `"AI package"` | true | false |
| `"adjacent"` | `"AI-adjacent"` | false | false |
| `"unrelated"` | `"library"` | false | true |
| `"unknown"` | `"unknown"` | false | false |

HMA is HackMyAgent, the tool the source names for scanning packages that are not AI-specific.

## Network and files

None. The package makes no network request, reads no file and downloads nothing: the package types, the name list and the prefixes are constants compiled into it, and every function is synchronous.

## Reference

Every export of the entry point, `src/index.ts`:

- `classify(input: ClassifyInput): ClassificationResult` — sorts a package into a tier by the rules above.
- `isAiTrustScope(result: ClassificationResult): boolean` — is true only when the tier is `"native"`.
- `isHmaRoute(result: ClassificationResult): boolean` — is true only when the tier is `"unrelated"`.
- `tierLabel(tier: Tier): string` — gives the short label of a tier shown in the table above.
- `Tier` — the type of a tier: `"native" | "adjacent" | "unrelated" | "unknown"`.
- `ReasonTag` — the type of a reason tag: `"llm_client" | "mcp_transport" | "credential_handler" | "crypto_primitive" | "prompt_loader" | "ai_framework" | "agent_runtime"`; `classify` returns none of them yet.
- `ClassificationResult` — the type of what `classify` returns, described under Result.
- `ClassifyInput` — the type of what `classify` takes, described under Input.
- `AI_NATIVE_PACKAGE_TYPES` — the set of `package_type` values that make a package `"native"`.
- `LIBRARY_PACKAGE_TYPE` — the `package_type` value `"library"`, which makes a package `"unrelated"`.
- `isNativeType(packageType?: string): boolean` — is true when the value is in `AI_NATIVE_PACKAGE_TYPES`.
- `isLibraryType(packageType?: string): boolean` — is true when the value equals `LIBRARY_PACKAGE_TYPE`.
- `UNRELATED_PACKAGE_NAMES` — the set of npm and PyPI package names that `classify` treats as general-purpose libraries.
- `UNRELATED_SCOPE_PREFIXES` — the list of name prefixes that `classify` treats as general-purpose libraries.
- `isKnownUnrelatedName(name: string): boolean` — is true when the name is in `UNRELATED_PACKAGE_NAMES` or starts with a prefix in `UNRELATED_SCOPE_PREFIXES`.

## Tests

The rules above are tested in `src/classify.test.ts`. This page is checked against the source by `packages/cli/__tests__/repo/ai-classifier-readme.test.ts`.

## License

Apache-2.0; see [LICENSE](LICENSE).
