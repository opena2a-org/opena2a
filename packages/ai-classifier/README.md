# @opena2a/ai-classifier

Sorts a package into a trust-relevance tier from its name and, when the caller has it, the package type the OpenA2A Registry stores for the package. The tier tells a caller whether the package is an AI package (an MCP server, an A2A agent, a skill, an AI tool or an LLM), a general-purpose library, or one the classifier cannot place.

The classifier is one synchronous function over two lists that ship inside the package. It looks nothing up: the caller supplies the registry package type, and the classifier only compares strings.

## Install

The package is published to npm; its `package.json` does not mark it private.

```sh
npm install @opena2a/ai-classifier
```

Its `package.json` states no Node.js version requirement. The package is an ES module and has no runtime dependencies.

## Usage

```ts
import { classify, isAiTrustScope, isHmaRoute, tierLabel } from "@opena2a/ai-classifier";

const result = classify({ name: "express", packageType: "library" });
const label: string = tierLabel(result.tier);

if (isAiTrustScope(result)) {
  // result.tier is "native": AI trust verification applies.
} else if (isHmaRoute(result)) {
  // result.tier is "unrelated": a general-purpose library.
} else {
  // result.tier is "unknown": say so and let the user decide.
}
```

## Input

`classify` takes one object, a `ClassifyInput`.

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | The package name, compared exactly and with its case kept. |
| `packageType` | no | The package type the registry stores for the package, when the caller knows it. |

## Result

`classify` returns a `ClassificationResult`.

| Field | Required | Meaning |
|---|---|---|
| `tier` | yes | One of the four tiers below. |
| `reasons` | yes | An array of `ReasonTag` values. It is empty in every result of this version. |
| `reasoning` | yes | A short sentence in English for people to read; do not parse it. |

## Tiers

| Tier | `tierLabel` | `isAiTrustScope` | `isHmaRoute` | When `classify` returns it |
|---|---|---|---|---|
| `"native"` | `"AI package"` | yes | no | `packageType` is one of `AI_NATIVE_PACKAGE_TYPES`. |
| `"adjacent"` | `"AI-adjacent"` | no | no | Never in this version. The tier is declared for general-purpose packages that sit inside an agent's trust boundary, and no rule assigns it yet. |
| `"unrelated"` | `"library"` | no | yes | `packageType` is `LIBRARY_PACKAGE_TYPE`, or the name is on the allowlist. |
| `"unknown"` | `"unknown"` | no | no | Nothing above matched. |

## How a package is classified

`classify` stops at the first rule that matches.

1. `packageType` is one of `AI_NATIVE_PACKAGE_TYPES` (`"mcp_server"`, `"a2a_agent"`, `"skill"`, `"ai_tool"`, `"llm"`): the tier is `"native"`, whatever the name.
2. `packageType` is `LIBRARY_PACKAGE_TYPE` (`"library"`): the tier is `"unrelated"`.
3. The name is in `UNRELATED_PACKAGE_NAMES`, or starts with one of `UNRELATED_SCOPE_PREFIXES` (`"@types/"`, `"@typescript-eslint/"`, `"@babel/"`, `"@rollup/"`, `"@vitejs/"`, `"@webpack/"`): the tier is `"unrelated"`. This rule also applies when `packageType` holds a value the first two rules do not know.
4. Otherwise the tier is `"unknown"`. A package is never called `"unrelated"` on a guess.

The names of rule 3 are listed in [src/unrelated-names.ts](./src/unrelated-names.ts): well-known npm and PyPI utilities, frameworks and build, test and lint tools.

### Examples

Each row is an input, written as JSON, with the `tier` and the `reasoning` that `classify` returns for it.

| Input | `tier` | `reasoning` |
|---|---|---|
| `{"name":"@modelcontextprotocol/server-filesystem","packageType":"mcp_server"}` | `"native"` | Registered as mcp_server in the OpenA2A Registry |
| `{"name":"lodash","packageType":"llm"}` | `"native"` | Registered as llm in the OpenA2A Registry |
| `{"name":"express","packageType":"library"}` | `"unrelated"` | Registered as a general-purpose library |
| `{"name":"chalk"}` | `"unrelated"` | Recognized as a general-purpose library (chalk) |
| `{"name":"@types/node"}` | `"unrelated"` | Recognized as a general-purpose library (@types/node) |
| `{"name":"lodash","packageType":"framework"}` | `"unrelated"` | Recognized as a general-purpose library (lodash) |
| `{"name":"Lodash"}` | `"unknown"` | No registry classification or allowlist match |
| `{"name":"openai"}` | `"unknown"` | No registry classification or allowlist match |
| `{"name":"custom-agent-runtime","packageType":"framework"}` | `"unknown"` | No registry classification or allowlist match |

## Reference

Every export of the entry point, [src/index.ts](./src/index.ts).

Functions:

- `classify` — returns the `ClassificationResult` of a `ClassifyInput` by the rules above.
- `isAiTrustScope` — tells whether a result's tier is `"native"`, the one tier AI trust verification applies to.
- `isHmaRoute` — tells whether a result's tier is `"unrelated"`, the tier of general-purpose libraries.
- `tierLabel` — gives the short label of a tier for output to people, as in the table of tiers.
- `isNativeType` — tells whether a package type is one of `AI_NATIVE_PACKAGE_TYPES`; false when none is given.
- `isLibraryType` — tells whether a package type is `LIBRARY_PACKAGE_TYPE`.
- `isKnownUnrelatedName` — tells whether a name matches rule 3 above.

Constants:

- `AI_NATIVE_PACKAGE_TYPES` — the read-only set of package types that make a package `"native"`.
- `LIBRARY_PACKAGE_TYPE` — the package type of a general-purpose library, `"library"`.
- `UNRELATED_PACKAGE_NAMES` — the read-only set of names that are `"unrelated"` by exact match.
- `UNRELATED_SCOPE_PREFIXES` — the scope prefixes that make every name starting with one `"unrelated"`.

Types:

- `Tier` — the union of the four tier values.
- `ReasonTag` — the union of tags reserved for saying why a package is `"adjacent"`: `"llm_client"`, `"mcp_transport"`, `"credential_handler"`, `"crypto_primitive"`, `"prompt_loader"`, `"ai_framework"` and `"agent_runtime"`. No function of this version sets one.
- `ClassificationResult` — the object `classify` returns, described under Result.
- `ClassifyInput` — the object `classify` takes, described under Input.

## Network and files

The package makes no network request, downloads nothing and reads no file. Its source imports only its own modules and uses nothing beyond the ECMAScript standard library.

## Tests

The behaviour described here is exercised by [src/classify.test.ts](./src/classify.test.ts), and this page is held to the source by [ai-classifier-readme.test.ts](../cli/__tests__/repo/ai-classifier-readme.test.ts).

## License

Apache-2.0. See [LICENSE](./LICENSE).
