# Release readiness: what a release tag on main would meet today

`.github/workflows/release.yml` packs eleven workspaces, reviews every tarball with `scripts/release-artifact-review.mjs`, and publishes the versions npm does not serve yet. The review runs only after a tag is pushed. `scripts/release-readiness.mjs` runs the same review on a tree without a tag and without a token. This page is one run of it on main, with what each line means for a tag pushed on that commit.

It is a measurement of one commit at one time. The registry and the advisories move; run the script again before a tag (see [Run it again](#run-it-again)).

## The run

- Commit: `5d8db092ca059d03ae267ad5e4e238540595aa68`, the change that carries this page's versions, on top of `eca0462f82f4cd05231d52280571c1acd9a5c517`, the tip of `origin/main` when the work started.
- Time (UTC): started 2026-12-28T13:03:52Z, ended 2026-12-28T13:06:43Z.
- Commands: `npm ci`, `npm run build`, `node scripts/release-readiness.mjs --details`. Exit code 1.
- Network: registry.npmjs.org and api.github.com both answered, so no check reads `not measured`. The run was given no token; the advisories were read as the public sees them.
- Machine: Node v26.13.1 and npm 11.20.0 on macOS. The release runs Node 24 on Ubuntu. The release's `review` job also runs on a tree that was installed with `npm ci --ignore-scripts` and not built, where the review compiles the workspace packages the scanner loads; this run was on a built tree.

The script does not run the gates of the release's `build` job that come before the pack: the tagged commit is on main, CI is green on it, and `npm run test` passes.

A run of the same commands on `eca0462f`, before the change (2026-12-28T12:56:48Z to 13:00:06Z, exit code 1), failed on two tarballs and three checks, the same three the run of 2026-12-26 named: `entry-allowlist` on `@opena2a/check-core@0.3.0`, and `version-reuse` and `consumer-closure` on `opena2a-cli@0.10.13`. The first two are mended (see [What was mended in this change](#what-was-mended-in-this-change)).

## The script's lines

Pasted from the run, unedited:

```
@opena2a/shared@0.1.4  npm: not served (publish would publish it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
@opena2a/cli-ui@0.6.0  npm: not served (publish would publish it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
@opena2a/contribute@0.3.0  npm: served (publish would skip it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
@opena2a/ai-classifier@0.1.1  npm: served (publish would skip it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
@opena2a/aim-core@0.2.0  npm: served (publish would skip it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
@opena2a/registry-client@0.2.0  npm: served (publish would skip it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
@opena2a/check-core@0.4.0  npm: not served (publish would publish it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
@opena2a/telemetry@0.3.0  npm: served (publish would skip it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
@opena2a/credential-patterns@0.1.5  npm: not served (publish would publish it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
@opena2a/atx-verify@0.5.0  npm: not served (publish would publish it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=skip credential-scan=pass npm-audit=pass consumer-closure=pass
opena2a-cli@0.11.0  npm: not served (publish would publish it)  review: entry-allowlist=pass no-dotfiles=pass no-test-material=pass no-install-scripts=pass pinned-first-party-deps=pass version-reuse=pass global-install-smoke=pass credential-scan=pass npm-audit=pass consumer-closure=fail
      check consumer-closure: fail
        advisory-states read: published
        note: advisories endpoint for ecolibria/cryptoserve returned 404: {"message":"Not Found","documentation_url":"https://docs.github.com/rest","status":"404"} (canary-only repository)
        examined @opena2a/aicomply@2.2.3 (opena2a-org/aicomply): clean
        examined @opena2a/aim-core@0.2.0 (opena2a-org/opena2a): clean
        examined @opena2a/aim-core@0.1.2 (opena2a-org/opena2a): clean
        examined @opena2a/aim-sdk@1.3.1 (opena2a-org/agent-identity-management): clean
        examined @opena2a/atx-verify@0.3.0 (opena2a-org/opena2a): clean
        examined @opena2a/check-core@0.3.0 (opena2a-org/opena2a): clean
        examined @opena2a/cli-ui@0.6.0 (opena2a-org/opena2a): clean — version not on the registry yet (publish runs after this review); no deprecation notice can exist for it
        examined @opena2a/contribute@0.1.0 (opena2a-org/opena2a): clean
        examined @opena2a/contribute@0.3.0 (opena2a-org/opena2a): clean
        examined @opena2a/credential-patterns@0.1.5 (opena2a-org/opena2a): clean — version not on the registry yet (publish runs after this review); no deprecation notice can exist for it
        examined @opena2a/registry-client@0.1.0 (opena2a-org/opena2a): clean
        examined @opena2a/registry-client@0.2.0 (opena2a-org/opena2a): clean
        examined @opena2a/shared@0.1.4 (opena2a-org/opena2a): clean — version not on the registry yet (publish runs after this review); no deprecation notice can exist for it
        examined @opena2a/telemetry@0.3.0 (opena2a-org/opena2a): clean
        examined @opena2a/telemetry@0.1.2 (opena2a-org/opena2a): clean
        examined ai-trust@0.2.25 (opena2a-org/ai-trust): clean
        examined hackmyagent@0.17.11: DEPRECATED
        examined hackmyagent@0.33.0 (opena2a-org/hackmyagent): ADVISORY-MATCHED
        examined opena2a-cli@0.11.0 (opena2a-org/opena2a): clean — version not on the registry yet (publish runs after this review); no deprecation notice can exist for it
        examined secretless-ai@0.23.0 (opena2a-org/secretless-ai): clean
        advisories read: 12 across 7 repositories (states: published)
        rows: 20 own copies examined, 2 fail, 0 precondition
        FAIL hackmyagent@0.17.11 is deprecated on the registry: "red-team scored jailbreak text 100% resilient and benign text 0%, at exit 0 (opena2a-org/hackmyagent#369). 0.26.0 remove"
        FAIL hackmyagent@0.33.0 inside GHSA-ccp3-g7fv-9cqr (critical, ">= 0.17.11")
release-readiness: 1 of 11 tarball(s) have a check that failed or was not measured; the review job fails on a failed check
```

## What a tag would do today

A tag pushed on this commit publishes nothing. The `review` job reviews all eleven tarballs whichever tag was pushed, fails as a whole when one tarball fails, and `publish` needs `review`. One tarball fails, on one check.

| | Packages | Why |
| --- | --- | --- |
| Would publish | `@opena2a/shared@0.1.4`, `@opena2a/cli-ui@0.6.0`, `@opena2a/check-core@0.4.0`, `@opena2a/credential-patterns@0.1.5`, `@opena2a/atx-verify@0.5.0` | npm does not serve the version and every check passes. They are published only once the one below passes. |
| Would skip | `@opena2a/contribute@0.3.0`, `@opena2a/ai-classifier@0.1.1`, `@opena2a/aim-core@0.2.0`, `@opena2a/registry-client@0.2.0`, `@opena2a/telemetry@0.3.0` | npm serves the version and every check passes. |
| Stands in the way | `opena2a-cli@0.11.0` (`consumer-closure`) | A check fails. npm does not serve `0.11.0`, so `publish` would publish it once the check passes. |

### Since this run: `@opena2a/aim-core@0.3.0`

`@opena2a/aim-core` is raised to `0.3.0` and the CLI's pin moves to it, because the agent type `identity create` takes is stored by `aim-core`, and code under `0.2.0` would never ship. Where this page says `@opena2a/aim-core@0.2.0`, it describes the tree before that. The script was run again on 2026-12-29 for these two packages only:

- `@opena2a/aim-core@0.3.0`: npm does not serve it, so `publish` would publish it, and every check passes.
- `opena2a-cli@0.11.0`: `consumer-closure` still fails, on the same two copies of the scanner, and every other check passes.

The review puts the tarball beside the CLI in place of an unpublished pin only for `dependencies`. `aim-core` is in `optionalDependencies`, which npm leaves out without an error when the version is not served, so until `0.3.0` is published the review's install of the CLI does not hold it, and the pass of `global-install-smoke` says nothing about it. `publish` uploads `aim-core` before the CLI.

## Each check that failed

### `opena2a-cli@0.11.0`: `consumer-closure`

The review examined 20 copies of the project's own packages in a fresh install of the tarball and failed two. Both are copies of the scanner, `hackmyagent`, and both wait for a scanner release that is not published yet. Neither can be mended in this tree today.

`FAIL hackmyagent@0.33.0 inside GHSA-ccp3-g7fv-9cqr (critical, ">= 0.17.11")`. This waits for the scanner pin. Cause: `packages/cli/package.json` pins `hackmyagent` at `0.33.0`. The advisory, published on opena2a-org/hackmyagent on 2026-08-20, gives the range `>= 0.17.11` and names no patched version, so it matches every `hackmyagent` from `0.17.11` on: the `0.33.0` the CLI pins and the `0.33.2` that is the latest on npm (read 2026-12-28). What would have to change: a scanner release the advisory names as patched, then the CLI's pin on it. No pin in this tree passes while the range is open, and the pin is not moved here.

`FAIL hackmyagent@0.17.11 is deprecated on the registry`. This waits for the same scanner release, and then for a release of `ai-trust`. It does not come from the pin itself. Cause: the CLI depends on `ai-trust` with the range `^0.2.23`, which resolves to `ai-trust@0.2.25`; that version depends on `hackmyagent` with the range `^0.17.1`, which resolves to `0.17.11`, a deprecated version. Read on 2026-12-28: every `ai-trust` from `0.2.25` to `0.7.5` asks for `hackmyagent` `^0.17.1`, and the latest, `0.7.6`, asks for `0.23.11`, which is inside the advisory's range. So no range on `ai-trust` passes today. What would have to change: a release of `ai-trust` that depends on the new scanner release, then the CLI's range on it.

The secrets pin (`secretless-ai@0.23.0`) fails no check in this run: the review examined it and found it clean. It stays as it is until the new secrets version is published.

## No check was left unmeasured

Every check has a verdict on every tarball: `pass`, `fail`, or `skip` for `global-install-smoke` on the ten packages that have no bin. A run with no route to the registry or to api.github.com prints `not measured` for the checks that read them and in the `npm:` column, and that is a result to report, not to work around.

## What the skip leaves behind

`publish` skips a version npm serves, and `version-reuse` passes when the dependency set is the one published. For the five packages npm serves (`contribute`, `ai-classifier`, `aim-core`, `registry-client`, `telemetry`), the tarball packed from this tree was compared with the one npm serves, file by file, on 2026-12-28.

| Package | What differs from the version npm serves |
| --- | --- |
| `@opena2a/contribute@0.3.0` | 11 compiled `.js` and `.d.ts` files, 12 `dist` files npm does not have, and the README. |
| `@opena2a/aim-core@0.2.0` | 14 compiled `.js` and `.d.ts` files, the README, `package.json` and a `LICENSE` npm does not have. |
| `@opena2a/registry-client@0.2.0` | 9 compiled `.js` and `.d.ts` files, the README and a `LICENSE` npm does not have. |
| `@opena2a/telemetry@0.3.0` | 6 compiled `.js` and `.d.ts` files, the README, `package.json` and a `LICENSE` npm does not have. |
| `@opena2a/ai-classifier@0.1.1` | No compiled `.js` or `.d.ts` file. The README, `package.json`, the source maps and a `LICENSE` npm does not have. |

The first four changed in their code since the version npm serves, and none of that code ships while they keep their versions. No check fails on it, so the run does not stop for it, and these four versions are not raised in this change. It is a decision to take before the tag: `opena2a-cli@0.11.0` pins `@opena2a/registry-client@0.2.0`, `@opena2a/telemetry@0.3.0` and `@opena2a/aim-core@0.2.0` exactly, so a user who installs it gets the code npm serves under those versions, not the code of this tree. Raising one of them moves the CLI's pin on it too. Of the five, only `telemetry` keeps a changelog; its unreleased section lists what waits.

## What was mended in this change

`@opena2a/check-core`: `entry-allowlist`. The package ships `schemas/finding-v1.schema.json` on purpose. Its README says the file is there for a consumer that does not run JavaScript, its `files` lists `schemas`, and `packages/check-core/src/finding-schema.test.ts` holds both. Such a consumer cannot take the exported `findingV1Schema` object, so the file stays in the package. The smallest change that says so is in the review: `scripts/release-artifact-review.mjs` now admits that one path for that one package. The same file in another package, and any other file under `schemas/`, still fails; `scripts/__tests__/release-review-entry-allowlist.test.mjs` runs the review on a tarball of each kind. Nothing else in the review script changed.

`@opena2a/check-core`: version `0.4.0`. npm serves `0.3.0` with other contents, so the schema and the rest of the unreleased section would never ship under `0.3.0`. The section adds exports, so the middle number goes up. Its entries stand under `0.4.0 — 2026-12-28` in `packages/check-core/CHANGELOG.md`. The scanner asks for `@opena2a/check-core` `0.3.0` exactly, so the lockfile now gives the scanner the `0.3.0` npm serves as its own copy, where it was linked to the workspace before.

`opena2a-cli`: `version-reuse`. The version is `0.11.0`: npm serves `0.10.13` with another set of dependencies, and the unreleased section adds commands and options, so the middle number goes up. The entries stand under `[0.11.0] - 2026-12-28` in the root `CHANGELOG.md`, each as written, below an empty `[Unreleased]` section.

For a tag to go through, in this order: publish the new scanner version and have the advisory name it as patched; publish the new secrets version; publish an `ai-trust` release that depends on the new scanner; move the CLI's two pins and its `ai-trust` range; decide the versions of the four packages under [What the skip leaves behind](#what-the-skip-leaves-behind). Then run the script again.

## Run it again

```bash
npm ci
npm run build
node scripts/release-readiness.mjs --details
```

It publishes nothing and needs no token. Exit 0 means every check passed or does not apply on every tarball; exit 1 means at least one failed or was not measured.
