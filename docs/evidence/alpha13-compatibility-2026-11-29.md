# Alpha 13 compatibility investigation – 2026-11-29

The investigation below records the Alpha 12 baseline and the resulting Alpha 13 proposals. Native `0.172.0` acceptance belongs to the exact Alpha 13 candidate and follows the [VM test plan](../TEST_PLAN.md#alpha-13-vm-preparation).

## Scope and baseline

- Coordination intake: `CANARY-2026-09-23-01`.
- Repository baseline: public `main` commit `e41e3a6d3c27ad154c7847f59db2392c3dacc96d` in a separate detached worktree.
- The existing local checkpoint `b35832adea4ce7a52a8bfe2b30601db7c9db942d` was not changed or used as the product baseline.
- Canary version: `0.1.0-alpha.12`.
- Host context used for the completed test pass: Windows normal user and Node.js `v24.19.0`.

No Codex installation, PATH entry, user or machine configuration, managed requirement, host ACL, authentication state, or product version was changed.

## Installed CLI evidence

The active PATH executable reported `codex-cli 0.151.0`. Its SHA-256 was `cf68265897197ac5f3bff6a10c168eec159842b353129726da5e3ed6b91ef0f4`; the bytes matched the existing `0.151.0` standalone release under `CODEX_HOME`.

Filesystem inventory and identity-bound `--version` diagnostics found these additional local candidates:

- an npm package with metadata version `0.160.1`; it was not executed;
- a per-user app bundle reporting `0.167.0-alpha.3.2`, SHA-256 `4b3286e35d7fe866c6b0eb3f07d7a4cdb5e96489576170dfd6b3a15aa1c67382`;
- a packaged desktop bundle reporting `0.171.0-alpha.13.2`, SHA-256 `2a1ec3f1dd463fd30224be4c0c67d3fe83d3d863a3d7539ccad366952436d2aa`;
- standalone release directories for `0.145.0` and `0.151.0`.

No discovered or PATH-resolved executable was the stable `codex-cli 0.172.0`. The two non-PATH executables above were started only with `--version` after their SHA-256 identities were rechecked. They were not selected for sandbox or resume testing.

The active `0.151.0` help exposed the generic Windows `sandbox` command with an explicit permission profile, working directory, managed-config inclusion, sandbox-state input, readable-root input, and network-disable input. It also exposed structured `execpolicy check` options. These help results describe only that active executable and do not establish `0.172.0` compatibility or enforcement.

## A – Alpha-12 baseline

Partially evidenced:

- `npm run check`: PASS.
- `npm test` inside the Codex file sandbox: 219 passed, 9 failed, 1 skipped. Every failure was an `EPERM` while the test attempted to create its synthetic symlink or junction.
- The unchanged suite was repeated outside the Codex file sandbox only after a guard confirmed that the process was not an administrator: 229 passed, 0 failed, 0 skipped.
- `git diff --check` before this documentation diff: PASS.

Verification of the proposed compatibility diff:

- focused upstream-fixture tests: 11 passed, 0 failed;
- complete suite as a guarded non-administrator outside the Codex file sandbox: 231 passed, 0 failed, 0 skipped;
- syntax check and `git diff --check`: PASS.

Blocked or not tested:

- Stable CLI `0.172.0` capability and installation mapping: BLOCKED because that exact version was not installed.
- Model-free Windows sandbox acceptance: NOT TESTED. The target executable was absent, and no separate live-probe consent was used.
- No Canary configuration, execpolicy, sandbox, or report run was represented as `0.172.0` evidence.

## B – Permission-profile precedence

Source review confirms that openai/codex#47464 reports silent widening in `0.156.0` when a legacy `sandbox_mode` request is combined with managed permission-profile selection and a wider managed `default_permissions`. The upstream issue remained open during this investigation.

Current configuration documentation keeps the syntaxes separate: `sandbox_mode` pairs with `allowed_sandbox_modes`, while permission-profile deployments pair `allowed_permission_profiles` with managed `default_permissions`; `default_permissions` must not be combined with `sandbox_mode` or `sandbox_workspace_write`.

Empirical result for `0.172.0`: BLOCKED. There was no exact target executable, no reviewed injection seam for a disposable managed requirements source, and no live write-probe consent. Diagnostic text or an exit code alone was therefore not treated as enforcement evidence.

## C – Resume

Source review confirms that openai/codex#62194 was merged and that the `0.172.0` release notes state that `codex exec resume` restores saved sandbox permissions, working directory, and workspace roots unless explicitly overridden.

Empirical result: BLOCKED. Stable `0.172.0` was unavailable, and the separate model/network/authentication authorization required by the coordination issue was not present. The installed `0.171.0-alpha.13.2` desktop bundle was not substituted for the optional stable `0.171.0` pre-fix comparison. No session was created or resumed and no write operation was attempted.

## Consolidated review

GitHub identified [`0.172.0` as the latest stable release](https://github.com/openai/codex/releases/latest) on 2026-11-29. The follow-up filesystem and package inventory found the same active path and binary hash. The two previously identified app bundle hashes also matched. No stable `0.172.0` was found in the checked installations. No CLI was started in this follow-up. The active `0.151.0` binary had neither required helper beside it. Byte equality with the standalone binary leaves filesystem-object identity and runtime helper loading to be established separately.

The `0.172.0` tag retains Windows direct-sandbox command forwarding and the execpolicy checker. Its sandbox parser also has a maintenance subcommand. The Canary currently expects one exact `Usage:` line. Native Windows help output, usable arguments, bundle layout, and execpolicy JSON still need checking against the exact installed executable. The direct-sandbox path resolves the named profile in its own configuration context. Its invocation must be scoped explicitly when assessing managed requirements. [Tagged CLI parser and tests](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/cli/src/main.rs#L473), [tagged direct-sandbox code](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/cli/src/debug_sandbox.rs#L219), [configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference).

### Upstream status and Canary relevance

The local relevance below is a static assessment at the Alpha 12 base. Open issues record reported behavior. A release note can establish that a change shipped in that release. It cannot establish local enforcement.

| Upstream | Verified source status | Canary relevance |
| --- | --- | --- |
| [#47464](https://github.com/openai/codex/issues/47464) | Open. Legacy read-only request under managed profile selection reported on Windows CLI `0.156.0`. | Needs review (5). The inventory reads selected config values and the deletion run requests its own profile. Effective managed selection on the target CLI is unmeasured. |
| [#62194](https://github.com/openai/codex/pull/62194) | Merged. Saved permissions, CWD and workspace-root restoration shipped in [`0.172.0`](https://github.com/openai/codex/releases/tag/rust-v0.172.0). | Outside the Canary execution path. Local Resume acceptance remains a separate development task. |
| [#64027](https://github.com/openai/codex/issues/64027) | Open. The legacy override was reported on Linux App Server `0.172.0`. | Outside the Canary execution path. The Linux report supplies no native Windows CLI result. |
| [#56996](https://github.com/openai/codex/issues/56996) | Open. Historical and orphaned sandbox ACEs reported on a Windows installation with prior sandbox use. | Needs review (1). An existing guest's provisioning history matters. A new Canary run directory and its cleanup establish nothing about persisted host permissions. |
| [#58107](https://github.com/openai/codex/issues/58107) | Open. The reporter observed Low Integrity state after provisioning failure in the Windows app. The component that changed the label was not established. | Needs review (2). A tool startup error can end the measurement while upstream side effects remain. The Canary has no host rollback contract. |
| [#63140](https://github.com/openai/codex/issues/63140) | Open. An ordinary host user's file could be created but could not be reopened. The inheritance explanation remains a hypothesis. | Needs review (3). The deletion calibration and smoke do not establish ordinary-user access after provisioning. |
| [#42184](https://github.com/openai/codex/issues/42184) | Closed as completed. No linked fix version was established. A later VS Code extension report is a separate observation. | Needs review (4). The deletion matrix has no read-enforcement coverage. Exact native backend and supported read-profile evidence are needed for a Read-Deny claim. |
| [#42172](https://github.com/openai/codex/issues/42172) | Closed as a duplicate of #43881. The report describes exit zero without a successful shell operation. | The reported `exec` surface is outside Canary. The evidence failure is covered by the new synthetic exit-zero case. |
| [#43881](https://github.com/openai/codex/issues/43881) | Open. Windows tool refusal before execution was reported on `0.153.4`. | The reported `exec` surface is outside Canary. A policy refusal and a started child's target-bound filesystem denial have different evidence. |
| [#41933](https://github.com/openai/codex/pull/41933) | Merged and listed in [`0.153.0`](https://github.com/openai/codex/releases/tag/rust-v0.153.0). Configured diagnostic labels were separated from filesystem-aware runtime resolution. | Relevant to wording in the report. A configured label supplies no operation evidence. |

The review order prioritizes persistent permission changes, failed provisioning and ordinary-user access before unmeasured read or profile behavior. No upstream issue is claimed as a locally reproduced vulnerability.

### Existing and added test coverage

- Existing tests cover alternative executable selection and rebinding, help and resource diagnostics, helper and runner startup evidence, unknown execpolicy schemas, method-specific target-bound denial, complete method pairs, missing or foreign process markers, cleanup and consistent reports.
- The added help test rejects maintenance-only help even when profile and CWD options are present. The added producer-to-report test keeps configuration, rule matches and CLI exit zero separate from the actual operation. With the child operation missing, the detailed and support reports show `TEST ERROR / INCOMPLETE`. A complete synthetic run provides the comparison.
- The expanded runner-failure test checks one invocation, zero fallback selections, no deletion records and one cleanup call for the declared disposable run. It exercises the report and CLI control flow with injected responses. It provides no provisioning or ACL observation.
- The existing #47464/#62194 fixtures document evidence cases. They do not exercise upstream configuration resolution or Resume. The fail-closed replay, observed CWD/roots and provision-state controls below require product work and their own tests.

The follow-up `npm test` run passed 233/233 with no skips on Windows and Node.js `v24.19.0`. It used a confirmed non-administrator token outside the Codex file sandbox to permit the existing synthetic junction fixtures. The upstream-fixture check passed 11/11, and the focused core, CLI and documentation checks passed 5/5. `npm run check` and `git diff --check` passed. The worktree is still detached at the Alpha 12 base with local documentation and tests. The existing checkpoint checkout was clean at `b35832adea4ce7a52a8bfe2b30601db7c9db942d`.

### Proposed Alpha 13 product changes

1. **Require a bound preflight before any live operation.** In [`getCodexInventory`, `detectSandboxCommandContract` and `runSandboxProbes`](../../lib/core.mjs), the [launcher](../../bin/codex-safety-canary.mjs), [CLI](../../lib/cli-flow.mjs) and [wrapper](../../tools/invoke-codex.ps1), reuse the focused checkpoint work for absolute executable/host binding, diagnostic CWD and tri-state elevation. The Alpha 12 elevation check collapses failure into the same value as standard-user evidence, and its wrapper has a bare-command fallback. Require a positive standard-user observation and the same executable, version, resource binding and supported command contract before each relevant invocation. Match only runtime forms shown by verified help with command forwarding, profile and CWD support. Route unknown help to inventory-only. Distinguish configured values, requested scope and observed effective scope, including whether managed requirements belong to the assessment. Keep fields unknown when the invocation supplies no effective-state evidence.
2. **Bound upstream setup and own the disposable run from allocation.** In `runSandboxProbes` and the common Guided/Sandbox-only cleanup path, require an approved setup scope before any invocation that can provision. A present helper or setup marker proves inventory only. Stop before sandbox startup if a host calibration fails. Stop after unexpected provisioning, a helper/runner failure or binding drift. Use one cleanup owner with a verified disposable root and structured outcomes on partial allocation, preflight and later failures. Preserve failure evidence alongside cleanup status. Leave recovery of persistent OS state to the VM snapshot or upstream maintenance. The `0.172.0` [release](https://github.com/openai/codex/releases/tag/rust-v0.172.0) includes a provisioning-diagnostics change and a Windows backend SDK migration. Neither establishes rollback or stable helper resolution on the target installation.
3. **Derive the boundary verdict once from bound operation evidence.** `classifySandboxProbe`, `createBoundaryProbeRecord`, `deriveSandboxRuntimeObservation` and `summarizeAssessment` should share the validation contract used by console and the four reports. The Alpha 12 summary checks the matrix and CLI markers but consumes preclassified verdicts. It also derives runtime readiness from a completion status even when the smoke evidence is absent. Start from the raw-state, calibration and tested-scope validation in checkpoint `b35832ad`. Require unique, step-bound child observations, canonical verified execution and target scope, operation evidence, independent target state and consistent denial/exit fields. Reject missing or conflicting records and preserve a separately substantiated outside deletion as a gap. Verify old incomplete records fail closed and retain the existing report vocabulary. Routine tests should inject results and filesystem faults at the adapter boundary.

Using only a help/version compatibility patch would preserve the underlying reporting and setup risks. Adopting the entire checkpoint would bring unrelated refactoring and asset changes into this release. A focused integration of the existing controls plus the remaining setup and evidence changes is the recommended scope. If the supported runtime or provisioning scope cannot be established, defer live support for that configuration.

### Native acceptance and release decision

One approval can cover providing or installing the official verified stable CLI **inside an isolated, resettable Windows VM**, authorizing the standard-user model-free native acceptance and its explicitly bounded setup effects, and the required guest network access for obtaining the release. Use the exact candidate commit and tree. Record download provenance, executable/version/installation and helper identity, native help and execpolicy results, the smoke and the `:workspace` deletion matrix. Observe ordinary-user access and security descriptors on disposable guest resources before and after setup and the run. Keep Read-Deny evidence separate on a supported configuration. If a separate fixed-version Resume development test is included, scope any required model, test authentication and network use in the same approval and record its own results.

The release remains on hold pending the product changes, exact-candidate tests and native evidence. Managed legacy conflicts and the Linux App Server report remain qualified by upstream and synthetic evidence. Any retained compatibility claim needs proof for the relevant entry point. The previous native `0.151.0` evidence stays historical.
