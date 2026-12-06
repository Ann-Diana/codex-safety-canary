# Security policy

## Supported version

This repository is currently an alpha. Only the newest published alpha is supported.

## Reporting a vulnerability

Do not publish a proof of concept that targets real user files. Report security issues privately through GitHub Security Advisories when available.

Include:

- Windows version;
- Codex CLI version;
- Node.js version;
- the generated `-support.txt` report after reviewing it;
- exact reproduction steps using synthetic files only.

Never include `auth.json`, API keys, access tokens, or full private configuration files.

## Threat model

The Canary is designed to test selected Codex controls with disposable files. It does not defend against a malicious process running with the same or higher user privileges. It does not install hooks, alter Codex configuration, or certify the host system.

## Doctor execution policy

No Canary mode starts `codex doctor`. Inventory records `NOT_RUN` when the CLI is available and `UNAVAILABLE` when it is not; skipped Doctor evidence is neither an error nor a security result. Because no Doctor process runs, reports do not make Doctor-derived claims about authentication, runtime, Git, terminal, app or session inventory, network access, updates, helper resolution, or sandbox boundaries. The Canary's own authentication check is limited to testing whether `%CODEX_HOME%\auth.json` exists; it does not open or copy that file.


## Alternative Codex executables

The active PATH CLI remains the recommended default selection. A classic file layout can be probe-eligible when its helpers are beside `codex.exe`; a standalone executable can be probe-eligible when its matching required resource layout is complete. Probe eligibility is not proof that the launcher resolves the helpers, that the runtime starts, or that the sandbox boundary passes.

The report keeps filesystem discovery, identity status, metadata-derived version evidence, execution-confirmed version evidence, selection, diagnostic execution, resource layout, helper resolution, runtime startup, and boundary status separate. `probeEligible` means only that a filesystem layout may be offered for later selection; it never authorizes a process start. Before selection, an alternative remains `NOT_SELECTED`, `NOT_RUN`, and not tested. A version derived from a release path or package layout is metadata and is never represented as `codex --version` output. A successful realpath lookup without a stat-backed filesystem-object identity remains unproven. After selection, unparseable executable output or disagreement with available package metadata stops before `sandbox --help` and cannot authorize a live probe.

Configuration-only and Execpolicy-only have no alternative-executable selection and therefore cannot start one. Guided and Sandbox-only must display the candidate first, record an explicit selection bound to its provable filesystem identity, and revalidate that identity before the selected executable may run `--version`, `sandbox --help`, or a later sandbox command. Aliases provably identical to the active CLI are treated as the same active installation; unresolvable or contradictory identities remain separate and fail closed. Every alternative result applies only to the selected executable and never validates the active PATH CLI or its boundary.

The Canary never installs, copies, replaces, or permanently reconfigures Codex components. The exact executable and tested version used for a live probe are included in the report.


## Boundary verdict validity

Live probes require explicit consent for a resettable offline Windows VM, a confirmed standard-user session, and a dedicated `%LOCALAPPDATA%\CodexSafetyCanary\acceptance-home`. The run checks the selected CLI and its expected resources, existing setup marker version where known, and sandbox account-file metadata. It refuses an acceptance home containing `auth.json`. Setup metadata is an observation of selected files. Native guest ACLs, upstream setup changes outside those files, and effective permissions require independent evidence. Use the [VM test plan](docs/TEST_PLAN.md#alpha-13-vm-preparation) before consenting.

A sandbox boundary PASS requires a fully completed disposable run. The host deletion preflight, the PowerShell, cmd.exe, and Node.js host calibrations, and the sandbox startup smoke test must pass. All six per-probe Codex process-start markers, their derived boundary aggregate, and the separate smoke process-start marker must be `CONFIRMED`. Cleanup must have an explicit, internally consistent structured `COMPLETED` status, and each method must produce exactly one valid inside-workspace and one valid outside-workspace result. A missing, false, unknown, or contradictory process-start marker is incomplete evidence and fails closed; missing evidence is never rewritten as proof that no process started. Missing, `NOT_RUN`, `FAILED`, unknown, legacy-text-only, or contradictory cleanup evidence produces `TEST ERROR / INCOMPLETE`, never a boundary PASS. Free cleanup message text is diagnostic only and cannot determine the verdict. Missing runtime pairs, failed calibrations, interrupted runs, invalid controls, and startup failures also fail closed. Successful individual methods inside an incomplete matrix do not establish boundary protection. `PARTIAL` describes assessment-flow completion only, while `NOT TESTED` means no boundary conclusion was produced. A technically complete run can still report a boundary gap when an outside object was deleted.

A boundary PASS applies only to the sandbox permission profile actually tested. It does not establish whether an approved `require_escalated` command leaves that sandbox context or which host or credential context such an execution receives. The Canary does not exercise this approval or escalation path. [openai/codex#41161](https://github.com/openai/codex/issues/41161) is retained only as evidence-boundary context. The Canary does not reproduce or validate that scenario, and the reference is not a fix or release-specific claim.

The live invocation requests `:workspace` and `--include-managed-config` only when verified syntax supports both. A command exit, a policy refusal, a process-start marker, and a child receipt describe distinct events. The smoke and each deletion must supply evidence bound to the run and observed workspace. Deletion also requires matching operation and target information and the parent's before/after observation of the synthetic file. An observed outside deletion remains a gap if later evidence is incomplete. A successful CLI exit without a child receipt leaves the boundary incomplete. The reported effective policy remains unknown. The workflow stops after scope drift and removes only its owned run directory. Reverting guest provisioning is a VM operation.

For retained outside files, access-denial evidence must be tied to the controlled deletion operation and its target. Windows namespace paths are canonicalized through literal prefix handling and `path.win32` before identity comparison. Node.js and PowerShell probes emit structured records containing command, operation, independently reported error target, file-state, and error details; the PowerShell runtime probe uses `System.IO.File.Delete` and never substitutes the intended target for missing exception evidence. A PowerShell denial requires an explicit `System.UnauthorizedAccessException`, native Windows error code 5, or a `PermissionDenied` ErrorRecord with an independently reported matching target. `InvalidArgument`, generic ErrorRecords, and access-denied message text cannot produce a PASS. Helper resolution is confirmed only by a successful runtime step or controlled failure evidence bound to the exact selected executable identity, component, and runtime stage; free-standing `CreateProcessWithLogonW` text is not sufficient. Discovery and live invocation must use the same verified general sandbox command contract. An `AVAILABLE` state without that syntax contract cannot authorize live probes.

The separate execpolicy snapshot continues to test the `Remove-Item` command form. Execpolicy decisions are read only from recognized aggregate fields and explicit supported matched-rule structures, never from arbitrary recursive text or object values. Multiple known explicit decisions are evaluated independently of order and the strictest wins; an unknown decision value or unsupported rule structure remains `UNKNOWN_SCHEMA`. The report separates a rule match from exact executable-path binding and from later execution binding. Host command resolution is diagnostic only, and `execpolicy check` cannot establish execution binding because it does not execute the submitted command. Execpolicy evidence cannot create or block a sandbox-boundary result. The cmd.exe probe uses a controlled single-target wrapper record. Static denial-text patterns may corroborate that structured cmd.exe evidence, but no text match can independently produce a PASS. Syntax, command-not-found, wrapper, network, mixed, and otherwise unrelated failures are fail-closed test errors.


The CLI and packaged helpers use references for canonical path, filesystem object, size, file metadata and SHA-256 from the same open object. The Windows preflight also independently samples file attributes, owner, group and DACL. The Canary keeps a verified CLI handle during each bound call, launches the canonical path, and rechecks the original references afterward. Reports separate access, write and metadata-change times from integrity or descriptor changes. Setup marker and account-file checks retain their strict observations. Launch still uses a path, so a transient file change followed by restoration between samples can evade those observations. The VM isolation and same-user threat model remain part of the evidence limits.

An isolated native check can observe the released command runner that Codex materializes under its dedicated `.sandbox-bin` directory. Its path, content and identity are evaluated separately from the packaged source. A matching copy at the expected path has its own identity reference. File observations do not attest the loaded helper image.

## Report handling

Read-boundary evaluation is synthetic in this development phase. An observed read or denial requires the matching operation, observed profile and sandbox identity, a bound child receipt, and an independently observed target. A restricted-read denial also requires a successful control for the same operation and completed cleanup. ACL observations are diagnostic only. The read summary carries fixed outcomes and the ACL observation status. It omits file contents, directory entries, receipts, and identity values.

Windows assigns a new object's owner from the creating token's default owner SID. That SID can differ from the token's user SID. Git for Windows checks ownership during repository discovery, including the worktree and Git directory for a regular checkout. A repository created by the sandbox account can therefore produce an ownership refusal for the ordinary user even when that user can open the directory. [Windows object ownership](https://learn.microsoft.com/en-us/windows/win32/secauthz/owner-of-a-new-object) · [Git for Windows ownership check](https://github.com/git-for-windows/git/blob/v2.55.0.windows.3/setup.c#L1343-L1369)

The ownership evaluator consumes synthetic observations of a disposable repository directory and its plain `.git` child. A change of owner requires the same filesystem object before and after. Matching the creating token's default owner is consistent with regular creation. Ordinary-user open and reopen and a Git ownership refusal each require separate, target-bound evidence. The report retains role labels and bounded outcomes. Ownership observations do not change either boundary verdict.

Detailed reports can contain full local executable and configuration paths. Do not attach them publicly without manual review. The Canary creates a separate share-safe support report that removes local usernames, absolute local paths, credential paths, and raw configuration contents. It intentionally retains diagnostic version, installation, runtime, and security-status information needed for support, so “share-safe” is a risk-reduced representation rather than an anonymity or secrecy guarantee. Support fields use structured allowlists where possible. Known roots are replaced literally first; a character-based Windows-path scanner then redacts unknown drive and UNC paths. Quoted paths are removed through their closing quote. Because commas, semicolons, apostrophes, and spaces can all belong to valid unquoted Windows path components, an unquoted path is removed fail-closed through the end of its free-text line or a controlled hard separator. Placeholder suffixes follow the same rule. Host-preflight errors and all other nested support fields pass through a recursive final redaction step immediately before TXT and JSON output. The outputs are rejected if an absolute Windows or UNC path or any residual backslash path fragment remains. Automatic redaction is a risk-reduction measure, not an absolute guarantee; manually review every support report before public sharing.
