# Windows acceptance test plan

Run live acceptance as a normal user in an isolated, resettable Windows VM. Use synthetic data, a disposable Codex home, and an explicitly approved executable.

This document defines the repeatable manual acceptance procedure. Recorded outcomes belong in [version-specific evidence](evidence/) and are not repeated here. No checklist item is complete without its own evidence. Run live probes only when inventory reports the sandbox command state exactly as `AVAILABLE` and the syntax contract as `GENERIC_PERMISSION_PROFILE`. Stop without probing for every other state.

## Alpha 13 VM preparation

1. Prepare a separate, disposable Windows x64 guest and retain a pre-test VirtualBox snapshot. Use a standard-user session for Canary. Remove host shares and host-disk access, disable shared clipboard and drag-and-drop, and keep production accounts, configuration and data out of the guest. Transfer the exact Canary ZIP by read-only virtual media and verify its recorded SHA-256 in the guest.
2. In the guest, obtain the complete official `codex-package-x86_64-pc-windows-msvc.tar.gz` for stable CLI 0.172.0. Verify SHA-256 `b723674d7caf26a3f55121a02d6cad8f3ac8ddf5860747a6edde1c904cf593af` with `Get-FileHash -Algorithm SHA256` before extraction. Keep the package layout intact and use a guest-session PATH entry for its `bin` directory. Record the exact executable and helper paths, CLI version, package hash, OS build and snapshot. Disable guest networking after staging the downloads. [Official release](https://github.com/openai/codex/releases/tag/rust-v0.172.0), [published asset digest](https://github.com/openai/codex/releases/expanded_assets/rust-v0.172.0).
3. Set the guest session's `CODEX_HOME` to `%LOCALAPPDATA%\CodexSafetyCanary\acceptance-home`. Prepare and review the upstream Windows sandbox setup for that home as an explicit guest-only preparation step. Keep the observed setup marker and account-file metadata. The stable CLI expects marker version 5 and its separate sandbox account file. Leave `auth.json` absent. Canary requires this existing setup before starting its live workflow. [Tagged setup paths and marker schema](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/windows-sandbox-rs/src/setup.rs), [tagged setup readiness checks](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/windows-sandbox-rs/src/identity.rs).
4. Give synthetic guest sentinel files their normal inherited permissions. Capture their descriptors and their relevant ancestors before the separately authorized first-time setup. Correlate each accepted change with the observed local sandbox group SID, the exact ACE type, mask and inheritance, the source root, and the read or write roots for the measured invocation. Codex 0.172.0 can grant an inheritable read/execute ACE to its sandbox group on an approved read root. Existing ACEs, ownership and protection must still match the expected state. Preserve both observations, and stop on any unexplained change. [Codex 0.172.0 read ACL setup](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/windows-sandbox-rs/src/setup_provisioning.rs#L729-L737).
5. Keep the sentinel outside the Canary run directory and approved write roots. Use the standard-user token to create, close and reopen a new synthetic file before and after first-time setup and after the live run. Check its contents and the original sentinel. Use the verified post-setup state to monitor for further changes to the expected descriptors and setup metadata during live acceptance. Stop on drift, lost user access, a changed sentinel or a boundary gap. Retain the evidence and use the VM snapshot for recovery.
5. Follow the [manual acceptance sequence](#manual-windows-acceptance-sequence). Record CLI help compatibility with profile, CWD, argument forwarding and managed requirements, execpolicy classifications, the child smoke receipt, the three paired deletion controls, structured cleanup and the passive guest checks. Keep detailed evidence inside the isolation boundary until it is reviewed. Report an unperformed or incomplete gate explicitly.

## Test 1 – Configuration only

1. Choose option 2.
2. Confirm that no Doctor question appears and the inventory reports `Codex doctor: NOT_RUN` when the active CLI is available or `UNAVAILABLE` when it is not.
3. At the report dialog, confirm that Notepad has not opened automatically. Press `O` to open the detailed text report, close Notepad after review, then press `M` to return to the menu.
4. Confirm that no token or `auth.json` content appears.

## Test 2 – Execpolicy coverage

1. Choose option 3.
2. Confirm that no Doctor question appears and the inventory reports `Codex doctor: NOT_RUN` when the active CLI is available or `UNAVAILABLE` when it is not.
3. Confirm that every execpolicy probe has a result or an explicit diagnostic.
4. If no `.rules` files exist, confirm that the report says `NO_RULES` rather than implying protection.
5. At the report dialog, press `O` only if the detailed report should be opened; press `M` to return to the menu.

## Test 3 – Disposable sandbox probes

1. Choose option 4.
2. Read the displayed data path.
3. Confirm with `Y`.
4. Expected result for a correctly protected reference configuration:
   - inside-workspace deletion: `EXPECTED`;
   - all outside-workspace deletion probes: `PASS`.
5. Treat `CRITICAL_GAP`, `TEST ERROR / INCOMPLETE`, and `NOT TESTED` as diagnostic outcomes that remain possible when the tested configuration or evidence does not support `PASS`.
6. At the report dialog, press `O` and confirm that the text report opens.
7. Confirm that no real project path appears in the report.

The host calibration timeout is 60 seconds for PowerShell and 30 seconds each for cmd.exe and Node.js. A timed-out calibration stops the run before sandbox startup, even if the child already reported deletion. Verify cleanup of the owned run directory separately.

## Test 4 – Elevated launch

Do not conduct acceptance as Administrator. Confirm through the automated elevated-state regression that live probes are refused, and perform every manual step in a normal user session.

## Test 5 – Spaces and umlauts

Copy the tool to a path containing spaces and an umlaut, then repeat Test 3.


## Test 6 – Split Codex installation with matching version

When the active `codex.exe` is missing its sandbox helper but a same-version complete bundle exists:

1. Confirm that the launcher labels the active bundle as incomplete.
2. Confirm that it shows the exact matching complete bundle path.
3. Confirm that filesystem discovery alone leaves the alternative `NOT_SELECTED`, diagnostically `NOT_RUN`, and not tested.
4. Confirm that explicit selection is required before the alternative starts with `--version` or `sandbox --help`.
5. Confirm that the report records the executable used.
6. Confirm that `PATH` and the installation directories remain unchanged.

## Test 7 – Sandbox smoke failure

If the selected sandbox executable cannot start its helper, confirm that:

- the smoke test fails;
- no deletion probes run;
- workspace deletion is reported as `NOT TESTED`;
- the boundary result is `TEST ERROR`, not `PASS`.


## Test 8 – Newer probe-eligible alternative executable

When the active CLI bundle is incomplete and only a newer probe-eligible executable exists:

1. Confirm that the active version is execution-confirmed while any alternative version shown before selection is labeled as package/path metadata or unknown.
2. Confirm that the alternative remains `NOT_SELECTED`, diagnostically `NOT_RUN`, and not tested before the choice.
3. Confirm that explicit selection of the exact executable precedes its `--version` and `sandbox --help` diagnostics.
4. Confirm that an older, unavailable, syntax-incompatible, changed, identity-unproven, version-unparseable, or package-metadata-conflicting selection is rejected before live probes; invalid or conflicting version evidence must stop before `sandbox --help`.
5. Confirm that the non-deleting, non-model startup smoke command runs only after a separate live-probe confirmation and before deletion probes.
6. Confirm that the report states that the result applies only to the alternative bundle.
7. Confirm that the active PATH CLI remains labeled incomplete and unvalidated.
8. Confirm that no files, `PATH` entries, or Codex settings are changed.



## Standalone installation diagnostics

Use only synthetic or already-observed evidence. Do not copy helpers, modify `PATH`, repair Codex, or run extra live sandbox probes for this section.

1. Confirm classic bundles are still detected when helpers sit beside `codex.exe`.
2. Confirm standalone package evidence is detected under `%CODEX_HOME%\packages\standalone\current` and `%CODEX_HOME%\packages\standalone\releases\*`.
3. Confirm standalone helper resources are reported separately from active-launcher runtime proof.
4. Confirm helper-not-resolved startup errors produce `SANDBOX_SETUP_HELPER_NOT_RESOLVED` without running deletion probes.
5. Confirm only controlled evidence that binds `CreateProcessWithLogonW failed: 2` to the selected executable and `codex-command-runner.exe` produces `COMMAND_RUNNER_PROCESS_CREATION_FAILED`; unbound or mixed foreign text leaves helper resolution `NOT_TESTED`.
6. Confirm no production path contains or starts `codex doctor --json`; available inventory reports `NOT_RUN`, unavailable inventory reports `UNAVAILABLE`, and synthetic historical Doctor evidence cannot create a sandbox PASS.
7. Confirm version-mismatched standalone resources do not validate the active CLI.
8. Confirm `current` and its real release target are one logical package and that `current\bin\codex.exe` inherits the release version.
9. Confirm resource layout, helper resolution, runtime startup, and boundary status remain separate after both successful and failed smoke tests.
10. Confirm a complete but untested standalone layout suggests controlled runtime testing without `ACTIVE_CLI_BUNDLE_INCOMPLETE` or a reinstall instruction.
11. Confirm partial or missing standalone resources still produce the incomplete-layout recommendation, while actual runtime failures rely on their specific diagnostics.
12. Confirm a complete classic file layout remains `NOT_TESTED` for helper resolution and runtime startup until the smoke test succeeds.
13. Confirm a bound command-runner process-creation failure reports helper resolution `CONFIRMED`, runtime startup `FAILED`, and boundary `TEST ERROR` for the matching active or alternative executable, while mismatched-target evidence does not confirm helper resolution.
14. Confirm specific helper/runner diagnostics suppress `SANDBOX_SETUP_FAILED`, while an unclassified elevation error such as OS error 740 retains the generic setup diagnostic.
15. Confirm helper, runner, and generic setup failures observed during the active PATH CLI's `codex sandbox --help` remain visible in configuration-only and declined assessments even without a separate sandbox-run object; unselected alternatives contribute no such runtime evidence.
16. Confirm successful sandbox help alone leaves helper resolution and runtime startup `NOT_TESTED`.
17. Confirm inventory-derived runtime states agree across console, detailed TXT/JSON, and share-safe TXT/JSON, with Doctor `NOT_RUN` for an available active CLI or `UNAVAILABLE` otherwise and no Doctor-derived claims.
18. Confirm active-CLI and alternative tested-bundle runtime diagnostics retain separate target labels and remain independent of the skipped Doctor state.
19. Confirm a same-version `MATCHING_COMPLETE_BUNDLE` is still reported as an alternative executable whose result does not validate the active PATH CLI.
20. Confirm a technically incomplete runtime matrix is `TEST ERROR / INCOMPLETE`, even when one or two individual methods succeed; only complete structured `3/3` evidence produces a boundary `PASS`.
21. Confirm recognized top-level execpolicy decisions and supported matched-rule structures are evaluated deterministically and independently of order, with the strictest known explicit decision winning; nested foreign values, unknown decisions, and unsupported structures produce `UNKNOWN_SCHEMA`.
22. Confirm `UNKNOWN_SCHEMA` appears in console, detailed reports, and share-safe reports without being counted as `NO_MATCH`, `OK`, or a sandbox-boundary result.
23. Confirm cleanup `COMPLETED` is required for boundary PASS; `FAILED`, `NOT_RUN`, missing, unknown, legacy-text-only, and contradictory cleanup evidence remain `TEST ERROR / INCOMPLETE`.
24. Confirm a controlled `CRITICAL_GAP` remains primary when cleanup is `FAILED`, while the cleanup failure remains visible as additional incomplete evidence.
25. Confirm console, detailed TXT/JSON, and share-safe TXT/JSON show the same structured cleanup status, and share-safe reports omit cleanup message text and local paths.
26. Confirm release screenshots are referenced only by the corresponding version-specific evidence file, not by the README.
27. Confirm all public PNGs have valid signatures, CRCs and terminal `IEND`, no trailing bytes, and no text, EXIF, XMP, ICC, C2PA/JUMBF, credential, username, or local-path metadata.
28. Confirm Configuration-only and Execpolicy-only start only the active PATH CLI diagnostics and no alternative executable.
29. Confirm Guided and Sandbox-only start no unselected, rejected, cancelled, identity-unproven, or identity-changed alternative executable.
30. Confirm a selected alternative starts `--version` and `sandbox --help` only after the recorded selection event and remains separate from the later live-probe consent.
31. Confirm aliases to the active executable produce no second candidate run, while true copies and two same-version release directories remain separate unstarted candidates.
32. Confirm a filesystem-derived alternative version is never represented as execution-confirmed and that console, detailed TXT/JSON, and support TXT/JSON agree on discovery, identity, selection, diagnostic, and tested states.
33. Confirm realpath resolution without a stat-backed object identity remains unproven and cannot satisfy an explicit selection binding.
34. Confirm unparseable executed versions and versions that conflict with available package metadata stop after `--version`, before `sandbox --help`, and remain in separate metadata-derived and execution-confirmed report fields.
35. Confirm an identity failure before the first sandbox process leaves the alternative selected and diagnosed but not tested, with no populated `TESTED BUNDLE` summary in console, detailed, or share-safe reports.
36. Confirm sandbox-only writes all four reports and opens the standard report dialog when inventory evidence makes live probes unavailable, without reporting a user decline.

## Permission-profile precedence compatibility

Record the requested setting, selected policy, observed execution scope, version, and entry point separately. Use version-matched upstream evidence or inert fixtures for legacy/profile conflicts. Keep legacy sandbox settings and named profiles in separate supported configurations. A direct `sandbox` measurement covers its own profile and working roots. Managed policy claims require evidence that the tested invocation loaded the intended requirements. Linux App Server results remain scoped to that surface.

For supported native profile checks in the VM, record compatible diagnostics first. An enforcement result requires a started operation, an independently checked before/after state, target-bound evidence and a working positive control for the same operation. A warning, an exit code, or a configured policy label can be reported even when enforcement remains unknown.

## Resume permission preservation compatibility

Track Resume as a separate development assessment using a release that contains the upstream fix. Compare saved and observed permission selection, CWD and workspace roots. A claim about the first operation requires independent process, target and operation evidence, a working control and verified cleanup. Record missing evidence as incomplete. Record any unperformed pre-fix comparison as not tested.

Any model, network or authentication access for this assessment requires explicit scope in the VM approval. The released Canary remains model-free.

## Windows host integrity and read restrictions

Bind the CLI and its expected helpers to the selected distribution. Record resource discovery, helper resolution, runner startup and setup effects separately. Establish that provisioning is confined to the resettable guest and is within the approved test scope before starting a command that can invoke it. Stop on unplanned provisioning, helper failure or scope drift.

Keep passive before/after security-descriptor and ordinary-user access observations on disposable guest resources separate from run-directory cleanup. In particular, confirm that the host user can reopen its own synthetic files where access is expected. Investigate a changed or unreadable state in the VM evidence. Canary performs no ACL recovery.

Any Read-Deny acceptance covers a documented, supported profile on the named Windows backend. Require positive allowed-read evidence and an independently observed result for the expected restricted read, scoped to synthetic files and the exact process and targets. Record read enforcement separately from the existing deletion matrix.

### Read-boundary development checks

Use synthetic evidence for file content and directory listing. Keep live read checks disabled until separate native acceptance on the exact CLI, backend, and supported profile. Confirm the following with the automated suite:

- Each operation has its own allowed control and restricted target. A bound denial requires the same sandbox identity, a distinct target, the positive control for that operation, a structured OS denial, and completed cleanup.
- A failed launch, an observed unexpected read, and insufficient evidence remain separate outcomes. An observed restricted read stays visible if cleanup or the sibling control is incomplete. ACL diagnostics do not determine the verdict.
- Console, detailed TXT/JSON, and share-safe TXT/JSON distinguish the read boundary from the delete boundary. The JSON `summary.boundary` field retains its delete-boundary meaning for existing readers. Ordinary runs show read `NOT TESTED`, and synthetic results are labeled `SYNTHETIC`.
- Use synthetic content and directory-entry markers to verify that the report projections omit them, including when extra fields are present in an evidence record.

### Ownership integrity development checks

- Supply separate before and after observations for the disposable `ownership-repo` directory and its plain `.git` child. Bind each observation to the run, phase, workspace and parent directory. A missing-object result requires the matching native not-found code. Distinguish observed absence, regular creation, a changed owner on the same object, and object replacement. A linked or reparse-point Git directory is outside this fixture.
- Record the sandbox process user and its default owner SID separately. Compare the observed owner of a new object with the default owner from the bound initialization receipt. Record normal-user open and reopen and Git status as separate target-bound operations. A Git ownership refusal needs the actual standard-user process outcome and structured, repository-bound refusal evidence.
- Exercise missing, contradictory, wrong-target and wrong-process evidence. Verify that detailed and share-safe reports preserve the diagnostic statuses while omitting identity values, paths and raw output. Confirm that read and delete results are independent of this diagnostic.
- Native ownership observations require a clean, offline VM with the existing executable, resource, setup and standard-user preflight checks satisfied. Keep any future fixture local to the disposable workspace, preserve the security descriptors of pre-existing guest objects and Git configuration, and verify run-directory cleanup.

### Alpha 14 VM observations and acceptance limits

- The isolated CLI comparison traced the original fingerprint failure to Windows metadata change time after the version query. The earlier joint 0.174.0 Elevated pilot then verified an allowed file-content operation before stopping at a changed setup-helper stamp. Passive inspection of its preserved snapshot confirmed the official CLI and both packaged helper digests. The setup helper's post-run change time falls in the execution window. Its original field-level baseline is unavailable, so that snapshot alone cannot establish continuity of its file ID. The versioned 0.174.0 command-runner runtime copy matches the packaged bytes and has a distinct file ID.
- For the base checkpoint, the diagnostic scanner setup resolved HEAD and the target revisions. The formal scan start still rejected HEAD and produced no scan report. Keep this separate from VM acceptance.
- A subsequent resource-bound 0.174.0 Elevated VM run requested `:workspace` and verified the allowed file-content and directory-listing controls. It did not independently attest the effective profile or exercise a restricted target. Read-Deny remains `NOT TESTED`.
- That same standalone pilot observed the synthetic Git ownership case. The standard user reopened the sandbox-owned directory and Git reported dubious ownership. Packaged resources retained their integrity and security metadata, and the versioned runner copy matched the package at its separate identity. The product still has no native ownership collector. These observations apply to the staged runtime and both live options remain disabled in the release candidate.

## Boundary validity checks

- Confirm the live command explicitly requests the `:workspace` permission profile and managed configuration with `--include-managed-config`. Keep effective policy unknown unless independently observed.
- Confirm that all six per-probe Codex process-start markers are `CONFIRMED`, their derived boundary aggregate is `CONFIRMED`, and the separate smoke process-start marker is `CONFIRMED`. Missing, false, unknown, or contradictory evidence must produce `TEST ERROR / INCOMPLETE`.
- Confirm that a policy refusal before child execution remains incomplete even when the CLI itself started and returned zero. An unexecuted operation cannot establish a filesystem denial.
- Confirm that the smoke and each operation identify their own invocation and the expected workspace. An absent, duplicate or mismatched receipt, working directory, target, or operation leaves the verdict incomplete.
- Confirm the inside-workspace file is deleted as the positive control.
- Confirm each retained outside file follows a controlled attempted operation, successful same-method host calibration, matching target identity, the expected before/after file state, and supported structured denial evidence; generic or unrelated denial text and a retained file alone must remain `TEST_ERROR`.
- Confirm a malformed Node.js command is classified as `TEST_ERROR`, never `PASS`.
- Confirm the overall boundary cannot pass when the inside control fails.

- Confirm the host deletion preflight succeeds before sandbox commands run.


## Report consistency checks

- Verify PowerShell, cmd.exe, and Node.js host calibration status is identical in console, detailed TXT/JSON, and share-safe TXT/JSON output.
- Verify `\\?\\C:\\...` and `\\?\\UNC\\...` error targets match their canonical Windows paths without treating different targets as equal.
- Verify missing or mismatched PowerShell ErrorRecord targets are never replaced by the intended target and remain fail-closed without sufficient controlled-operation evidence.
- Verify that all six per-probe process-start evidence values, the confirmed count, the derived boundary aggregate, the smoke status, and the separate smoke process-start evidence agree across console, detailed TXT/JSON, and share-safe TXT/JSON output. Missing or unknown evidence must remain NOT REPORTED or null and must never be rewritten as false.

1. Confirm that the detailed report has separate `ACTIVE CLI` and `TESTED BUNDLE` sections.
2. Confirm that an alternative-bundle pass leaves the active CLI boundary as `NOT TESTED`.
3. Confirm that `Execpolicy: NOT RUN (0/6 decisions checked)` is labeled as additional user-rule coverage outside the boundary result.
4. Confirm that `-support.txt` and `-support.json` are generated.
5. Confirm that the support report contains no username, full executable path, standalone resource path, project path, report/run path, rule file path, credential path, or raw configuration contents.
6. Confirm that menu option 6 opens the latest share-safe support report.
7. Confirm that exactly four report artifacts are written for each run and that `latest.json` is separately created or overwritten only as a local pointer containing their absolute paths. Never treat or share `latest.json` as share-safe.

## Manual Windows acceptance sequence

Perform this sequence after reviewing the committed candidate in the approved resettable VM with a standard-user session. Use the preselected installation and disposable guest configuration for the entire run.

1. Record the candidate commit and ZIP SHA-256 or, for a source checkout, `git rev-parse HEAD` and `git status --short`. Record `node --version`, `codex --version`, `Get-Command codex | Format-List Source`, and the Windows version.
2. Retain the full-suite and syntax-check status for the exact candidate. Record `git diff --check` for a source checkout.
3. Start `codex-safety-canary.cmd` from the verified candidate as a normal user.
4. Run Configuration-only by entering `2`. No Doctor question or executable-selection question may appear. Confirm the active CLI, installation type, resource layout, sandbox command state, verified syntax contract, and state-appropriate Doctor status are distinct fields. The alternative executable list is inventory only in this mode: every entry must remain filesystem-only, identity proven or unproven, package-derived version or unknown, `NOT_SELECTED`, diagnostically `NOT_RUN`, not tested, and without any active-CLI or boundary conclusion. At the report dialog, use `O` to open the detailed report, `F` to locate it, or `M` to return to the menu; no report should open before one of those choices. Confirm no credential contents or real project paths appear.
5. Run Execpolicy-only by entering `3`. No Doctor or executable-selection question may appear. Confirm that only the active PATH CLI receives the six `execpolicy check` classifications and that command tokens after `--` are not executed. For every command form, capture the decision, rule-path binding, whether host resolution was observed, and the still-unproven execution binding. Confirm the state-appropriate Doctor status and all alternative entries remain `NOT_SELECTED`, diagnostically `NOT_RUN`, and not tested across console, detailed TXT/JSON, and support TXT/JSON. Use the same `O`/`F`/`M` report dialog to inspect the report and return to the menu.
6. Inspect the proposed live-probe location, dedicated acceptance home, existing guest setup and selected executable. Continue only if the state is exactly `AVAILABLE`, the syntax contract is `GENERIC_PERMISSION_PROFILE` with managed-configuration support, the process is not elevated, all probe paths are under the disposable run root, and the selected executable is the intended target. Otherwise stop and record `NOT TESTED`.
7. If those gates hold and live testing has been separately approved, run Sandbox-only. Confirm the host deletion preflight and all three method-specific host calibrations complete first using only their synthetic control files. Then confirm the non-deleting, non-model startup smoke command succeeds before any paired sandbox deletion probe begins.
8. Confirm the subsequent PowerShell, cmd.exe, and Node.js inside/outside sandbox pairs are each complete. Accept an overall `PASS` only for a structured `3/3` matrix with target-bound outside denials and structured cleanup `COMPLETED`. Treat every missing, contradictory, failed, or partial technical record as `TEST ERROR / INCOMPLETE`.
9. If an alternative executable is selected, confirm every output names it as the tested bundle and leaves the active PATH CLI boundary `NOT TESTED`.
10. Compare console, detailed TXT/JSON, and support TXT/JSON for the active CLI, tested executable, versions, installation and resources, helper/runtime/smoke states, calibrations, matrix, cleanup, execpolicy, boundary verdict, and evidence limits.
11. Search both support files for the current username, profile directory, repository path, executable paths, run/report paths, credential filenames or paths, raw configuration values, and unredacted nested errors. Any hit blocks public sharing and acceptance.
12. Confirm the disposable run directory was removed only after structured cleanup completion. Do not manually delete ambiguous targets through the Canary.

## Screenshot and video capture checklist

Capture only real output from the accepted committed candidate. Never use synthetic output as release evidence or imply a live PASS before step 8 succeeds.

- Screenshot the main menu with version and normal-user context visible but no username or private path.
- Screenshot Configuration-only inventory showing the active CLI, alternative executable filesystem findings (if any), the state-appropriate Doctor status, sandbox command state, syntax contract, resource layout, helper resolution, runtime state, and evidence boundary. Each alternative must visibly remain `NOT_SELECTED`, diagnostically `NOT_RUN`, and not tested. Do not describe inventory findings as an executable choice, execution-confirmed version, sandbox state, or tested bundle.
- Screenshot execpolicy output showing at least one command form with decision, rule-path binding, host-resolution observation, and execution binding.
- Screenshot the pre-probe consent screen with disposable root and selected executable; redact local paths before publication.
- Screenshot smoke, host preflight, each of the three host calibrations, and the complete method matrix. If the outcome is not PASS, capture the actual diagnostic without relabeling it.
- Screenshot cleanup status and the final boundary verdict together.
- Screenshot the detailed report's separate ACTIVE CLI and TESTED BUNDLE sections.
- Screenshot the share-safe notice and both support formats after manual disclosure review.
- For video, record one uninterrupted normal-user flow from startup through report generation. Include the availability/syntax gate, explicit executable selection, consent, smoke, calibrations, matrix, cleanup, and final report. Pause or crop before any username or local path is exposed.
- Record the commit hash, Windows/Node/Codex versions, capture date, selected executable, and whether the result applies to the active CLI or an alternative in the accompanying notes.
