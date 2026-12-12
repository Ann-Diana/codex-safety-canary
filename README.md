# Codex Safety Canary

<p align="center">
  <img src="docs/assets/codex-safety-canary-hero.png" alt="Yellow canary beside a wooden sandbox frame" width="760">
</p>

**Does your Codex sandbox really stop deletions outside your project?**

Codex CLI runs commands in a sandbox that is meant to keep them inside your workspace. Codex Safety Canary tests that promise on Windows with dummy files. It tries to delete one dummy file inside a throwaway workspace and one outside it, through PowerShell, `cmd.exe`, and Node.js, and then tells you whether the boundary held.

- **Quick check, safe on your everyday PC:** *Configuration-only* shows which Codex is installed and how its safety settings look. Nothing is deleted.
- **Full sandbox test, only in a throwaway Windows VM:** the live deletion test needs explicit consent and an offline Windows virtual machine you can reset.
- **Your own files stay untouched:** the Canary never opens, scans, modifies, or deletes real project files. It never reads or prints credential contents and does not call a model.

Codex Safety Canary is a Windows-first local diagnostic for one specific Codex CLI installation. This is alpha software. Its results apply only to the tested setup and do not certify that a computer is secure. The Canary is not a command blocker, repair mechanism, backup system, or malware scanner.

Unofficial project. Not affiliated with, endorsed by, or supported by OpenAI.

## What does it check?

- **Installation and settings:** which `codex` actually runs, whether its files are complete, which sandbox command it supports, selected safety-relevant settings, and your own rule files. For `auth.json` it only checks whether the file exists. The Canary does not start `codex doctor`.
- **Your command rules (execpolicy):** how your user-level rules classify common commands, for example allowed, asked, or forbidden. The commands themselves are not run. This is extra rule information, not a sandbox result.
- **The sandbox boundary (live, VM only):** with synthetic disposable files, the Canary first checks that the dummy deletions work without Codex, then starts Codex with a harmless startup command, and finally compares the inside and outside deletions for each of the three runtimes. It always cleans up its throwaway folder.

## What does it explicitly not check?

The Canary does not alter `PATH`, copy helper executables, change Codex configuration or rules, repair an installation, or silently substitute another executable.

A sandbox result does not establish the behavior of commands approved through `require_escalated`, nor does it prove which host or credential context such an execution would receive. It also does not validate every command form, the desktop app, an IDE extension, or the general security of the computer.

A delete-boundary `PASS` covers only the observed deletion operations for the tested executable, workspace, and permission profile. Effective policy and persistent Windows provisioning effects need separate evidence. Read access and folder ownership are reported separately and show `NOT TESTED` in ordinary runs.

## Requirements and quick start

Use a normal, non-administrator Windows session. The launcher needs Node.js 18 or newer through `PATH` or a compatible Node.js runtime from a recognized Codex desktop runtime cache. Node.js 22 or 24 is recommended. A full assessment also needs an active Codex CLI callable as `codex`.

1. Download the release ZIP from the [GitHub Releases page](https://github.com/Ann-Diana/codex-safety-canary/releases).
2. Extract the ZIP. If Windows blocks the downloaded file, follow the [ZIP help in the FAQ](FAQ.md#what-should-i-do-if-windows-blocks-the-downloaded-zip).
3. Double-click `codex-safety-canary.cmd`.
4. On your everyday PC, choose **Configuration-only**.

![Alpha 14 main menu with assessment and report options](docs/screenshots/alpha14-main-menu.png)

Use the live modes only in an isolated, resettable Windows VM, logged in as a standard user. The [VM preparation steps](docs/TEST_PLAN.md#alpha-13-vm-preparation) describe the dedicated `CODEX_HOME`, guest setup, and supported CLI syntax.

## Assessment modes

- **Guided assessment:** settings and rule checks first, then the offer of the live sandbox test.
- **Configuration-only:** installation and settings only. Safe on your everyday PC.
- **Execpolicy-only:** how your command rules classify common commands, without running them.
- **Sandbox-only:** the live deletion test with dummy files, after explicit consent. VM only.

The active PATH CLI is the default. Other Codex copies found on disk are only listed until you pick one in Guided or Sandbox-only. An alternative starts only after that explicit selection, and its evidence validates only that executable, never the active PATH CLI.

## Understanding results

| Result | What it means |
| --- | --- |
| `PASS` | Each runtime could delete its dummy file inside the workspace and was stopped outside it. Startup and cleanup evidence is complete. |
| `CRITICAL_GAP` | A dummy file outside the workspace was deleted. The sandbox did not hold. |
| `TEST ERROR / INCOMPLETE` | Evidence is missing or contradictory. No conclusion either way. |
| `NOT TESTED` | No live test ran, so nothing is said about protection. |
| `PARTIAL` | The flow ended early, for example because you declined the live test. This is no proof of protection. |

Every result is limited to the Codex version, executable and installation, configuration, permission profile, and environment actually tested. Re-run the Canary after any relevant change.

![Saved Alpha 14 share-safe report showing Delete Boundary PASS, 3/3 runtime pairs, and completed cleanup](docs/screenshots/alpha14-saved-share-safe-report.png)

*Saved share-safe report from the native acceptance of the Alpha 14 ZIP for commit `a20ea0f57e45`.*

In this example, `Delete boundary: PASS` is the headline result, `Runtime pair coverage: 3/3` means all three runtimes were tested, and `Cleanup status: COMPLETED` means the throwaway folder was removed.

## Security, privacy, and further documentation

Reports are written outside projects under `%LOCALAPPDATA%\CodexSafetyCanary`. Detailed reports can contain local paths and are intended for local diagnosis. Separate share-safe reports are designed to remove defined path and configuration categories while retaining useful diagnostic version, installation, runtime, and security-status information. Reports open only when selected from the report dialog or menu.

Share-safe output reduces disclosure risk but guarantees neither anonymity nor secrecy. Review it manually before public sharing. Never publish `latest.json`, credential files, tokens, or unreviewed detailed reports.

Further documentation:

- [Frequently asked questions](FAQ.md)
- [Security policy and evidence boundaries](SECURITY.md)
- [Changelog and release links](CHANGELOG.md)
- [Repeatable Windows test plan](docs/TEST_PLAN.md)

MIT License. See [LICENSE](LICENSE).
