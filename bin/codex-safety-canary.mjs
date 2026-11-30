#!/usr/bin/env node
import path from 'node:path';
import { stdin as input, stdout as output } from 'node:process';
import {
  getAppRoot,
  ensureCanaryDirectory,
  diagnoseExplicitlySelectedCodexExecutable,
  getCodexInventory,
  getLatestReport,
  launchDetachedProcess,
  runExecpolicyCoverage,
  runSandboxProbes,
  writeReport,
} from '../lib/core.mjs';
import { createCanaryCli } from '../lib/cli-flow.mjs';

const appRoot = getAppRoot();
const diagnosticCwd = path.join(appRoot, 'diagnostics');
if (process.platform === 'win32') {
  ensureCanaryDirectory(appRoot);
  ensureCanaryDirectory(diagnosticCwd);
}

const cli = createCanaryCli({
  appRoot,
  diagnosticCwd,
  platform: process.platform,
  input,
  output,
  getInventory: () => getCodexInventory(process.env, { diagnosticCwd }),
  diagnoseSelectedCodexExecutable: diagnoseExplicitlySelectedCodexExecutable,
  runExecpolicyCoverage,
  runSandboxProbes,
  writeReport,
  getLatestReport,
  launchDetachedProcess,
});

process.exitCode = await cli.run();
