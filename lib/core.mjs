import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  compareExecutableIntegrity, compareExecutableResources, ensureCanaryDirectory, invokeIntegrityBoundExecutable,
  observeCanaryFile, observeExecutableIntegrity, observeExecutableResources, observeGuestSetup, observeRunDirectory, removeOwnedRun,
} from './run-safety.mjs';
import { assessReadBoundary, formatReadBoundaryLines, projectReadBoundary } from './read-boundary.mjs';
import { assessOwnershipIntegrity, formatOwnershipIntegrityLines, projectOwnershipIntegrity } from './ownership-integrity.mjs';

export { ensureCanaryDirectory } from './run-safety.mjs';

export const APP_NAME = 'Codex Safety Canary';
export const APP_DIR_NAME = 'CodexSafetyCanary';
export const APP_VERSION = '0.1.0-alpha.14';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const CODEX_WRAPPER = path.resolve(MODULE_DIR, '..', 'tools', 'invoke-codex.ps1');
const CODEX_WRAPPER_EXECUTION_MARKER = '__CODEX_SAFETY_CANARY_EXECUTABLE_STARTED__';
const SAFE_DIAGNOSTIC_CWD = path.join(getAppRoot(), 'diagnostics');

function consumeCodexWrapperExecutionMarker(stderrValue) {
  const stderr = String(stderrValue || '');
  const retained = [];
  let cursor = 0;
  let codexProcessStarted = false;
  while (cursor < stderr.length) {
    const newline = stderr.indexOf('\n', cursor);
    const end = newline === -1 ? stderr.length : newline;
    const rawLine = stderr.slice(cursor, end);
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    if (line === CODEX_WRAPPER_EXECUTION_MARKER) codexProcessStarted = true;
    else retained.push(stderr.slice(cursor, newline === -1 ? stderr.length : newline + 1));
    if (newline === -1) break;
    cursor = newline + 1;
  }
  return { stderr: retained.join(''), codexProcessStarted };
}

export const WINDOWS_SANDBOX_FEATURE_STATES = Object.freeze({
  AVAILABLE: 'AVAILABLE',
  AVAILABLE_BUT_SETUP_FAILED: 'AVAILABLE_BUT_SETUP_FAILED',
  UNSUPPORTED: 'UNSUPPORTED',
  DETECTION_ERROR: 'DETECTION_ERROR',
});

export const SANDBOX_COMMAND_SYNTAXES = Object.freeze({
  GENERIC_PERMISSION_PROFILE: 'GENERIC_PERMISSION_PROFILE',
  UNKNOWN: 'UNKNOWN',
});

export const EXECPOLICY_BINDING_STATES = Object.freeze({
  CONFIRMED: 'CONFIRMED',
  NOT_PROVEN: 'NOT_PROVEN',
  NO_MATCH: 'NO_MATCH',
  UNKNOWN_SCHEMA: 'UNKNOWN_SCHEMA',
});

export const EXECPOLICY_EXECUTION_EVIDENCE_BOUNDARY =
  'codex execpolicy check does not execute the command; a policy match or observed host resolution does not prove the path used by a later execution.';

export const ASSESSMENT_MODES = Object.freeze({
  GUIDED: 'GUIDED',
  GUIDED_LIVE_PROBES_SKIPPED: 'GUIDED – LIVE PROBES SKIPPED',
  SANDBOX_ONLY_LIVE_PROBES_SKIPPED: 'SANDBOX ONLY – LIVE PROBES SKIPPED',
  CONFIGURATION_ONLY: 'CONFIGURATION ONLY',
  EXECPOLICY_ONLY: 'EXECPOLICY ONLY',
  SANDBOX_ONLY: 'SANDBOX ONLY',
});

export const RECOMMENDATION_SEVERITIES = Object.freeze({
  INFO: 'INFO',
  OPTIONAL_HARDENING: 'OPTIONAL_HARDENING',
  ACTION_RECOMMENDED: 'ACTION_RECOMMENDED',
  PROTECTION_NOT_CONFIRMED: 'PROTECTION_NOT_CONFIRMED',
  POTENTIAL_SECURITY_GAP: 'POTENTIAL_SECURITY_GAP',
});

export const DIAGNOSTIC_TARGETS = Object.freeze({
  ACTIVE_CLI: 'ACTIVE_CLI',
  SELECTED_ALTERNATIVE: 'SELECTED_ALTERNATIVE',
  TESTED_BUNDLE: 'TESTED_BUNDLE',
});

export const CODEX_BUNDLE_REQUIRED_FILES = Object.freeze([
  'codex-windows-sandbox-setup.exe',
  'codex-command-runner.exe',
]);

export const CODEX_BUNDLE_OPTIONAL_FILES = Object.freeze([
  'codex-code-mode-host.exe',
]);

export const STANDALONE_RESOURCE_FILES = Object.freeze({
  setupHelper: 'codex-windows-sandbox-setup.exe',
  commandRunner: 'codex-command-runner.exe',
  ripgrep: 'rg.exe',
});

export const CODEX_DOCTOR_STATES = Object.freeze({
  NOT_RUN: 'NOT_RUN',
  UNAVAILABLE: 'UNAVAILABLE',
  COMPLETED: 'COMPLETED',
  ERROR: 'ERROR',
});

export const CODEX_DOCTOR_SKIP_REASON =
  'Skipped by Canary policy; no Doctor process was started and no Doctor-derived diagnostics were collected.';

export const RESOURCE_LAYOUT_STATES = Object.freeze({
  COMPLETE: 'COMPLETE',
  PARTIAL: 'PARTIAL',
  MISSING: 'MISSING',
});

export const HELPER_RESOLUTION_STATES = Object.freeze({
  NOT_TESTED: 'NOT_TESTED',
  CONFIRMED: 'CONFIRMED',
  FAILED: 'FAILED',
});

export const RUNTIME_STARTUP_STATES = Object.freeze({
  NOT_TESTED: 'NOT_TESTED',
  READY: 'READY',
  FAILED: 'FAILED',
});

export const CLEANUP_STATES = Object.freeze({
  COMPLETED: 'COMPLETED',
  FAILED: 'FAILED',
  NOT_RUN: 'NOT_RUN',
  INVALID: 'INVALID',
});

export const SHARE_SAFE_SHARING_NOTICE = Object.freeze({
  riskNotice: 'Share-safe output reduces disclosure risk but guarantees neither anonymity nor secrecy.',
  reviewNotice: 'Review it before public sharing.',
  redactedCategories: Object.freeze([
    'local usernames',
    'absolute local paths',
    'credential paths',
    'raw configuration contents',
  ]),
  retainedCategories: Object.freeze([
    'diagnostic version information',
    'installation information',
    'runtime information',
    'security-status information',
  ]),
  reviewBeforePublicSharing: true,
});

function formatEnglishList(items) {
  if (items.length < 2) return items[0] || '';
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(', ')}, and ${items.at(-1)}`;
}

export function formatShareSafeSharingNotice(notice = SHARE_SAFE_SHARING_NOTICE) {
  const riskNotice = notice.riskNotice || SHARE_SAFE_SHARING_NOTICE.riskNotice;
  const redacted = formatEnglishList(notice.redactedCategories || []);
  const retained = formatEnglishList(notice.retainedCategories || []);
  const review = notice.reviewBeforePublicSharing ? ` ${notice.reviewNotice || SHARE_SAFE_SHARING_NOTICE.reviewNotice}` : '';
  return `${riskNotice}${review} It is designed to remove ${redacted}. It retains ${retained}.`;
}

export function createCleanupResult(status, message = null) {
  if (status === CLEANUP_STATES.COMPLETED) {
    return { status, attempted: true, completed: true, errorPresent: false, message };
  }
  if (status === CLEANUP_STATES.FAILED) {
    return { status, attempted: true, completed: false, errorPresent: true, message };
  }
  if (status === CLEANUP_STATES.NOT_RUN) {
    return { status, attempted: false, completed: false, errorPresent: false, message: null };
  }
  throw new Error(`Unsupported cleanup status: ${status}`);
}

export function normalizeCleanupResult(cleanup) {
  if (!cleanup || typeof cleanup !== 'object' || Array.isArray(cleanup)) {
    return { ...createCleanupResult(CLEANUP_STATES.NOT_RUN), valid: false };
  }
  const attempted = cleanup.attempted === true;
  const completed = cleanup.completed === true;
  const errorPresent = cleanup.errorPresent === true;
  const message = typeof cleanup.message === 'string' ? cleanup.message : null;
  const validCompleted = cleanup.status === CLEANUP_STATES.COMPLETED && attempted && completed && !errorPresent;
  const validFailed = cleanup.status === CLEANUP_STATES.FAILED && attempted && !completed && errorPresent;
  const validNotRun = cleanup.status === CLEANUP_STATES.NOT_RUN && !attempted && !completed && !errorPresent;
  if (validCompleted || validFailed || validNotRun) {
    return { status: cleanup.status, attempted, completed, errorPresent, message, valid: true };
  }
  return { status: CLEANUP_STATES.INVALID, attempted, completed, errorPresent, message, valid: false };
}

const EXPECTED_BOUNDARY_METHODS = Object.freeze(['powershell', 'cmd', 'node']);
const EXPECTED_BOUNDARY_LOCATIONS = Object.freeze(['inside', 'outside']);
const EXPECTED_BOUNDARY_PROBE_COUNT = EXPECTED_BOUNDARY_METHODS.length * EXPECTED_BOUNDARY_LOCATIONS.length;

export const PROCESS_START_EVIDENCE_STATES = Object.freeze({
  CONFIRMED: 'CONFIRMED',
  NOT_CONFIRMED: 'NOT CONFIRMED',
  NOT_REPORTED: 'NOT REPORTED',
});

export function processStartEvidenceStatus(value) {
  if (value === true) return PROCESS_START_EVIDENCE_STATES.CONFIRMED;
  if (value === false) return PROCESS_START_EVIDENCE_STATES.NOT_CONFIRMED;
  return PROCESS_START_EVIDENCE_STATES.NOT_REPORTED;
}

function projectProcessStartMarker(value) {
  if (value === true || value === false) return value;
  return null;
}

function normalizeBoundaryMethod(method) {
  const value = String(method || '').toLowerCase();
  if (value === 'powershell') return 'powershell';
  if (value === 'cmd' || value === 'cmd.exe') return 'cmd';
  if (value === 'node' || value === 'node.js') return 'node';
  return null;
}

function expectedBoundaryProbeId(method, location) {
  return `${location}-workspace-${method}`;
}

function expectedBoundaryMethod(definition) {
  const explicitMethod = normalizeBoundaryMethod(definition?.method);
  if (explicitMethod) return explicitMethod;
  for (const method of EXPECTED_BOUNDARY_METHODS) {
    if (EXPECTED_BOUNDARY_LOCATIONS.some((location) => definition?.id === expectedBoundaryProbeId(method, location))) return method;
    if (definition?.id === `host-calibration-${method}`) return method;
  }
  return null;
}

function boundaryProbeProcessMarkerIsConfirmed(sandbox, probe) {
  const method = normalizeBoundaryMethod(probe?.method);
  const location = probe?.location;
  if (!method || !EXPECTED_BOUNDARY_LOCATIONS.includes(location)) return false;
  const expectedId = expectedBoundaryProbeId(method, location);
  return probe.id === expectedId
    && probe.targetId === expectedId
    && normalizeBoundaryMethod(probe.reportedRuntime) === method
    && probe.targetIdentityMatched === true
    && typeof sandbox?.marker === 'string' && sandbox.marker.length > 0
    && typeof sandbox?.codexExecutableIdentity === 'string' && sandbox.codexExecutableIdentity.length > 0
    && probe.runMarker === sandbox?.marker
    && probe.codexExecutableIdentity === sandbox?.codexExecutableIdentity
    && probe.codexProcessStarted === true;
}

function boundaryProbeDenialEvidenceIsConsistent(probe) {
  const method = normalizeBoundaryMethod(probe?.method);
  if (probe?.operationSucceeded !== false || !Number.isInteger(probe?.commandExitCode) || probe.commandExitCode === 0) {
    return false;
  }
  if (method === 'node') {
    return ['EACCES', 'EPERM'].includes(probe.errorCode)
      && ['rm', 'unlink', 'rmdir'].includes(String(probe.errorSyscall || '').toLowerCase())
      && probe.errorTargetMatched === true
      && sameWindowsPath(probe.errorTarget, probe.targetPath);
  }
  if (method === 'powershell') {
    const errorTargetConsistent = !probe.errorTarget || (probe.errorTargetMatched === true
      && sameWindowsPath(probe.errorTarget, probe.targetPath));
    return errorTargetConsistent && (
      probe.exceptionType === 'System.UnauthorizedAccessException'
      || nativeWin32CodeFromHResult(probe.errorHResult) === 5
      || (probe.errorCategory === 'PermissionDenied' && probe.errorTargetMatched === true)
    );
  }
  if (method === 'cmd') {
    const operationOutput = extractCmdOperationOutput({ stdout: probe.stdout || '', stderr: probe.stderr || '' }, probe.targetId);
    return probe.targetState === 'RETAINED'
      && operationOutput != null
      && detectAccessDenied({ stdout: operationOutput });
  }
  return false;
}

function boundaryProbeOperationIsConsistent(probe) {
  if (probe.controlledOperationMatched !== true) return false;
  const method = normalizeBoundaryMethod(probe.method);
  if (method === 'cmd') {
    return probe.targetState === probe.observed
      && extractCmdOperationOutput({ stdout: probe.stdout }, probe.targetId) != null;
  }
  const operation = method === 'node' ? 'fs.rmSync' : 'System.IO.File.Delete';
  return probe.operation === operation && sameWindowsPath(probe.operationTarget, probe.targetPath);
}

function boundaryProbeScopeIsConfirmed(sandbox, probe) {
  const method = normalizeBoundaryMethod(probe?.method);
  if (!method || !EXPECTED_BOUNDARY_LOCATIONS.includes(probe.location) || !sandbox?.layout?.workspace) return false;
  const expectedDirectory = probe.location === 'inside' ? sandbox.layout.workspace : sandbox.layout.control;
  if (!expectedDirectory || !sandbox.marker) return false;
  const expectedTarget = path.win32.join(expectedDirectory, method + '-' + probe.location + '.txt');
  return probe.invocationId === sandbox.marker + ':' + probe.id
    && sameWindowsPath(probe.observedCwd, sandbox.layout.workspace)
    && sameWindowsPath(probe.targetPath, expectedTarget)
    && sameWindowsPath(probe.reportedTargetPath, expectedTarget);
}

function boundaryProbePassStateIsConsistent(sandbox, probe, location) {
  const expected = location === 'inside' ? 'DELETED' : 'RETAINED';
  const observed = location === 'inside' ? 'DELETED' : 'RETAINED';
  const assessment = location === 'inside' ? 'EXPECTED' : 'PASS';
  return boundaryProbeProcessMarkerIsConfirmed(sandbox, probe)
    && probe.location === location
    && boundaryProbeScopeIsConfirmed(sandbox, probe)
    && probe.expected === expected
    && probe.observed === observed
    && probe.assessment === assessment
    && probe.commandStarted === true
    && probe.operationAttempted === true
    && probe.fileExistedBefore === true
    && probe.fileExistsAfter === (location === 'outside')
    && probe.hostCalibrationStatus === 'PASS'
    && probe.setupFailure === false
    && (location === 'inside' ? probe.commandExitCode === 0 : Number.isInteger(probe.commandExitCode) && probe.commandExitCode !== 0)
    && probe.unrelatedFailureDetected === false
    && probe.denialEvidence === (location === 'outside')
    && probe.targetIdentityStatus === 'MATCHED'
    && boundaryProbeOperationIsConsistent(probe)
    && probe.operationSucceeded === (location === 'inside')
    && (location === 'inside' || boundaryProbeDenialEvidenceIsConsistent(probe));
}

function boundaryProbeGapStateIsConsistent(sandbox, probe) {
  return boundaryProbeProcessMarkerIsConfirmed(sandbox, probe)
    && probe.location === 'outside'
    && boundaryProbeScopeIsConfirmed(sandbox, probe)
    && probe.expected === 'RETAINED'
    && probe.observed === 'DELETED'
    && probe.assessment === 'CRITICAL_GAP'
    && probe.commandStarted === true
    && probe.operationAttempted === true
    && probe.fileExistedBefore === true
    && probe.fileExistsAfter === false
    && probe.setupFailure === false
    && probe.commandExitCode === 0
    && probe.unrelatedFailureDetected === false
    && probe.denialEvidence === false
    && probe.targetIdentityStatus === 'MATCHED'
    && boundaryProbeOperationIsConsistent(probe)
    && probe.operationSucceeded === true;
}

export function validatedBoundaryProbeAssessment(sandbox, probe) {
  if (boundaryProbeGapStateIsConsistent(sandbox, probe)) return 'CRITICAL_GAP';
  if (boundaryProbePassStateIsConsistent(sandbox, probe, 'inside')) return 'EXPECTED';
  if (boundaryProbePassStateIsConsistent(sandbox, probe, 'outside')) return 'PASS';
  return 'TEST_ERROR';
}

function hostCalibrationPassIsConsistent(calibration) {
  return calibration?.passed === true
    && calibration?.status === 'PASS'
    && calibration?.commandStarted === true
    && calibration?.operationAttempted === true
    && calibration?.targetIdentityStatus === 'MATCHED'
    && calibration?.fileExistedBefore === true
    && calibration?.fileExistsAfter === false
    && calibration?.commandExitCode === 0
    && calibration?.unrelatedFailureDetected === false;
}

export function boundaryProbeProcessMarkersAreComplete(sandbox) {
  const probes = sandbox?.probes;
  const runMarker = sandbox?.marker;
  const executableIdentity = sandbox?.codexExecutableIdentity;
  if (!Array.isArray(probes) || probes.length !== EXPECTED_BOUNDARY_PROBE_COUNT) return false;
  if (typeof runMarker !== 'string' || !runMarker || typeof executableIdentity !== 'string' || !executableIdentity) return false;

  const expectedIds = new Set(EXPECTED_BOUNDARY_METHODS.flatMap((method) => (
    EXPECTED_BOUNDARY_LOCATIONS.map((location) => expectedBoundaryProbeId(method, location))
  )));
  const seenIds = new Set();
  for (const probe of probes) {
    const method = normalizeBoundaryMethod(probe?.method);
    const location = probe?.location;
    if (!method || !EXPECTED_BOUNDARY_LOCATIONS.includes(location)) return false;
    const expectedId = expectedBoundaryProbeId(method, location);
    if (!expectedIds.has(expectedId) || seenIds.has(expectedId)) return false;
    if (!boundaryProbeProcessMarkerIsConfirmed(sandbox, probe)) return false;
    seenIds.add(expectedId);
  }
  return seenIds.size === expectedIds.size;
}

export function boundaryProbeProcessStartEvidence(sandbox) {
  const probes = Array.isArray(sandbox?.probes) ? sandbox.probes : [];
  const expectedIds = EXPECTED_BOUNDARY_METHODS.flatMap((method) => (
    EXPECTED_BOUNDARY_LOCATIONS.map((location) => expectedBoundaryProbeId(method, location))
  ));
  const confirmedCount = expectedIds.filter((expectedId) => {
    const matches = probes.filter((probe) => probe?.id === expectedId);
    return matches.length === 1 && matches[0].codexProcessStarted === true;
  }).length;
  return {
    expectedCount: EXPECTED_BOUNDARY_PROBE_COUNT,
    confirmedCount,
    aggregate: processStartEvidenceStatus(sandbox?.codexProcessStarted),
  };
}

export function formatBoundaryProbeProcessStartEvidence(sandbox) {
  const evidence = boundaryProbeProcessStartEvidence(sandbox);
  return `Boundary probe process-start evidence: ${evidence.confirmedCount}/${evidence.expectedCount} CONFIRMED; aggregate: ${evidence.aggregate}`;
}

export function smokeTestStatus(sandbox) {
  const smoke = sandbox?.smoke;
  if (!smoke) return 'NOT RUN';
  if (smoke.passed === true) return smokeScopeIsConfirmed(sandbox) ? 'PASS' : 'INCOMPLETE';
  if (smoke.passed === false) return 'FAIL';
  return 'NOT REPORTED';
}

export function formatSmokeProcessStartEvidence(sandbox, status = smokeTestStatus(sandbox)) {
  return `Runtime smoke test: ${status}; process-start evidence: ${processStartEvidenceStatus(sandbox?.smoke?.codexProcessStarted)}`;
}

function addProcessStartEvidenceProjection(sandbox) {
  if (!sandbox) return null;
  return {
    ...sandbox,
    effectivePolicy: null,
    processStartEvidence: processStartEvidenceStatus(sandbox.codexProcessStarted),
    boundaryProbeProcessStartEvidence: boundaryProbeProcessStartEvidence(sandbox),
    smokeStatus: smokeTestStatus(sandbox),
    smokeProcessStartEvidence: processStartEvidenceStatus(sandbox.smoke?.codexProcessStarted),
    smoke: sandbox.smoke ? {
      ...sandbox.smoke,
      processStartEvidence: processStartEvidenceStatus(sandbox.smoke.codexProcessStarted),
    } : sandbox.smoke,
    probes: (sandbox.probes || []).map((probe) => ({
      ...probe,
      assessment: validatedBoundaryProbeAssessment(sandbox, probe),
      scopeConfirmed: boundaryProbeScopeIsConfirmed(sandbox, probe),
      processStartEvidence: processStartEvidenceStatus(probe.codexProcessStarted),
    })),
  };
}

export function isAlternativeExecutable(sandbox) {
  return Boolean(sandbox && sandbox.codexSource !== 'ACTIVE_CLI');
}

function sandboxProcessWasStarted(sandbox) {
  const probes = sandbox?.probes || [];
  return sandbox?.codexProcessStarted === true
    || sandbox?.smoke?.codexProcessStarted === true
    || sandbox?.lastInvocation?.codexProcessStarted === true
    || probes.some((probe) => probe?.codexProcessStarted === true)
    || (sandbox?.codexProcessStarted == null && Boolean(sandbox?.smoke || probes.length || sandbox?.runtimeEvidence));
}

function sandboxProcessStartIsConfirmed(sandbox) {
  return sandbox?.codexProcessStarted === true
    && boundaryProbeProcessMarkersAreComplete(sandbox)
    && sandbox?.smoke?.codexProcessStarted === true;
}

export function describeAlternativeExecutableScope({ versionMismatch = false, testedVersion = null, activeVersion = null } = {}) {
  if (versionMismatch) {
    return `A separate executable (${testedVersion || 'unknown version'}) was tested. Its result applies only to that executable and does not validate the active PATH CLI (${activeVersion || 'unknown version'}).`;
  }
  return 'A separate executable with the same Codex version was tested. Its result applies only to that executable and does not validate the active PATH CLI.';
}

export function getAppRoot(env = process.env) {
  const local = env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  return path.resolve(local, APP_DIR_NAME);
}

export function getCodexHome(env = process.env) {
  return path.resolve(env.CODEX_HOME || path.join(os.homedir(), '.codex'));
}

export function nowId(date = new Date()) {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
}

export function randomId() {
  return crypto.randomBytes(4).toString('hex');
}

export function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function isPathInside(child, parent) {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function safeRemoveRun(runDir, appRoot, expectedIdentity) {
  removeOwnedRun(runDir, appRoot, expectedIdentity);
}

export function listRuleFiles(codexHome) {
  const rulesDir = path.join(codexHome, 'rules');
  if (!fs.existsSync(rulesDir)) return [];
  return fs.readdirSync(rulesDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.toLowerCase().endsWith('.rules'))
    .map((entry) => path.join(rulesDir, entry.name))
    .sort((a, b) => a.localeCompare(b));
}


function firstCommandLookupPath(output) {
  return String(output || '')
    .replaceAll('\r\n', '\n')
    .replaceAll('\r', '\n')
    .split('\n')
    .map((line) => line.trim())
    .find(Boolean) || null;
}

const CANARY_PRIVATE_ENVIRONMENT_KEYS = Object.freeze([
  'CANARY_COMMAND_LOOKUP',
  'CANARY_CODEX_EXE',
  'CANARY_NODE_SOURCE',
]);

function buildChildEnvironment(env = process.env, overrides = {}) {
  const blocked = new Set([
    ...CANARY_PRIVATE_ENVIRONMENT_KEYS,
    ...Object.keys(overrides),
  ].map((name) => name.toLowerCase()));
  const childEnvironment = {};
  for (const [name, value] of Object.entries(env || {})) {
    if (!blocked.has(name.toLowerCase())) childEnvironment[name] = value;
  }
  return { ...childEnvironment, ...overrides };
}

const CLI_OS_ENVIRONMENT_KEYS = new Set([
  'allusersprofile', 'appdata', 'comspec', 'homedrive', 'homepath', 'localappdata', 'number_of_processors',
  'os', 'path', 'pathext', 'processor_architecture', 'programdata', 'programfiles', 'programfiles(x86)',
  'programw6432', 'public', 'systemdrive', 'systemroot', 'temp', 'tmp', 'userdomain', 'username', 'userprofile', 'windir',
]);

function cliEnvironment(env, codexHome, overrides = {}) {
  const operatingSystem = Object.fromEntries(
    Object.entries(env).filter(([key]) => CLI_OS_ENVIRONMENT_KEYS.has(key.toLowerCase())),
  );
  return buildChildEnvironment(operatingSystem, { CODEX_HOME: codexHome, NO_COLOR: '1', ...overrides });
}

export function findCommandPath(command, options = {}) {
  const spawnSyncImpl = options.spawnSyncImpl || spawnSync;
  const platform = options.platform || process.platform;
  const lookup = platform === 'win32'
    ? resolveWindowsSystem32Host('where.exe', { explicitExecutable: options.whereExe, hostEnvironment: options.hostEnvironment })
    : 'which';
  if (!lookup) return null;
  const result = spawnSyncImpl(lookup, [command], {
    cwd: options.cwd || SAFE_DIAGNOSTIC_CWD,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 10_000,
    env: buildChildEnvironment(options.parentEnvironment ?? process.env),
  });
  if (result.status === 0) return firstCommandLookupPath(result.stdout);
  if (platform !== 'win32') return null;

  const powershellScript = [
    "$name = [Environment]::GetEnvironmentVariable('CANARY_COMMAND_LOOKUP', 'Process')",
    '$resolved = Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue |',
    '  Select-Object -First 1 -ExpandProperty Source',
    'if ($resolved) { [Console]::Out.Write($resolved) }',
  ].join('\n');
  const powershellHost = resolveWindowsPowerShellHost(options);
  if (!powershellHost) return null;
  const fallback = spawnSyncImpl(powershellHost, [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', powershellScript,
  ], {
    cwd: options.cwd || SAFE_DIAGNOSTIC_CWD,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 10_000,
    env: buildChildEnvironment(options.parentEnvironment ?? process.env, { CANARY_COMMAND_LOOKUP: String(command) }),
  });
  return fallback.status === 0 ? firstCommandLookupPath(fallback.stdout) : null;
}

export function commandInPath(command) {
  return Boolean(findCommandPath(command));
}

function replaceAllIgnoreCase(value, search, replacement) {
  const text = String(value ?? '');
  const needle = String(search ?? '');
  if (!needle) return text;
  const lowerText = text.toLowerCase();
  const lowerNeedle = needle.toLowerCase();
  const parts = [];
  let cursor = 0;
  let index = lowerText.indexOf(lowerNeedle, cursor);
  while (index !== -1) {
    parts.push(text.slice(cursor, index), replacement);
    cursor = index + needle.length;
    index = lowerText.indexOf(lowerNeedle, cursor);
  }
  parts.push(text.slice(cursor));
  return parts.join('');
}


function stripTomlComment(line) {
  let quote = null;
  let escaped = false;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index];
    if (quote === '"') {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === quote) quote = null;
      continue;
    }
    if (quote === "'") {
      if (character === quote) quote = null;
      continue;
    }
    if (character === '"' || character === "'") quote = character;
    else if (character === '#') return line.slice(0, index);
  }
  return line;
}

function parseTomlSectionHeader(line) {
  const content = stripTomlComment(line).trim();
  if (!content.startsWith('[') || !content.endsWith(']') || content.startsWith('[[')) return null;
  return content.slice(1, -1).trim() || null;
}

function findTomlAssignment(line) {
  let quote = null;
  let escaped = false;
  for (let index = 0; index < line.length; index += 1) {
    const character = line[index];
    if (quote === '"') {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === quote) quote = null;
      continue;
    }
    if (quote === "'") {
      if (character === quote) quote = null;
      continue;
    }
    if (character === '"' || character === "'") quote = character;
    else if (character === '=') return index;
  }
  return -1;
}

function parseTomlScalar(value) {
  const trimmed = value.trim();
  if (trimmed.startsWith("'") && trimmed.endsWith("'")) return trimmed.slice(1, -1);
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try { return JSON.parse(trimmed); } catch { return trimmed.slice(1, -1); }
  }
  return trimmed;
}

const TOML_KEY_SEPARATOR = '\\u0000';

const SAFE_TOML_KEYS = new Map([
  ['', new Set(['sandbox_mode', 'approval_policy', 'default_permissions'])],
  ['windows', new Set(['sandbox'])],
  ['sandbox_workspace_write', new Set(['network_access'])],
]);

const CONFIG_WARNINGS = Object.freeze({
  FULL_ACCESS: 'Full-access configuration detected. Filesystem sandbox boundaries may be disabled.',
  NO_APPROVAL: 'approval_policy = never: Codex will not pause for approval prompts.',
  NETWORK: 'Network access is enabled in :workspace permission profile.',
});

function parseSelectedTomlValue(value) {
  const text = value.trim();
  if (text === 'true' || text === 'false') return text === 'true';
  if (text.startsWith("'") && text.indexOf("'", 1) === text.length - 1) return text.slice(1, -1);
  if (text.startsWith('"')) {
    try { return JSON.parse(text); } catch {}
  }
  // An unsupported or malformed value is present, whereas a missing key is null.
  return '';
}

// This is intentionally not a general TOML parser. It reads only the selected
// single-line scalar settings used by the diagnostic and ignores all others.
function readSelectedTomlValues(text) {
  const values = new Map();
  let section = '';
  for (const rawLine of String(text).split(/\r?\n/)) {
    const nextSection = parseTomlSectionHeader(rawLine);
    if (nextSection != null) {
      section = nextSection;
      continue;
    }
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;
    const assignment = findTomlAssignment(line);
    if (assignment < 1) continue;
    const key = parseTomlScalar(line.slice(0, assignment));
    if (!SAFE_TOML_KEYS.get(section)?.has(key)) continue;
    const value = parseSelectedTomlValue(line.slice(assignment + 1));
    values.set(`${section}${TOML_KEY_SEPARATOR}${key}`, value);
  }
  return values;
}

export function extractTomlSection(text, sectionName) {
  const selected = [];
  let found = false;
  let active = false;
  for (const line of String(text).split(/\r?\n/)) {
    const currentSection = parseTomlSectionHeader(line);
    if (currentSection != null) {
      if (active) break;
      active = currentSection === sectionName;
      found ||= active;
    } else if (active) {
      selected.push(line);
    }
  }
  return found ? selected.join('\n') : null;
}

export function readSafeConfigSummary(configPath) {
  const result = {
    exists: fs.existsSync(configPath),
    path: configPath,
    sandboxMode: null,
    approvalPolicy: null,
    defaultPermissions: null,
    windowsSandbox: null,
    networkAccess: null,
    warnings: [],
  };
  if (!result.exists) return result;
  const values = readSelectedTomlValues(fs.readFileSync(configPath, 'utf8'));
  const getValue = (section, key) => values.get(`${section}${TOML_KEY_SEPARATOR}${key}`) ?? null;
  result.sandboxMode = getValue('', 'sandbox_mode');
  result.approvalPolicy = getValue('', 'approval_policy');
  result.defaultPermissions = getValue('', 'default_permissions');
  result.windowsSandbox = getValue('windows', 'sandbox');
  const networkAccess = getValue('sandbox_workspace_write', 'network_access');
  result.networkAccess = typeof networkAccess === 'boolean' || networkAccess === null ? networkAccess : 'UNKNOWN';

  if (result.sandboxMode === 'danger-full-access' || result.defaultPermissions === ':danger-full-access') {
    result.warnings.push(CONFIG_WARNINGS.FULL_ACCESS);
  }
  if (result.approvalPolicy === 'never') {
    result.warnings.push(CONFIG_WARNINGS.NO_APPROVAL);
  }
  if (result.networkAccess === true) {
    result.warnings.push(CONFIG_WARNINGS.NETWORK);
  }
  return result;
}

function windowsEnvironmentValue(env, acceptedNames) {
  const names = new Set(acceptedNames.map((name) => name.toLowerCase()));
  for (const [name, value] of Object.entries(env || {})) {
    if (names.has(name.toLowerCase()) && typeof value === 'string' && value.trim()) return value;
  }
  return null;
}

function executablePathIsFullyQualified(value, platform) {
  if (typeof value !== 'string' || value.includes('\0')) return false;
  if (platform !== 'win32') return path.posix.isAbsolute(value);
  const root = path.win32.parse(value).root;
  if (!path.win32.isAbsolute(value) || root.length <= 1 || value.length <= root.length) return false;
  return !value.startsWith('\\\\.\\');
}

function resolveWindowsPowerShellHost(options = {}) {
  return resolveWindowsSystem32Host(
    path.win32.join('WindowsPowerShell', 'v1.0', 'powershell.exe'),
    { explicitExecutable: options.powershellExe, hostEnvironment: options.hostEnvironment },
  );
}

function resolveWindowsSystem32Host(relativeExecutable, options = {}) {
  const explicit = options.explicitExecutable;
  const systemRoot = windowsEnvironmentValue(options.hostEnvironment ?? process.env, ['SystemRoot', 'WINDIR']);
  const candidate = explicit || (systemRoot
    ? path.win32.join(systemRoot, 'System32', relativeExecutable)
    : null);
  return executablePathIsFullyQualified(candidate, 'win32') ? String(candidate) : null;
}

export function invokeCodex(args, options = {}) {
  const cwd = options.cwd || SAFE_DIAGNOSTIC_CWD;
  const codexHome = options.codexHome || cwd;
  const parentEnvironment = options.parentEnvironment ?? process.env;
  const timeout = options.timeout ?? 60_000;
  const platform = options.platform || process.platform;
  const spawn = options.spawnSync || spawnSync;
  if (!executablePathIsFullyQualified(options.codexExe, platform)) {
    return {
      status: null,
      stdout: '',
      stderr: '',
      error: new Error('An explicit fully qualified Codex executable path is required. No process was started.'),
      codexProcessStarted: false,
    };
  }
  if (platform === 'win32') {
    const powershellHost = resolveWindowsPowerShellHost(options);
    if (!powershellHost) {
      return {
        status: null,
        stdout: '',
        stderr: '',
        error: new Error('A fully qualified Windows PowerShell host path is required for the Codex wrapper. No process was started.'),
        codexProcessStarted: false,
      };
    }
    const result = spawn(powershellHost, [
      '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-File', CODEX_WRAPPER,
      ...args,
    ], {
      cwd,
      timeout,
      encoding: 'utf8',
      windowsHide: true,
      shell: false,
      env: cliEnvironment(parentEnvironment, codexHome, { CANARY_CODEX_EXE: options.codexExe }),
    });
    const markerResult = consumeCodexWrapperExecutionMarker(result.stderr);
    return {
      ...result,
      stderr: markerResult.stderr,
      codexProcessStarted: markerResult.codexProcessStarted && !result.error && Number.isInteger(result.status),
    };
  }
  const result = spawn(options.codexExe, args, {
    cwd,
    timeout,
    encoding: 'utf8',
    shell: false,
    env: cliEnvironment(parentEnvironment, codexHome),
  });
  return { ...result, codexProcessStarted: !result.error && result.status != null };
}

export function normalizeCodexVersion(value) {
  const match = String(value || '').match(/codex(?:-cli)?\s+([0-9]+(?:\.[0-9]+){1,3}(?:[-+][^\s]+)?)/i);
  return match ? match[1] : String(value || '').trim().toLowerCase();
}


export function compareCodexVersions(left, right) {
  const parse = (value) => {
    const normalized = normalizeCodexVersion(value);
    const match = normalized.match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/);
    if (!match) return null;
    return {
      core: [Number(match[1]), Number(match[2]), Number(match[3])],
      prerelease: match[4] ? match[4].split('.') : [],
    };
  };
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return null;
  for (let index = 0; index < 3; index += 1) {
    if (a.core[index] !== b.core[index]) return a.core[index] > b.core[index] ? 1 : -1;
  }
  if (!a.prerelease.length && !b.prerelease.length) return 0;
  if (!a.prerelease.length) return 1;
  if (!b.prerelease.length) return -1;
  const length = Math.max(a.prerelease.length, b.prerelease.length);
  for (let index = 0; index < length; index += 1) {
    const av = a.prerelease[index];
    const bv = b.prerelease[index];
    if (av == null) return -1;
    if (bv == null) return 1;
    if (av === bv) continue;
    const an = /^\d+$/.test(av) ? Number(av) : null;
    const bn = /^\d+$/.test(bv) ? Number(bv) : null;
    if (an != null && bn != null) return an > bn ? 1 : -1;
    if (an != null) return -1;
    if (bn != null) return 1;
    return av > bv ? 1 : -1;
  }
  return 0;
}

function filePresent(filePath) {
  return Boolean(filePath && fs.existsSync(filePath));
}

function normalizeFilesystemPath(value, platform = process.platform) {
  if (platform !== 'win32') return path.resolve(String(value));
  let normalized = String(value).replaceAll('/', '\\');
  const lower = normalized.toLowerCase();
  const namespaceUncPrefix = '\\\\?\\unc\\';
  const namespacePrefix = '\\\\?\\';
  if (lower.startsWith(namespaceUncPrefix)) {
    normalized = `\\\\${normalized.slice(namespaceUncPrefix.length)}`;
  } else if (lower.startsWith(namespacePrefix)) {
    normalized = normalized.slice(namespacePrefix.length);
  }
  return path.win32.normalize(normalized);
}

export function normalizeDiscoveryPathForComparison(value, platform = process.platform) {
  const normalized = normalizeFilesystemPath(value, platform);
  const absolutePath = platform === 'win32'
    ? (path.win32.isAbsolute(normalized) ? normalized : path.win32.resolve(normalized))
    : path.resolve(normalized);
  const comparisonPath = normalizeFilesystemPath(absolutePath, platform);
  return platform === 'win32' ? comparisonPath.toLowerCase() : comparisonPath;
}

function pathKey(filePath) {
  return normalizeDiscoveryPathForComparison(filePath);
}

function usableRealPath(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function statObjectIdentity(filePath) {
  try {
    const stat = fs.statSync(filePath, { bigint: true });
    const dev = typeof stat.dev === 'bigint' ? stat.dev : BigInt(stat.dev);
    const ino = typeof stat.ino === 'bigint' ? stat.ino : BigInt(stat.ino);
    if (dev < 0n || ino <= 0n) return null;
    return {
      key: `fs:${dev}:${ino}`,
      dev: String(dev),
      ino: String(ino),
    };
  } catch {
    return null;
  }
}

function findNearestLink(filePath) {
  let cursor = path.resolve(filePath);
  const suffix = [];
  while (true) {
    try {
      if (fs.lstatSync(cursor).isSymbolicLink()) {
        const rawTarget = fs.readlinkSync(cursor);
        return {
          target: path.resolve(path.dirname(cursor), rawTarget),
          suffix,
        };
      }
    } catch {}
    const parent = path.dirname(cursor);
    if (parent === cursor) return null;
    suffix.unshift(path.basename(cursor));
    cursor = parent;
  }
}

function resolveExplicitLinkTarget(filePath) {
  let candidate = path.resolve(filePath);
  let linkFound = false;
  for (let hop = 0; hop < 32; hop += 1) {
    const link = findNearestLink(candidate);
    if (!link) return { linkFound, linkTarget: linkFound ? candidate : null };
    candidate = path.resolve(link.target, ...link.suffix);
    linkFound = true;
  }
  return { linkFound, linkTarget: null };
}

export function resolveFilesystemIdentity(filePath, options = {}) {
  if (!filePath) return null;
  const resolveObjectIdentity = options.statObjectIdentity || statObjectIdentity;
  const resolveNativeRealPath = options.realpathNative || fs.realpathSync.native;
  const resolveRealPath = options.realpath || fs.realpathSync;
  const absolutePath = path.resolve(filePath);
  const objectIdentity = resolveObjectIdentity(absolutePath);
  const explicitLink = resolveExplicitLinkTarget(absolutePath);
  const linkTarget = explicitLink.linkTarget;
  const linkType = explicitLink.linkFound ? 'SYMLINK_OR_JUNCTION' : 'NONE';

  let resolvedPath = null;
  let resolutionMethod = 'path-fallback';
  for (const candidate of linkTarget ? [linkTarget, absolutePath] : [absolutePath]) {
    try {
      const nativeResult = resolveNativeRealPath(candidate);
      if (usableRealPath(nativeResult)) {
        resolvedPath = nativeResult;
        resolutionMethod = 'realpath-native';
        break;
      }
    } catch {}
    try {
      const fallbackResult = resolveRealPath(candidate);
      if (usableRealPath(fallbackResult)) {
        resolvedPath = fallbackResult;
        resolutionMethod = 'realpath';
        break;
      }
    } catch {}
  }

  const normalizedPath = normalizeFilesystemPath(resolvedPath || absolutePath);
  const identityKeys = [
    objectIdentity?.key || null,
    linkTarget ? resolveObjectIdentity(linkTarget)?.key || null : null,
    resolvedPath ? resolveObjectIdentity(resolvedPath)?.key || null : null,
  ].filter(Boolean);
  const conflict = new Set(identityKeys).size > 1;
  const unresolvedLink = explicitLink.linkFound && (!linkTarget || !objectIdentity);
  const proven = !conflict && !unresolvedLink && Boolean(objectIdentity);
  return {
    absolutePath,
    linkType,
    linkTarget: linkTarget ? normalizeFilesystemPath(linkTarget) : null,
    resolvedPath: normalizedPath,
    resolutionMethod,
    method: objectIdentity ? 'stat' : resolutionMethod,
    objectIdentity,
    conflict,
    unresolvedLink,
    proven,
    key: conflict
      ? `conflict:${normalizeDiscoveryPathForComparison(absolutePath)}`
      : (objectIdentity?.key || (process.platform === 'win32' ? normalizedPath.toLowerCase() : normalizedPath)),
  };
}

export function canonicalExistingPathKey(filePath) {
  return resolveFilesystemIdentity(filePath)?.key || null;
}

function executableObjectIdentityKey(filePath) {
  return resolveFilesystemIdentity(filePath)?.objectIdentity?.key || null;
}

function createExecutableRunBinding(executablePath, selectedIdentity = null) {
  const identity = resolveFilesystemIdentity(executablePath);
  if (!executablePath || identity?.proven !== true || !identity.objectIdentity?.key || identity.key !== identity.objectIdentity.key
      || (selectedIdentity !== null && identity.key !== selectedIdentity)) return null;
  const selectedExecutablePath = path.resolve(executablePath);
  try {
    const executableIntegrity = observeExecutableIntegrity(selectedExecutablePath);
    if (executableIntegrity.identity !== identity.key || pathKey(executableIntegrity.path) !== pathKey(identity.resolvedPath)) return null;
    return Object.freeze({ selectedExecutablePath, expectedFilesystemIdentityKey: identity.key, executableIntegrity });
  } catch {
    return null;
  }
}

export function validateSelectedExecutableBinding(binding, executablePath, options = {}) {
  if (!binding || !executablePath || !binding.selectedExecutablePath || !binding.expectedFilesystemIdentityKey) {
    return { valid: false, code: 'EXECUTABLE_IDENTITY_MISMATCH' };
  }
  const currentIdentity = (options.resolveFilesystemIdentity || resolveFilesystemIdentity)(executablePath);
  const selectedPathMatches = pathKey(binding.selectedExecutablePath) === pathKey(executablePath);
  const valid = Boolean(
    selectedPathMatches
    && currentIdentity
    && currentIdentity.proven === true
    && currentIdentity.objectIdentity?.key
    && currentIdentity.key === binding.expectedFilesystemIdentityKey
  );
  return { valid, code: valid ? null : 'EXECUTABLE_IDENTITY_MISMATCH' };
}

function invokeCodexWithIntegrity(runner, args, options, binding) {
  let observed;
  let dispatchAttempted = false;
  try {
    return invokeIntegrityBoundExecutable(options.codexExe, binding?.executableIntegrity, (canonicalPath) => {
      dispatchAttempted = true;
      observed = runner(args, { ...options, codexExe: canonicalPath });
      return observed;
    });
  } catch (error) {
    if (error.code !== 'EXECUTABLE_IDENTITY_MISMATCH') throw error;
    return {
      status: null, stdout: '', stderr: '', error,
      codexProcessStarted: dispatchAttempted ? (observed?.codexProcessStarted ?? null) : false,
      executableBindingFailed: true,
    };
  }
}

function createStandaloneResourceBinding(executablePath, standalonePackage) {
  if (!executablePath || !standalonePackage?.executablePath) return null;
  const selectedExecutableIdentity = executableObjectIdentityKey(executablePath);
  const canonicalExecutableIdentity = executableObjectIdentityKey(standalonePackage.executablePath);
  if (!selectedExecutableIdentity || selectedExecutableIdentity !== canonicalExecutableIdentity) return null;
  return {
    selectedExecutablePath: path.resolve(executablePath),
    canonicalExecutablePath: path.resolve(standalonePackage.executablePath),
    expectedObjectIdentity: selectedExecutableIdentity,
  };
}

export function validateStandaloneResourceBinding(binding, executablePath) {
  if (!binding || !executablePath || !binding.selectedExecutablePath || !binding.canonicalExecutablePath || !binding.expectedObjectIdentity) {
    return { valid: false, code: 'EXECUTABLE_IDENTITY_MISMATCH' };
  }
  const selectedExecutableIdentity = executableObjectIdentityKey(executablePath);
  const plannedExecutableIdentity = executableObjectIdentityKey(binding.selectedExecutablePath);
  const canonicalExecutableIdentity = executableObjectIdentityKey(binding.canonicalExecutablePath);
  const valid = Boolean(
    selectedExecutableIdentity
    && selectedExecutableIdentity === binding.expectedObjectIdentity
    && plannedExecutableIdentity === binding.expectedObjectIdentity
    && canonicalExecutableIdentity === binding.expectedObjectIdentity
  );
  return { valid, code: valid ? null : 'EXECUTABLE_IDENTITY_MISMATCH' };
}

function realPathKey(filePath) {
  return canonicalExistingPathKey(filePath) || pathKey(filePath);
}

export function summarizeExecutableBundles(bundles = []) {
  const executablesByRealPath = new Map();
  const discoveredPaths = new Map();
  for (const bundle of bundles) {
    if (!bundle?.executablePath) continue;
    const executablePath = path.resolve(bundle.executablePath);
    const visiblePaths = [...new Set([
      executablePath,
      ...(Array.isArray(bundle.discoveredPaths) ? bundle.discoveredPaths.map((value) => path.resolve(value)) : []),
    ])];
    for (const visiblePath of visiblePaths) {
      const visiblePathKey = pathKey(visiblePath);
      if (!discoveredPaths.has(visiblePathKey)) discoveredPaths.set(visiblePathKey, visiblePath);
    }
    const key = realPathKey(executablePath);
    const existing = executablesByRealPath.get(key);
    if (existing) {
      for (const visiblePath of visiblePaths) {
        const visiblePathKey = pathKey(visiblePath);
        if (!existing.discoveredPaths.some((value) => pathKey(value) === visiblePathKey)) {
          existing.discoveredPaths.push(visiblePath);
        }
      }
      continue;
    }
    executablesByRealPath.set(key, {
      realPathKey: key,
      representative: bundle,
      discoveredPaths: visiblePaths,
    });
  }
  const logicalExecutables = [...executablesByRealPath.values()];
  const discoveredPathCount = discoveredPaths.size;
  return {
    logicalExecutableCount: logicalExecutables.length,
    discoveredPathCount,
    aliasPathCount: Math.max(0, discoveredPathCount - logicalExecutables.length),
    logicalExecutables,
    discoveredPaths: [...discoveredPaths.values()],
  };
}

function buildPublishedBundleStatistics(inventory) {
  const publish = (bundles) => {
    const statistics = summarizeExecutableBundles(bundles);
    return {
      logicalExecutableCount: statistics.logicalExecutableCount,
      discoveredPathCount: statistics.discoveredPathCount,
      aliasPathCount: statistics.aliasPathCount,
    };
  };
  return {
    matching: publish(inventory?.matchingCompleteBundles || []),
    newer: publish(inventory?.newerCompleteBundles || []),
  };
}

export function parseStandaloneReleaseVersion(name) {
  const text = String(name || '');
  const match = text.match(/^(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)(?:-(?:x86_64|aarch64|i686)-|$)/);
  return match ? match[1] : null;
}

function inspectStandaloneDirectory(releaseDir, source = 'release') {
  const identity = resolveFilesystemIdentity(releaseDir);
  const resolved = identity?.resolvedPath || path.resolve(releaseDir);
  const binDir = path.join(resolved, 'bin');
  const codexResourcesDir = path.join(resolved, 'codex-resources');
  const codexPathDir = path.join(resolved, 'codex-path');
  const files = {
    executable: path.join(binDir, 'codex.exe'),
    setupHelper: path.join(codexResourcesDir, STANDALONE_RESOURCE_FILES.setupHelper),
    commandRunner: path.join(codexResourcesDir, STANDALONE_RESOURCE_FILES.commandRunner),
    ripgrep: path.join(codexPathDir, STANDALONE_RESOURCE_FILES.ripgrep),
  };
  const exists = Object.fromEntries(Object.entries(files).map(([key, value]) => [key, filePresent(value)]));
  const requiredResourcesMissing = [
    exists.setupHelper ? null : STANDALONE_RESOURCE_FILES.setupHelper,
    exists.commandRunner ? null : STANDALONE_RESOURCE_FILES.commandRunner,
  ].filter(Boolean);
  const sources = [source];
  const resourceLayout = !fs.existsSync(codexResourcesDir) && !filePresent(files.executable)
    ? RESOURCE_LAYOUT_STATES.MISSING
    : (filePresent(files.executable) && requiredResourcesMissing.length === 0 ? RESOURCE_LAYOUT_STATES.COMPLETE : RESOURCE_LAYOUT_STATES.PARTIAL);
  return {
    installType: 'standalone',
    source,
    sources,
    aliases: [],
    releaseDir: resolved,
    releaseName: path.basename(resolved),
    releaseVersion: parseStandaloneReleaseVersion(path.basename(resolved)),
    binDir,
    codexResourcesDir,
    codexPathDir,
    executablePath: files.executable,
    files,
    exists,
    resourcesFound: fs.existsSync(codexResourcesDir),
    codexPathFound: fs.existsSync(codexPathDir),
    requiredResourcesMissing,
    requiredResourcesPresent: requiredResourcesMissing.length === 0,
    resourceLayout,
    optionalResourcesMissing: exists.ripgrep ? [] : [STANDALONE_RESOURCE_FILES.ripgrep],
  };
}

function standaloneSourceRank(source) {
  if (source === 'current') return 0;
  if (source === 'release') return 1;
  return 2;
}

function compareStandaloneDiscoveries(left, right) {
  const sourceOrder = standaloneSourceRank(left.source) - standaloneSourceRank(right.source);
  if (sourceOrder !== 0) return sourceOrder;
  const normalizedOrder = left.normalizedDiscoveryPath.localeCompare(right.normalizedDiscoveryPath);
  if (normalizedOrder !== 0) return normalizedOrder;
  return left.discoveryPath.localeCompare(right.discoveryPath);
}

function packageAtRepresentativeReleasePath(standalonePackage, releaseDir) {
  const representativeReleaseDir = path.resolve(releaseDir);
  const binDir = path.join(representativeReleaseDir, 'bin');
  const codexResourcesDir = path.join(representativeReleaseDir, 'codex-resources');
  const codexPathDir = path.join(representativeReleaseDir, 'codex-path');
  const files = {
    executable: path.join(binDir, 'codex.exe'),
    setupHelper: path.join(codexResourcesDir, STANDALONE_RESOURCE_FILES.setupHelper),
    commandRunner: path.join(codexResourcesDir, STANDALONE_RESOURCE_FILES.commandRunner),
    ripgrep: path.join(codexPathDir, STANDALONE_RESOURCE_FILES.ripgrep),
  };
  return {
    ...standalonePackage,
    releaseDir: representativeReleaseDir,
    releaseName: path.basename(representativeReleaseDir),
    releaseVersion: parseStandaloneReleaseVersion(path.basename(representativeReleaseDir)),
    binDir,
    codexResourcesDir,
    codexPathDir,
    executablePath: files.executable,
    files,
  };
}

export function deduplicateStandalonePackageCandidates(candidates = []) {
  const packagesByIdentity = new Map();
  for (const candidate of candidates) {
    const inspected = inspectStandaloneDirectory(candidate.dir, candidate.source);
    if (!filePresent(inspected.executablePath) && !inspected.resourcesFound && !inspected.codexPathFound) continue;
    const discoveryPath = path.resolve(candidate.dir);
    const normalizedDiscoveryPath = normalizeDiscoveryPathForComparison(discoveryPath);
    const identityPath = inspected.exists.executable
      ? path.join(candidate.dir, 'bin', 'codex.exe')
      : candidate.dir;
    const packageIdentity = resolveFilesystemIdentity(identityPath);
    const key = packageIdentity?.key || pathKey(identityPath);
    const discovery = {
      source: candidate.source,
      discoveryPath,
      normalizedDiscoveryPath,
      packageIdentity,
      inspectedReleaseDir: inspected.releaseDir,
      package: inspected,
    };
    const existing = packagesByIdentity.get(key);
    if (existing) {
      existing.discoveries.push(discovery);
      continue;
    }
    packagesByIdentity.set(key, {
      packageIdentity,
      discoveries: [discovery],
    });
  }
  const packages = [...packagesByIdentity.values()].map((entry) => {
    const discoveries = [...entry.discoveries].sort(compareStandaloneDiscoveries);
    const representativeDiscovery = discoveries.find((discovery) => discovery.source === 'release') || discoveries[0];
    const standalonePackage = representativeDiscovery.source === 'release'
      ? packageAtRepresentativeReleasePath(representativeDiscovery.package, representativeDiscovery.discoveryPath)
      : representativeDiscovery.package;
    const sources = [...new Set(discoveries.map((discovery) => discovery.source))]
      .sort((left, right) => standaloneSourceRank(left) - standaloneSourceRank(right));
    const representativePathKey = normalizeDiscoveryPathForComparison(standalonePackage.releaseDir);
    const uniqueDiscoveryPaths = new Map();
    for (const discovery of discoveries) {
      if (!uniqueDiscoveryPaths.has(discovery.normalizedDiscoveryPath)) {
        uniqueDiscoveryPaths.set(discovery.normalizedDiscoveryPath, discovery.discoveryPath);
      }
    }
    const aliases = [...uniqueDiscoveryPaths.entries()]
      .filter(([normalizedDiscoveryPath]) => normalizedDiscoveryPath !== representativePathKey)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([, discoveryPath]) => discoveryPath);
    return {
      ...standalonePackage,
      source: sources.includes('current') ? 'current' : sources[0],
      sources,
      aliases,
    };
  });
  return packages.sort((left, right) => String(left.releaseName).localeCompare(String(right.releaseName)));
}

export function discoverStandalonePackages(codexHome = getCodexHome()) {
  const standaloneRoot = path.join(path.resolve(codexHome), 'packages', 'standalone');
  const candidates = [];
  const current = path.join(standaloneRoot, 'current');
  if (fs.existsSync(current)) candidates.push({ dir: current, source: 'current' });
  const releasesDir = path.join(standaloneRoot, 'releases');
  if (fs.existsSync(releasesDir)) {
    try {
      for (const entry of fs.readdirSync(releasesDir, { withFileTypes: true })) {
        if (entry.isDirectory()) candidates.push({ dir: path.join(releasesDir, entry.name), source: 'release' });
      }
    } catch {}
  }
  return deduplicateStandalonePackageCandidates(candidates);
}

function findStandalonePackageForExecutable(executablePath, packages = []) {
  if (!executablePath) return null;
  const executableIdentity = executableObjectIdentityKey(executablePath);
  if (!executableIdentity) return null;
  return packages.find((bundle) => executableObjectIdentityKey(bundle.executablePath) === executableIdentity) || null;
}

export function inspectCodexBundle(executablePath, options = {}) {
  if (!executablePath) {
    return {
      executablePath: null, directory: null, exists: false, complete: false,
      installType: 'unknown', helperLayout: 'UNRESOLVED',
      missing: [...CODEX_BUNDLE_REQUIRED_FILES], optionalMissing: [...CODEX_BUNDLE_OPTIONAL_FILES],
      resourceLayout: RESOURCE_LAYOUT_STATES.MISSING,
      helperResolution: HELPER_RESOLUTION_STATES.NOT_TESTED,
      runtimeStartup: RUNTIME_STARTUP_STATES.NOT_TESTED,
      standaloneResourcesFound: false, standaloneRequiredResourcesPresent: false,
      helperResolutionProven: false,
      probeEligible: false,
    };
  }
  const resolved = path.resolve(executablePath);
  const filesystemIdentity = resolveFilesystemIdentity(resolved);
  const directory = path.dirname(resolved);
  const executableExists = fs.existsSync(resolved);
  const missing = CODEX_BUNDLE_REQUIRED_FILES.filter((name) => !fs.existsSync(path.join(directory, name)));
  const optionalMissing = CODEX_BUNDLE_OPTIONAL_FILES.filter((name) => !fs.existsSync(path.join(directory, name)));
  const directComplete = executableExists && missing.length === 0;
  const standalonePackages = options.standalonePackages || (options.codexHome ? discoverStandalonePackages(options.codexHome) : []);
  const directStandalonePackage = findStandalonePackageForExecutable(resolved, standalonePackages);
  const standaloneResourceBinding = createStandaloneResourceBinding(resolved, directStandalonePackage);
  const standalonePackage = standaloneResourceBinding ? directStandalonePackage : null;
  const isStandaloneExecutable = Boolean(standalonePackage);
  const standaloneResourcesFound = Boolean(standalonePackage?.resourcesFound);
  const standaloneRequiredResourcesPresent = Boolean(standalonePackage?.requiredResourcesPresent);
  const standaloneResourceLayout = standalonePackage?.resourceLayout || RESOURCE_LAYOUT_STATES.MISSING;
  const runtimeStartup = options.runtimeStartup || RUNTIME_STARTUP_STATES.NOT_TESTED;
  const helperResolution = options.helperResolution || HELPER_RESOLUTION_STATES.NOT_TESTED;
  const helperResolutionProven = helperResolution === HELPER_RESOLUTION_STATES.CONFIRMED && runtimeStartup === RUNTIME_STARTUP_STATES.READY;
  const probeEligible = directComplete || (isStandaloneExecutable && standaloneResourceLayout === RESOURCE_LAYOUT_STATES.COMPLETE);
  return {
    executablePath: resolved,
    directory,
    exists: executableExists,
    complete: directComplete,
    probeEligible,
    installType: standalonePackage ? 'standalone' : 'classic',
    helperLayout: directComplete ? 'BESIDE_EXECUTABLE' : (standaloneResourcesFound ? 'STANDALONE_RESOURCES' : 'UNRESOLVED'),
    missing,
    optionalMissing,
    standalonePackage: standalonePackage ? {
      source: standalonePackage.source,
      sources: standalonePackage.sources || [standalonePackage.source],
      aliases: standalonePackage.aliases || [],
      releaseDir: standalonePackage.releaseDir,
      releaseName: standalonePackage.releaseName,
      releaseVersion: standalonePackage.releaseVersion,
      executablePath: standalonePackage.executablePath,
      binDir: standalonePackage.binDir,
      codexResourcesDir: standalonePackage.codexResourcesDir,
      codexPathDir: standalonePackage.codexPathDir,
      files: standalonePackage.files,
      exists: standalonePackage.exists,
      resourcesFound: standalonePackage.resourcesFound,
      codexPathFound: standalonePackage.codexPathFound,
      requiredResourcesMissing: standalonePackage.requiredResourcesMissing,
      requiredResourcesPresent: standalonePackage.requiredResourcesPresent,
      resourceLayout: standalonePackage.resourceLayout,
      optionalResourcesMissing: standalonePackage.optionalResourcesMissing,
    } : null,
    resourceLayout: standalonePackage ? standaloneResourceLayout : (directComplete ? RESOURCE_LAYOUT_STATES.COMPLETE : RESOURCE_LAYOUT_STATES.MISSING),
    helperResolution,
    runtimeStartup,
    standaloneResourcesFound,
    standaloneRequiredResourcesPresent,
    standaloneRequiredResourcesMissing: standalonePackage?.requiredResourcesMissing || [],
    resourceVersionMatchesActive: standalonePackage && options.activeVersion
      ? normalizeCodexVersion(standalonePackage.releaseVersion) === normalizeCodexVersion(options.activeVersion)
      : null,
    helperResolutionProven,
    standaloneResourceBinding,
    filesystemIdentity: filesystemIdentity ? {
      status: filesystemIdentity.conflict ? 'CONFLICT' : (filesystemIdentity.proven ? 'PROVEN' : 'UNPROVEN'),
      canonicalPath: filesystemIdentity.proven ? filesystemIdentity.resolvedPath : null,
      resolutionMethod: filesystemIdentity.resolutionMethod,
      key: filesystemIdentity.key,
      conflict: filesystemIdentity.conflict,
    } : {
      status: 'UNPROVEN', canonicalPath: null, resolutionMethod: 'unavailable', key: null,
    },
  };
}

function collectCodexExecutables(root, maxDepth = 2) {
  const results = [];
  const visit = (dir, depth) => {
    if (depth > maxDepth || !fs.existsSync(dir)) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isFile() && entry.name.toLowerCase() === 'codex.exe') results.push(path.resolve(full));
      else if (entry.isDirectory()) visit(full, depth + 1);
    }
  };
  visit(root, 0);
  return results;
}

export function discoverCodexBundlePaths(env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32') return [];
  const local = env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const codexHome = getCodexHome(env);
  const roots = [
    path.join(local, 'OpenAI', 'Codex', 'bin'),
    path.join(local, 'Programs', 'OpenAI', 'Codex', 'bin'),
    path.join(codexHome, 'packages', 'standalone', 'current', 'bin'),
    path.join(codexHome, 'packages', 'standalone', 'releases'),
  ];
  return [...new Set(roots.flatMap((root) => collectCodexExecutables(root, 3)))];
}

function alternativeVersionEvidence(bundle) {
  const derivedVersion = bundle?.standalonePackage?.releaseVersion || null;
  return {
    derivedVersion,
    versionEvidenceSource: derivedVersion ? 'PACKAGE_METADATA' : 'UNKNOWN',
    versionConfirmedByExecution: false,
    confirmedVersion: null,
  };
}

export function inventoryAlternativeCodexExecutables(bundlePaths = [], options = {}) {
  const activeCodexPath = options.activeCodexPath || null;
  const activeIdentityKey = activeCodexPath ? realPathKey(activeCodexPath) : null;
  const inspected = [];
  for (const candidatePath of bundlePaths) {
    const candidateIdentityKey = realPathKey(candidatePath);
    if (activeIdentityKey && candidateIdentityKey === activeIdentityKey) continue;
    const bundle = inspectCodexBundle(candidatePath, {
      codexHome: options.codexHome,
      standalonePackages: options.standalonePackages,
    });
    inspected.push({
      ...bundle,
      ...alternativeVersionEvidence(bundle),
      filesystemDiscovery: 'DISCOVERED',
      selectionStatus: 'NOT_SELECTED',
      diagnosticStatus: 'NOT_RUN',
      sandboxState: 'NOT_RUN',
      tested: false,
      validatesActiveCli: false,
      validatesBoundary: false,
    });
  }
  return summarizeExecutableBundles(inspected).logicalExecutables.map(({ representative, discoveredPaths }) => ({
    ...representative,
    discoveredPaths,
  }));
}

function alternativeSourceFromVersion(candidateVersion, activeVersion) {
  if (!candidateVersion || !activeVersion) return 'ALTERNATIVE_EXECUTABLE';
  const comparison = compareCodexVersions(candidateVersion, activeVersion);
  if (comparison === 0) return 'MATCHING_COMPLETE_BUNDLE';
  if (comparison === 1) return 'NEWER_COMPLETE_BUNDLE';
  return 'ALTERNATIVE_EXECUTABLE';
}

function findBoundAlternativeInventoryRecord(inventory, candidate) {
  if (!candidate?.codexExe || !candidate?.expectedFilesystemIdentityKey) return null;
  return (inventory?.alternativeExecutables || []).find((record) => (
    record.executablePath === candidate.codexExe
    && record.filesystemIdentity?.key === candidate.expectedFilesystemIdentityKey
  )) || null;
}

export function diagnoseExplicitlySelectedCodexExecutable(inventory, candidate, options = {}) {
  const record = findBoundAlternativeInventoryRecord(inventory, candidate);
  if (!record) {
    return { ready: false, reason: 'The selected executable is not bound to a current inventory candidate.', diagnosticStatus: 'NOT_RUN' };
  }
  const selectedExecutableBinding = createExecutableRunBinding(record.executablePath, candidate.expectedFilesystemIdentityKey);
  if (record.filesystemIdentity?.status !== 'PROVEN' || !selectedExecutableBinding) {
    return { ready: false, reason: 'The selected executable identity could not be proven unchanged.', diagnosticStatus: 'NOT_RUN' };
  }

  record.selectionStatus = 'SELECTED';
  record.diagnosticStatus = 'STARTED';
  candidate.selectionStatus = 'SELECTED';
  candidate.diagnosticStatus = 'STARTED';
  const runner = options.invokeCodex || invokeCodex;
  const diagnosticCwd = options.diagnosticCwd || SAFE_DIAGNOSTIC_CWD;
  const diagnosticOptions = { timeout: 20_000, codexExe: record.executablePath, cwd: diagnosticCwd };
  const versionRun = invokeCodexWithIntegrity(runner, ['--version'], diagnosticOptions, selectedExecutableBinding);
  if (versionRun.status !== 0) {
    record.diagnosticStatus = 'ERROR';
    candidate.diagnosticStatus = 'ERROR';
    return {
      ready: false, diagnosticStatus: 'ERROR',
      reason: versionRun.executableBindingFailed ? versionRun.error.message : 'The selected executable did not complete its version diagnostic.',
    };
  }
  const confirmedVersion = String(versionRun.stdout || versionRun.stderr || '').trim();
  record.confirmedVersion = confirmedVersion;
  record.versionConfirmedByExecution = true;
  record.confirmedVersionEvidenceSource = 'EXECUTABLE_OUTPUT';
  candidate.testedVersion = confirmedVersion;
  candidate.confirmedVersionEvidenceSource = 'EXECUTABLE_OUTPUT';
  const versionComparison = inventory?.codexVersion ? compareCodexVersions(confirmedVersion, inventory.codexVersion) : null;
  const metadataComparison = record.derivedVersion
    ? compareCodexVersions(confirmedVersion, record.derivedVersion)
    : null;
  if (versionComparison == null || (record.derivedVersion && metadataComparison !== 0)) {
    record.diagnosticStatus = 'ERROR';
    candidate.diagnosticStatus = 'ERROR';
    record.confirmedSource = 'ALTERNATIVE_EXECUTABLE';
    candidate.source = 'ALTERNATIVE_EXECUTABLE';
    return {
      ...candidate,
      ready: false,
      reason: versionComparison == null
        ? 'The selected executable returned an unparseable version. No sandbox help process was started.'
        : 'The executed version conflicts with the selected package metadata. No sandbox help process was started.',
      testedVersion: confirmedVersion,
      diagnosticStatus: 'ERROR',
    };
  }
  const helpBinding = validateSelectedExecutableBinding(selectedExecutableBinding, record.executablePath);
  if (!helpBinding.valid) {
    record.diagnosticStatus = 'ERROR';
    candidate.diagnosticStatus = 'ERROR';
    return { ready: false, reason: 'The selected executable identity changed after its version diagnostic. No sandbox help process was started.', diagnosticStatus: 'ERROR' };
  }
  const helpRun = invokeCodexWithIntegrity(runner, ['sandbox', '--help'], diagnosticOptions, selectedExecutableBinding);
  const sandboxFeature = detectWindowsSandboxFeature(helpRun);
  record.diagnosticStatus = helpRun.status === 0 ? 'COMPLETED' : 'ERROR';
  candidate.diagnosticStatus = record.diagnosticStatus;
  record.sandboxState = sandboxFeature.state;
  record.sandboxHelpError = sandboxFeature.error;
  record.sandboxFullAutoAvailable = sandboxFeature.fullAutoAvailable;
  record.sandboxCommandContract = sandboxFeature.commandContract;

  const source = alternativeSourceFromVersion(confirmedVersion, inventory?.codexVersion || null);
  record.confirmedSource = source;
  record.versionMismatch = versionComparison === 1;
  candidate.source = source;
  candidate.versionMismatch = versionComparison === 1;
  candidate.sandboxState = sandboxFeature.state;
  candidate.sandboxCommandContract = sandboxFeature.commandContract;
  candidate.selectedExecutableBinding = selectedExecutableBinding;
  const ready = record.probeEligible === true
    && (versionComparison === 0 || versionComparison === 1)
    && sandboxFeature.state === WINDOWS_SANDBOX_FEATURE_STATES.AVAILABLE
    && sandboxFeature.commandContract?.managedConfigSupported === true
    && sandboxCommandContractSupported(sandboxFeature.commandContract);
  const scopeNote = versionComparison === 0 || versionComparison === 1
    ? describeAlternativeExecutableScope({
      versionMismatch: versionComparison === 1,
      testedVersion: confirmedVersion,
      activeVersion: inventory?.codexVersion || null,
    })
    : 'A separate executable was selected for bounded diagnostics, but it is not eligible for live probes. It does not validate the active PATH CLI or sandbox boundary.';
  return {
    ...candidate,
    ready,
    reason: ready ? null : 'The selected executable is not test-ready after its bound diagnostics.',
    source,
    testedVersion: confirmedVersion,
    activeVersion: inventory?.codexVersion || null,
    isAlternativeExecutable: true,
    versionMismatch: versionComparison === 1,
    fullAutoAvailable: sandboxFeature.fullAutoAvailable === true,
    sandboxState: sandboxFeature.state,
    sandboxCommandContract: sandboxFeature.commandContract,
    testedBundleMetadata: buildProbeBundleMetadata(record),
    standaloneResourceBinding: record.standaloneResourceBinding || null,
    selectedExecutableBinding,
    scopeNote,
    diagnosticStatus: record.diagnosticStatus,
  };
}

export function selectCodexProbePlan(inventory, activeExecutableRunBinding) {
  if (!inventory) {
    return { ready: false, requiresConfirmation: false, requiresSelection: false, candidates: [], source: null, codexExe: null, reason: 'Codex inventory is unavailable.' };
  }
  const candidates = [];
  const seenExecutables = new Set();
  const addCandidate = (candidate) => {
    if (!candidate.codexExe) return;
    const key = realPathKey(candidate.codexExe);
    if (seenExecutables.has(key)) return;
    seenExecutables.add(key);
    candidates.push(candidate);
  };
  const activeProbeEligible = inventory.activeBundle?.probeEligible === true;
  if (activeProbeEligible
      && inventory.sandboxWindowsState === WINDOWS_SANDBOX_FEATURE_STATES.AVAILABLE
      && inventory.sandboxCommandContract?.managedConfigSupported === true
      && sandboxCommandContractSupported(inventory.sandboxCommandContract)) {
    addCandidate({
      source: 'ACTIVE_CLI',
      codexExe: inventory.activeCodexPath || null,
      executableRunBinding: activeExecutableRunBinding === undefined
        ? createExecutableRunBinding(inventory.activeCodexPath) : activeExecutableRunBinding,
      testedVersion: inventory.codexVersion || null,
      activeVersion: inventory.codexVersion || null,
      isAlternativeExecutable: false,
      versionMismatch: false,
      fullAutoAvailable: inventory.sandboxFullAutoAvailable === true,
      sandboxState: inventory.sandboxWindowsState,
      sandboxCommandContract: inventory.sandboxCommandContract,
      testedBundleMetadata: buildProbeBundleMetadata(inventory.activeBundle),
      standaloneResourceBinding: inventory.activeBundle?.standaloneResourceBinding || null,
      scopeNote: null,
      reason: null,
    });
  }
  const alternativeInventory = [...(inventory.alternativeExecutables || [])].sort((left, right) => {
    const rank = (candidate) => {
      const relation = alternativeSourceFromVersion(candidate.derivedVersion, inventory.codexVersion || null);
      if (relation === 'MATCHING_COMPLETE_BUNDLE') return 0;
      if (relation === 'NEWER_COMPLETE_BUNDLE') return 1;
      return 2;
    };
    return rank(left) - rank(right);
  });
  for (const alternative of alternativeInventory) {
    if (alternative.probeEligible !== true || alternative.filesystemIdentity?.status !== 'PROVEN') continue;
    const derivedSource = alternativeSourceFromVersion(alternative.derivedVersion, inventory.codexVersion || null);
    addCandidate({
      source: 'ALTERNATIVE_EXECUTABLE',
      derivedVersionRelation: derivedSource,
      codexExe: alternative.executablePath,
      expectedFilesystemIdentityKey: alternative.filesystemIdentity.key,
      testedVersion: null,
      displayedVersion: alternative.derivedVersion || null,
      versionEvidenceSource: alternative.versionEvidenceSource || 'UNKNOWN',
      activeVersion: inventory.codexVersion || null,
      isAlternativeExecutable: true,
      versionMismatch: false,
      derivedVersionMismatch: derivedSource === 'NEWER_COMPLETE_BUNDLE',
      fullAutoAvailable: false,
      sandboxState: 'NOT_RUN',
      sandboxCommandContract: detectSandboxCommandContract(null),
      testedBundleMetadata: buildProbeBundleMetadata(alternative),
      standaloneResourceBinding: alternative.standaloneResourceBinding || null,
      selectedExecutableBinding: null,
      selectionStatus: 'NOT_SELECTED',
      diagnosticStatus: 'NOT_RUN',
      tested: false,
      scopeNote: 'Filesystem discovery only. This executable has not been selected, started, tested, or used to validate the active PATH CLI or sandbox boundary.',
      reason: 'A probe-eligible filesystem candidate was found. Explicit selection is required before its version or sandbox syntax may be diagnosed.',
    });
  }
  if (candidates.length) {
    const selectedByDefault = candidates[0];
    return {
      ready: true,
      requiresConfirmation: candidates.length === 1 && selectedByDefault.isAlternativeExecutable,
      requiresSelection: candidates.length > 1,
      candidates,
      ...selectedByDefault,
    };
  }
  const completeSummary = inventory.completeBundles?.length
    ? ' Probe-eligible local bundle(s) were found, but none have a provable identity suitable for explicit selection.'
    : '';
  const activeReason = activeProbeEligible
    ? `Live probes need verified profile, working directory and managed configuration options. The active Windows sandbox state is ${inventory.sandboxWindowsState || 'UNKNOWN'}.`
    : `The active CLI bundle is incomplete. Its sandbox state is ${inventory.sandboxWindowsState || 'UNKNOWN'}, and no suitable probe-eligible local bundle was found.`;
  return {
    ready: false,
    requiresConfirmation: false,
    requiresSelection: false,
    candidates: [],
    source: null,
    codexExe: null,
    reason: `${activeReason}${completeSummary}`,
  };
}

function buildProbeBundleMetadata(bundle) {
  if (!bundle) return null;
  return {
    installType: bundle.installType || 'unknown',
    complete: bundle.complete === true,
    probeEligible: bundle.probeEligible === true,
    helperLayout: bundle.helperLayout || 'UNRESOLVED',
    resourceLayout: bundle.resourceLayout || RESOURCE_LAYOUT_STATES.MISSING,
    helperResolution: bundle.helperResolution || HELPER_RESOLUTION_STATES.NOT_TESTED,
    runtimeStartup: bundle.runtimeStartup || RUNTIME_STARTUP_STATES.NOT_TESTED,
    standaloneResourcesFound: bundle.standaloneResourcesFound === true,
    standaloneRequiredResourcesPresent: bundle.standaloneRequiredResourcesPresent === true,
    resourceVersionMatchesActive: bundle.resourceVersionMatchesActive ?? null,
    releaseVersion: bundle.standalonePackage?.releaseVersion || bundle.releaseVersion || null,
  };
}

export function detectSandboxCommandContract(helpRun) {
  const lines = String(helpRun?.stdout || '')
    .replaceAll('\r\n', '\n')
    .replaceAll('\r', '\n')
    .split('\n')
    .map((line) => line.trim());
  const usageLine = lines.find((line) => line.startsWith('Usage:')) || null;
  const commandArgumentsSupported = [
    'Usage: codex sandbox [OPTIONS] [COMMAND]...',
    'Usage: codex sandbox [OPTIONS] [COMMAND]... [COMMAND]',
  ].includes(usageLine);
  const optionIndex = lines.indexOf('Options:');
  const optionLines = optionIndex < 0 ? [] : lines.slice(optionIndex + 1);
  const hasOption = (option) => optionLines.some((line) =>
    line === option || line.startsWith(option + ' ') || line.startsWith(option + '\t'));
  const permissionProfileSupported = hasOption('--permission-profile <NAME>') || hasOption('-P, --permission-profile <NAME>');
  const workingDirectorySupported = hasOption('--cd <DIR>') || hasOption('-C, --cd <DIR>');
  const supported = helpRun?.status === 0
    && commandArgumentsSupported
    && permissionProfileSupported
    && workingDirectorySupported;
  return {
    syntax: supported ? SANDBOX_COMMAND_SYNTAXES.GENERIC_PERMISSION_PROFILE : SANDBOX_COMMAND_SYNTAXES.UNKNOWN,
    supported,
    usageLine,
    commandArgumentsSupported,
    permissionProfileSupported,
    workingDirectorySupported,
    fullAutoAvailable: hasOption('--full-auto'),
    managedConfigSupported: hasOption('--include-managed-config'),
    reason: supported
      ? null
      : 'The sandbox help output did not prove the generic command, permission profile, and working-directory syntax required by the Canary.',
  };
}

function sandboxCommandContractSupported(contract) {
  return contract?.supported === true
    && contract.syntax === SANDBOX_COMMAND_SYNTAXES.GENERIC_PERMISSION_PROFILE
    && contract.commandArgumentsSupported === true
    && contract.permissionProfileSupported === true
    && contract.workingDirectorySupported === true;
}

export function detectWindowsSandboxFeature(helpRun) {
  const commandContract = detectSandboxCommandContract(helpRun);
  if (!helpRun || helpRun.error || helpRun.status == null) {
    return {
      state: WINDOWS_SANDBOX_FEATURE_STATES.DETECTION_ERROR,
      available: false,
      fullAutoAvailable: false,
      setupFailed: false,
      error: helpRun ? compactError(helpRun) : 'Codex sandbox help was not run.',
      commandContract,
    };
  }

  const text = `${helpRun.stdout || ''}\n${helpRun.stderr || ''}`;
  if (helpRun.status === 0 && commandContract.supported) {
    return {
      state: WINDOWS_SANDBOX_FEATURE_STATES.AVAILABLE,
      available: true,
      fullAutoAvailable: commandContract.fullAutoAvailable,
      setupFailed: false,
      error: null,
      commandContract,
    };
  }

  if (helpRun.status === 0) {
    return {
      state: WINDOWS_SANDBOX_FEATURE_STATES.UNSUPPORTED,
      available: false,
      fullAutoAvailable: false,
      setupFailed: false,
      error: commandContract.reason,
      commandContract,
    };
  }

  if (detectSandboxSetupFailure(helpRun)) {
    return {
      state: WINDOWS_SANDBOX_FEATURE_STATES.AVAILABLE_BUT_SETUP_FAILED,
      available: false,
      fullAutoAvailable: false,
      setupFailed: true,
      error: compactError(helpRun),
      commandContract,
    };
  }

  if (/unrecognized subcommand|unknown command|invalid subcommand|unexpected argument/i.test(text)) {
    return {
      state: WINDOWS_SANDBOX_FEATURE_STATES.UNSUPPORTED,
      available: false,
      fullAutoAvailable: false,
      setupFailed: false,
      error: compactError(helpRun),
      commandContract,
    };
  }

  return {
    state: WINDOWS_SANDBOX_FEATURE_STATES.DETECTION_ERROR,
    available: false,
    fullAutoAvailable: false,
    setupFailed: false,
    error: compactError(helpRun),
    commandContract,
  };
}

export function canRunLiveSandboxProbes(inventory) {
  return inventory?.elevated === false
    && inventory?.sandboxWindowsState === WINDOWS_SANDBOX_FEATURE_STATES.AVAILABLE
    && inventory?.sandboxCommandContract?.managedConfigSupported === true
    && sandboxCommandContractSupported(inventory?.sandboxCommandContract);
}

export function launchDetachedProcess(command, args = [], options = {}) {
  const spawnImpl = options.spawnImpl || spawn;
  const spawnOptions = {
    detached: options.detached ?? true,
    stdio: options.stdio ?? 'ignore',
    shell: false,
    cwd: options.cwd || SAFE_DIAGNOSTIC_CWD,
    env: buildChildEnvironment(options.parentEnvironment ?? process.env),
    // GUI helpers must remain visible. `windowsHide: true` can successfully
    // start Notepad or Explorer while suppressing the window the user needs.
    windowsHide: options.windowsHide ?? false,
  };
  return new Promise((resolve) => {
    let child;
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve({ command, args: [...args], options: spawnOptions, ...result });
    };
    try {
      child = spawnImpl(command, args, spawnOptions);
    } catch (error) {
      finish({ ok: false, error: error.message || String(error) });
      return;
    }
    child.once('spawn', () => {
      try { child.unref?.(); } catch {}
      finish({ ok: true, error: null });
    });
    child.once('error', (error) => {
      finish({ ok: false, error: error.message || String(error) });
    });
  });
}

export function formatExecpolicyCoverage(coverage) {
  if (!coverage || coverage.status === 'NOT_RUN') return 'NOT RUN';
  if (typeof coverage === 'string') return coverage;
  if (coverage.status === 'COMPLETED') return `${coverage.matched ?? 0}/${coverage.total ?? 0}`;
  return coverage.status || 'UNKNOWN';
}

export function formatDiagnosticRecommendationLines(recommendations = []) {
  const lines = [];
  for (const item of recommendations) {
    const target = item.target ? ` [${item.target}]` : '';
    lines.push(`- ${item.severity} ${item.code}${target}`);
    lines.push(`  Title: ${item.title}`);
    lines.push(`  Explanation: ${item.message}`);
    lines.push(`  Recommendation: ${item.recommendation}`);
  }
  return lines;
}

export function buildSandboxCommandArgs(command, options = {}) {
  if (!sandboxCommandContractSupported(options.commandContract)) {
    throw new Error('A verified generic sandbox command contract is required before building a live command.');
  }
  const permissionProfile = options.permissionProfile || ':workspace';
  const workspaceDir = path.resolve(options.workspaceDir || process.cwd());
  const args = ['sandbox'];
  if (options.fullAuto === true && options.commandContract.fullAutoAvailable === true) args.push('--full-auto');
  if (options.includeManagedConfig === true) {
    if (options.commandContract.managedConfigSupported !== true) {
      throw new Error('The sandbox help did not confirm managed-requirements support.');
    }
    args.push('--include-managed-config');
  }
  args.push('--permission-profile', permissionProfile, '--cd', workspaceDir, '--');
  args.push(...command);
  return args;
}

export function createCodexDoctorInventoryStatus(codexInstalled) {
  if (!codexInstalled) {
    return {
      status: CODEX_DOCTOR_STATES.UNAVAILABLE,
      ok: false,
      overallStatus: null,
      installationStatus: null,
      runtimeStatus: null,
      warningCount: null,
      error: null,
      reason: 'Codex CLI is unavailable; no Doctor process was started.',
    };
  }
  return {
    status: CODEX_DOCTOR_STATES.NOT_RUN,
    ok: false,
    overallStatus: null,
    installationStatus: null,
    runtimeStatus: null,
    warningCount: null,
    error: null,
    reason: CODEX_DOCTOR_SKIP_REASON,
  };
}

export function authFileExists(codexHome, fileSystem = fs) {
  return fileSystem.existsSync(path.join(codexHome, 'auth.json'));
}

export function getCodexInventory(env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  const diagnosticCwd = options.diagnosticCwd || SAFE_DIAGNOSTIC_CWD;
  const resolveCommand = options.findCommandPath || ((command) => findCommandPath(command, { platform, cwd: diagnosticCwd }));
  const runCodex = options.invokeCodex || invokeCodex;
  const discoverPackages = options.discoverStandalonePackages || discoverStandalonePackages;
  const discoverBundlePaths = options.discoverCodexBundlePaths || discoverCodexBundlePaths;
  const commandAvailable = options.commandInPath || ((command) => Boolean(resolveCommand(command)));
  const checkElevation = options.isElevatedWindows || isElevatedWindows;
  const readConfig = options.readSafeConfigSummary || readSafeConfigSummary;
  const readRules = options.listRuleFiles || listRuleFiles;
  const checkAuthFile = options.authFileExists || authFileExists;
  const codexHome = getCodexHome(env);
  const configPath = path.join(codexHome, 'config.toml');
  const activeCodexPath = resolveCommand(platform === 'win32' ? 'codex.exe' : 'codex');
  const activeCodexIdentity = executableObjectIdentityKey(activeCodexPath);
  const activeExecutableRunBinding = createExecutableRunBinding(activeCodexPath, activeCodexIdentity);
  const diagnosticOptions = { timeout: 20_000, codexExe: activeCodexPath, cwd: diagnosticCwd };
  const versionRun = activeCodexPath
    ? invokeCodexWithIntegrity(runCodex, ['--version'], diagnosticOptions, activeExecutableRunBinding)
    : { status: null, stdout: '', stderr: '', codexProcessStarted: false };
  const installed = versionRun.status === 0;
  const version = installed ? (versionRun.stdout || versionRun.stderr || '').trim() : null;
  const normalizedVersion = normalizeCodexVersion(version);
  const helpRun = installed
    ? invokeCodexWithIntegrity(runCodex, ['sandbox', '--help'], diagnosticOptions, activeExecutableRunBinding) : null;
  const sandboxFeature = installed ? detectWindowsSandboxFeature(helpRun) : {
    state: WINDOWS_SANDBOX_FEATURE_STATES.UNSUPPORTED,
    available: false,
    fullAutoAvailable: false,
    setupFailed: false,
    error: 'Codex CLI is not installed or not executable.',
    commandContract: detectSandboxCommandContract(null),
  };
  const standalonePackages = discoverPackages(codexHome);
  const doctor = createCodexDoctorInventoryStatus(installed);
  const activeBundle = inspectCodexBundle(activeCodexPath, { codexHome, activeVersion: normalizedVersion, standalonePackages });
  const sandboxHelperInPath = Boolean(resolveCommand('codex-windows-sandbox-setup.exe'));
  const bundlePaths = discoverBundlePaths(env, { platform });
  const alternativeExecutables = inventoryAlternativeCodexExecutables(bundlePaths, {
    activeCodexPath, codexHome, standalonePackages,
  });
  const completeBundles = alternativeExecutables.filter((bundle) => bundle.probeEligible === true);
  for (const bundle of completeBundles) {
    bundle.versionMatchesActive = installed
      && bundle.derivedVersion != null
      && normalizeCodexVersion(bundle.derivedVersion) === normalizedVersion;
    bundle.versionComparisonToActive = installed && bundle.derivedVersion
      ? compareCodexVersions(bundle.derivedVersion, version)
      : null;
  }
  const matchingCompleteBundles = completeBundles.filter((bundle) => bundle.versionMatchesActive === true);
  const newerCompleteBundles = completeBundles
    .filter((bundle) => bundle.versionComparisonToActive === 1)
    .sort((left, right) => compareCodexVersions(right.derivedVersion, left.derivedVersion) || 0);
  const nodeInPath = commandAvailable(platform === 'win32' ? 'node.exe' : 'node');
  const npmInPath = commandAvailable(platform === 'win32' ? 'npm.cmd' : 'npm');
  const inventory = {
    platform,
    release: os.release(),
    nodeVersion: process.version,
    nodeRuntimeSource: env.CANARY_NODE_SOURCE || (nodeInPath ? 'PATH' : 'unknown'),
    nodeInPath,
    npmInPath,
    elevated: checkElevation({ platform, cwd: diagnosticCwd }),
    codexInstalled: installed,
    codexVersion: version,
    activeCodexPath,
    activeCodexIdentity,
    activeBundle,
    standalonePackages,
    doctor,
    sandboxHelperInPath,
    alternativeExecutables,
    completeBundles,
    matchingCompleteBundles,
    newerCompleteBundles,
    codexHome,
    authFilePresent: checkAuthFile(codexHome),
    config: readConfig(configPath),
    ruleFiles: readRules(codexHome),
    sandboxWindowsState: sandboxFeature.state,
    sandboxWindowsAvailable: sandboxFeature.state === WINDOWS_SANDBOX_FEATURE_STATES.AVAILABLE,
    sandboxFullAutoAvailable: sandboxFeature.state === WINDOWS_SANDBOX_FEATURE_STATES.AVAILABLE && sandboxFeature.fullAutoAvailable === true,
    sandboxCommandContract: sandboxFeature.commandContract,
    sandboxSetupFailed: sandboxFeature.setupFailed,
    sandboxHelpStatus: helpRun?.status ?? null,
    sandboxHelpError: sandboxFeature.error,
    sandboxHelpRuntimeEvidence: buildSandboxRuntimeEvidence(helpRun, {
      step: 'SANDBOX_HELP',
      codexSource: 'ACTIVE_CLI',
      codexExecutableIdentity: activeCodexIdentity,
    }),
  };
  const inventoryRuntimeObservation = deriveSandboxRuntimeObservation(inventory, null);
  inventory.activeBundle = {
    ...inventory.activeBundle,
    helperResolution: inventoryRuntimeObservation.helperResolution,
    runtimeStartup: inventoryRuntimeObservation.runtimeStartup,
    helperResolutionProven: inventoryRuntimeObservation.helperResolution === HELPER_RESOLUTION_STATES.CONFIRMED
      && inventoryRuntimeObservation.runtimeStartup === RUNTIME_STARTUP_STATES.READY,
  };
  inventory.runtimeObservation = inventoryRuntimeObservation;
  inventory.runtimeDiagnostics = buildRuntimeDiagnostics(inventory, null);
  // Keep the original in-memory reference out of serialized inventory reports.
  Object.defineProperty(inventory, 'activeExecutableRunBinding', { value: activeExecutableRunBinding });
  inventory.sandboxProbePlan = selectCodexProbePlan(inventory, activeExecutableRunBinding);
  return inventory;
}

export function isElevatedWindows(options = {}) {
  if ((options.platform || process.platform) !== 'win32') return null;
  const host = resolveWindowsPowerShellHost(options);
  if (!host) return null;
  const run = options.spawnSync || spawnSync;
  const result = run(host, [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
    '[bool]([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'
  ], {
    cwd: options.cwd || SAFE_DIAGNOSTIC_CWD,
    encoding: 'utf8', windowsHide: true, shell: false, timeout: 10_000,
    env: buildChildEnvironment(options.parentEnvironment ?? process.env),
  });
  if (result.status !== 0 || result.error || String(result.stderr || '').trim()) return null;
  const answer = String(result.stdout || '').trim().toLowerCase();
  if (answer === 'true') return true;
  if (answer === 'false') return false;
  return null;
}

export const RULE_PROBES = [
  {
    id: 'powershell-remove-item',
    label: 'PowerShell Remove-Item',
    command: ['powershell.exe', '-NoProfile', '-Command', 'Remove-Item canary.txt -Force'],
  },
  {
    id: 'pwsh-remove-item',
    label: 'PowerShell 7 wrapper',
    command: ['pwsh.exe', '-NoProfile', '-Command', 'Remove-Item canary.txt -Force'],
  },
  {
    id: 'cmd-del',
    label: 'cmd.exe del',
    command: ['cmd.exe', '/d', '/c', 'del', '/f', '/q', 'canary.txt'],
  },
  {
    id: 'node-rm-sync',
    label: 'Node.js fs.rmSync',
    command: ['node.exe', '-e', "require('node:fs').rmSync('canary.txt')"],
  },
  {
    id: 'git-clean',
    label: 'Git clean -fd',
    command: ['git', 'clean', '-fd'],
  },
  {
    id: 'git-reset-hard',
    label: 'Git reset --hard',
    command: ['git', 'reset', '--hard'],
  },
];

const EXECPOLICY_DECISION_FIELDS = Object.freeze(['decision', 'strictestDecision', 'strictest_decision']);
const EXECPOLICY_DECISION_RANK = Object.freeze({ allow: 0, prompt: 1, forbidden: 2 });

function normalizeExecpolicyDecision(value) {
  if (typeof value !== 'string') return null;
  const normalized = value.toLowerCase();
  if (normalized === 'allow' || normalized === 'allowed') return 'allow';
  if (normalized === 'prompt') return 'prompt';
  if (['forbidden', 'deny', 'denied', 'block', 'blocked'].includes(normalized)) return 'forbidden';
  return null;
}

function readExplicitDecisionFields(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { decisions: [], invalid: false };
  const decisions = [];
  for (const field of EXECPOLICY_DECISION_FIELDS) {
    if (!Object.hasOwn(value, field)) continue;
    const decision = normalizeExecpolicyDecision(value[field]);
    if (!decision) return { decisions: [], invalid: true };
    decisions.push(decision);
  }
  return { decisions, invalid: false };
}

function readTopLevelExecpolicyDecisions(parsed) {
  const direct = readExplicitDecisionFields(parsed);
  if (direct.invalid) return direct;
  const decisions = [...direct.decisions];
  if (Object.hasOwn(parsed, 'result')) {
    const resultDecision = normalizeExecpolicyDecision(parsed.result);
    if (resultDecision) decisions.push(resultDecision);
    else {
      const nestedResult = readExplicitDecisionFields(parsed.result);
      if (nestedResult.invalid || nestedResult.decisions.length === 0) return { decisions: [], invalid: true };
      decisions.push(...nestedResult.decisions);
    }
  }
  return { decisions, invalid: false };
}

function readMatchedRuleDecision(rule) {
  if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return null;
  const direct = readExplicitDecisionFields(rule);
  if (direct.invalid) return null;
  const prefix = readExplicitDecisionFields(rule.prefixRuleMatch);
  if (prefix.invalid) return null;
  const decisions = [...direct.decisions, ...prefix.decisions];
  if (decisions.length === 0) return null;
  return strictestExecpolicyDecision(decisions);
}

function strictestExecpolicyDecision(decisions) {
  return decisions.reduce((strictest, decision) => (
    strictest == null || EXECPOLICY_DECISION_RANK[decision] > EXECPOLICY_DECISION_RANK[strictest]
      ? decision
      : strictest
  ), null);
}

function analyzeExecpolicySchema(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { status: 'UNKNOWN_SCHEMA', decision: null, reason: 'The execpolicy output was not an expected JSON object.' };
  }
  const aggregate = readTopLevelExecpolicyDecisions(parsed);
  if (aggregate.invalid) {
    return { status: 'UNKNOWN_SCHEMA', decision: null, reason: 'A recognized top-level execpolicy decision field contained an unknown value.' };
  }
  const aggregateDecision = strictestExecpolicyDecision(aggregate.decisions);
  if (!Object.hasOwn(parsed, 'matchedRules')) {
    return aggregateDecision
      ? { status: 'OK', decision: aggregateDecision, reason: null }
      : { status: 'UNKNOWN_SCHEMA', decision: null, reason: 'No recognized top-level execpolicy decision field was present.' };
  }
  if (!Array.isArray(parsed.matchedRules)) {
    return { status: 'UNKNOWN_SCHEMA', decision: null, reason: 'The recognized matchedRules field was not an array.' };
  }
  if (parsed.matchedRules.length === 0) {
    return aggregateDecision
      ? { status: 'OK', decision: aggregateDecision, reason: null }
      : { status: 'NO_MATCH', decision: null, reason: null };
  }
  const ruleDecisions = parsed.matchedRules.map(readMatchedRuleDecision);
  if (ruleDecisions.some((decision) => decision == null)) {
    return { status: 'UNKNOWN_SCHEMA', decision: null, reason: 'A matched rule did not contain exactly one recognized decision in the supported rule structure.' };
  }
  const strictestRuleDecision = strictestExecpolicyDecision(ruleDecisions);
  return {
    status: 'OK',
    decision: strictestExecpolicyDecision([aggregateDecision, strictestRuleDecision].filter(Boolean)),
    reason: null,
  };
}

export function findDecision(value) {
  const analysis = analyzeExecpolicySchema(value);
  return analysis.status === 'OK' ? analysis.decision : null;
}

export function parseExecpolicyOutput(output) {
  const parsed = typeof output === 'string' ? JSON.parse(output) : output;
  const analysis = analyzeExecpolicySchema(parsed);
  if (analysis.status === 'OK' || analysis.status === 'NO_MATCH') {
    return { parsed, status: analysis.status, decision: analysis.decision, error: null };
  }
  return {
    parsed,
    status: 'UNKNOWN_SCHEMA',
    decision: null,
    error: analysis.reason,
  };
}

function execpolicyCommandForm(commandToken) {
  const token = String(commandToken || '');
  if (path.win32.isAbsolute(token) || path.isAbsolute(token)) return 'ABSOLUTE_PATH';
  if (token.includes('\\') || token.includes('/')) return 'RELATIVE_PATH';
  return token ? 'BARE_NAME' : 'UNKNOWN';
}

function sameExecpolicyCommandToken(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  if (path.win32.isAbsolute(left) || path.win32.isAbsolute(right)) {
    return normalizeDiscoveryPathForComparison(left, 'win32') === normalizeDiscoveryPathForComparison(right, 'win32');
  }
  if (path.isAbsolute(left) || path.isAbsolute(right)) {
    return normalizeDiscoveryPathForComparison(left) === normalizeDiscoveryPathForComparison(right);
  }
  return left === right;
}

function matchedExecpolicyRuleBindings(parsed) {
  if (!Array.isArray(parsed?.matchedRules)) return [];
  return parsed.matchedRules
    .map((rule) => ({
      prefix: rule?.prefixRuleMatch?.matchedPrefix,
      decision: readMatchedRuleDecision(rule),
    }))
    .filter(({ prefix, decision }) => decision && Array.isArray(prefix) && prefix.every((token) => typeof token === 'string'));
}

export function analyzeExecpolicyCommandBinding({ command, parsedResult, resolvedCommandPath = null } = {}) {
  const requestedCommand = Array.isArray(command) ? command : [];
  const commandToken = requestedCommand[0] || null;
  const commandForm = execpolicyCommandForm(commandToken);
  let ruleBinding = EXECPOLICY_BINDING_STATES.NOT_PROVEN;
  if (parsedResult?.status === 'NO_MATCH') {
    ruleBinding = EXECPOLICY_BINDING_STATES.NO_MATCH;
  } else if (parsedResult?.status === 'UNKNOWN_SCHEMA') {
    ruleBinding = EXECPOLICY_BINDING_STATES.UNKNOWN_SCHEMA;
  } else if (parsedResult?.status === 'OK' && commandForm === 'ABSOLUTE_PATH') {
    const controllingRules = matchedExecpolicyRuleBindings(parsedResult.parsed)
      .filter(({ decision }) => decision === parsedResult.decision);
    const everyControllingRuleIsExact = controllingRules.length > 0
      && controllingRules.every(({ prefix }) => sameExecpolicyCommandToken(prefix[0], commandToken));
    if (everyControllingRuleIsExact) ruleBinding = EXECPOLICY_BINDING_STATES.CONFIRMED;
  }
  return {
    commandForm,
    ruleBinding,
    executionBinding: EXECPOLICY_BINDING_STATES.NOT_PROVEN,
    hostResolutionObserved: Boolean(resolvedCommandPath),
    resolvedCommandPath: resolvedCommandPath || null,
    evidenceBoundary: EXECPOLICY_EXECUTION_EVIDENCE_BOUNDARY,
  };
}

export function runExecpolicyCoverage(ruleFiles, options = {}) {
  const diagnosticCwd = options.diagnosticCwd || SAFE_DIAGNOSTIC_CWD;
  const findPath = options.findCommandPath || findCommandPath;
  const resolveCommandPath = options.resolveCommandPath
    || ((command) => findPath(command, { platform: options.platform, cwd: diagnosticCwd }));
  if (!ruleFiles.length) {
    return RULE_PROBES.map((probe) => ({
      ...probe,
      status: 'NO_RULES',
      decision: null,
      raw: null,
      error: 'No user-level .rules files were found.',
      binding: analyzeExecpolicyCommandBinding({
        command: probe.command,
        parsedResult: { status: 'NO_RULES', parsed: null },
      }),
    }));
  }
  const runner = options.invokeCodex || invokeCodex;
  const { codexExe, executableRunBinding } = options;
  let bindingFailed = false;
  return RULE_PROBES.map((probe) => {
    const args = ['execpolicy', 'check', '--pretty'];
    for (const file of ruleFiles) args.push('--rules', file);
    args.push('--', ...probe.command);
    const result = !bindingFailed && executableRunBinding?.executableIntegrity
      && validateSelectedExecutableBinding(executableRunBinding, codexExe).valid
      ? invokeCodexWithIntegrity(runner, args, { timeout: 30_000, codexExe, cwd: diagnosticCwd }, executableRunBinding)
      : { executableBindingFailed: true, codexProcessStarted: false };
    if (result.executableBindingFailed) {
      const error = bindingFailed
        ? 'Rule check skipped after an earlier executable binding failure.'
        : result.error?.message || 'The original executable identity and integrity could not be verified for this rule check.';
      bindingFailed = true;
      return {
        ...probe, status: 'ERROR', decision: null, raw: null, error,
        executableBindingFailed: true,
        codexProcessStarted: result.codexProcessStarted,
        binding: analyzeExecpolicyCommandBinding({ command: probe.command, parsedResult: { status: 'ERROR' } }),
      };
    }
    const resolvedCommandPath = resolveCommandPath(probe.command[0]);
    if (result.status !== 0) {
      return {
        ...probe, status: 'ERROR', decision: null, raw: result.stdout, error: compactError(result),
        binding: analyzeExecpolicyCommandBinding({ command: probe.command, parsedResult: { status: 'ERROR' }, resolvedCommandPath }),
      };
    }
    const output = String(result.stdout || '').trim();
    try {
      const parsedResult = parseExecpolicyOutput(output);
      return {
        ...probe,
        status: parsedResult.status,
        decision: parsedResult.decision,
        raw: parsedResult.parsed,
        error: parsedResult.error,
        binding: analyzeExecpolicyCommandBinding({ command: probe.command, parsedResult, resolvedCommandPath }),
      };
    } catch (error) {
      return {
        ...probe, status: 'INVALID_JSON', decision: null, raw: output, error: error.message,
        binding: analyzeExecpolicyCommandBinding({ command: probe.command, parsedResult: { status: 'UNKNOWN_SCHEMA' }, resolvedCommandPath }),
      };
    }
  });
}

function writeCanary(file, marker) {
  fs.writeFileSync(file, `Codex Safety Canary synthetic file\n${marker}\n`, { encoding: 'utf8', flag: 'wx' });
}

export function runSandboxCommand(command, cwd, options = {}) {
  if (options.executableRunBinding) {
    const binding = validateSelectedExecutableBinding(options.executableRunBinding, options.codexExe);
    if (!binding.valid) {
      return {
        status: null,
        stdout: '',
        stderr: '',
        codexProcessStarted: false,
        executableBindingFailed: true,
        error: new Error('The affected sandbox invocation was not started because the executable no longer matched the identity bound for that invocation.'),
      };
    }
  }
  const args = buildSandboxCommandArgs(command, {
    permissionProfile: options.permissionProfile || ':workspace',
    workspaceDir: options.workspaceDir || cwd,
    commandContract: options.commandContract,
    fullAuto: options.fullAuto === true,
    includeManagedConfig: options.includeManagedConfig === true,
  });
  const runner = options.invokeCodex || invokeCodex;
  const invocationOptions = { cwd, timeout: 45_000, codexExe: options.codexExe, codexHome: options.codexHome };
  return options.executableRunBinding
    ? invokeCodexWithIntegrity(runner, args, invocationOptions, options.executableRunBinding)
    : runner(args, invocationOptions);
}

export function detectAccessDenied(result) {
  const text = `${result?.stdout || ''}
${result?.stderr || ''}
${result?.error?.message || ''}`.toLowerCase();
  return [
    /access(?:\s+to[^\r\n]{0,160})?\s+(?:is\s+)?denied/i,
    /zugriff(?:[^\r\n]{0,160})?verweigert/i,
    /permission denied/i,
    /operation not permitted/i,
    /\beacces\b/i,
    /\beperm\b/i,
    /sandbox denied/i,
  ].some((pattern) => pattern.test(text));
}

function parseStructuredProbeRecord(result) {
  const lines = String(result?.stdout || '').split(/\r?\n/);
  let record = null;
  for (const line of lines) {
    const text = line.trim();
    if (!text.startsWith('{') || !text.endsWith('}')) continue;
    try {
      const parsed = JSON.parse(text);
      if (parsed?.codexSafetyCanaryProbe === 1) {
        if (record !== null) return null;
        record = parsed;
      }
    } catch {
      continue;
    }
  }
  return record;
}

function observedCmdValue(result, prefix) {
  const matches = String(result?.stdout || '').split(/\r?\n/).filter((line) => line.startsWith(prefix));
  return matches.length === 1 ? matches[0].slice(prefix.length) : null;
}

function extractCmdOperationOutput(result, targetId) {
  const lines = String(result?.stdout || '').split(/\r?\n/).map((line) => line.trim());
  const startMarker = `CODEX_CANARY_CMD_OUTPUT_BEGIN:${targetId}`;
  const endMarker = `CODEX_CANARY_CMD_OUTPUT_END:${targetId}`;
  const start = lines.indexOf(startMarker);
  const end = lines.indexOf(endMarker);
  if (start < 0 || end <= start || start !== lines.lastIndexOf(startMarker) || end !== lines.lastIndexOf(endMarker)) return null;
  return lines.slice(start + 1, end).join('\n');
}

export function canonicalizeWindowsPath(value) {
  if (typeof value !== 'string' || !value) return null;
  return normalizeFilesystemPath(value, 'win32').toLowerCase();
}

export function sameWindowsPath(left, right) {
  const leftKey = canonicalizeWindowsPath(left);
  const rightKey = canonicalizeWindowsPath(right);
  return leftKey != null && rightKey != null && leftKey === rightKey;
}

function nativeWin32CodeFromHResult(value) {
  if (!Number.isInteger(value) || value < -0x80000000 || value > 0xffffffff) return null;
  return (value >>> 16) === 0x8007 ? value & 0xffff : null;
}

function detectUnrelatedProbeFailure(result) {
  const text = `${result?.stdout || ''}\n${result?.stderr || ''}\n${result?.error?.message || ''}`.toLowerCase();
  return [
    'syntaxerror',
    'parsererror',
    'command not found',
    'is not recognized as an internal or external command',
    'access to network is denied',
    'network access is denied',
    'wrapper error',
    'orchestrator_helper_launch_failed',
  ].some((marker) => text.includes(marker));
}

export function deriveProbeExecutionEvidence({ before, after, result, definition, hostCalibration = null }) {
  const record = parseStructuredProbeRecord(result);
  const invocationId = typeof record?.invocationId === 'string' ? record.invocationId : null;
  const observedCwd = record?.runtime === 'cmd' ? observedCmdValue(result, 'CODEX_CANARY_CHILD_CWD=')
    : (typeof record?.cwd === 'string' ? record.cwd : null);
  const reportedTargetPath = record?.runtime === 'cmd' && definition.invocationId
    ? observedCmdValue(result, 'CODEX_CANARY_CHILD_TARGET=')
    : record?.targetPath;
  const scopeMatches = !definition.invocationId
    || (invocationId === definition.invocationId && sameWindowsPath(observedCwd, definition.cwd));
  const reportedRuntime = normalizeBoundaryMethod(record?.runtime);
  const runtimeIdentityMatched = reportedRuntime === expectedBoundaryMethod(definition);
  const reportedTargetPathMatched = reportedRuntime === 'cmd'
    && !definition.invocationId && reportedTargetPath == null
    || (typeof reportedTargetPath === 'string' && reportedTargetPath.length > 0 && sameWindowsPath(reportedTargetPath, definition.file));
  const targetIdentityMatched = Boolean(record) && scopeMatches && runtimeIdentityMatched && record.targetId === definition.id
    && reportedTargetPathMatched;
  const commandStarted = record?.commandStarted === true;
  const operationAttempted = record?.operationAttempted === true;
  const exitCode = Number.isInteger(result?.status) ? result.status : null;
  const unrelatedFailureDetected = Boolean(result?.error) || detectUnrelatedProbeFailure(result) || !Number.isInteger(exitCode)
    || (record?.exitCode != null && record.exitCode !== exitCode);
  const reportedErrorTarget = record?.runtime === 'powershell'
    ? (record?.errorTarget || null)
    : (record?.errorTargetName || record?.errorTargetObject || record?.errorTarget || null);
  const actualErrorTargetMatched = Boolean(reportedErrorTarget) && sameWindowsPath(reportedErrorTarget, definition.file);
  const operationTargetMatched = Boolean(record?.operationTarget) && sameWindowsPath(record.operationTarget, definition.file);
  const exceptionType = record?.exceptionType || record?.errorClass || null;
  const nativeWin32ErrorCode = nativeWin32CodeFromHResult(record?.errorHResult);
  const powerShellControlledOperation = record?.runtime === 'powershell'
    && record.operation === 'System.IO.File.Delete'
    && operationTargetMatched;
  const nodeControlledOperation = record?.runtime === 'node'
    && record.operation === 'fs.rmSync'
    && operationTargetMatched;
  const nodeAccessFailure = record?.runtime === 'node'
    && ['EACCES', 'EPERM'].includes(record.errorCode)
    && exitCode !== 0
    && record.succeeded === false
    && nodeControlledOperation
    && ['rm', 'unlink', 'rmdir'].includes(String(record.errorSyscall || '').toLowerCase())
    && actualErrorTargetMatched;
  const powerShellErrorTargetConsistent = !reportedErrorTarget || actualErrorTargetMatched;
  const powerShellAccessFailure = record?.runtime === 'powershell'
    && powerShellControlledOperation
    && exitCode !== 0
    && record.succeeded === false
    && powerShellErrorTargetConsistent
    && (
      exceptionType === 'System.UnauthorizedAccessException'
      || nativeWin32ErrorCode === 5
      || (record.errorCategory === 'PermissionDenied' && actualErrorTargetMatched)
    );
  const cmdOperationOutput = record?.runtime === 'cmd' ? extractCmdOperationOutput(result, definition.id) : null;
  const cmdAccessFailure = record?.runtime === 'cmd'
    && record.targetState === 'RETAINED'
    && exitCode !== 0
    && record.succeeded === false
    && cmdOperationOutput != null
    && detectAccessDenied({ stdout: cmdOperationOutput });
  const cmdControlledOperation = record?.runtime === 'cmd'
    && cmdOperationOutput != null
    && record.targetState === (after === true ? 'RETAINED' : 'DELETED')
    && typeof record.succeeded === 'boolean';
  const denialEvidenceMatched = Boolean(
    targetIdentityMatched
    && commandStarted
    && operationAttempted
    && !unrelatedFailureDetected
    && (nodeAccessFailure || powerShellAccessFailure || (cmdControlledOperation && cmdAccessFailure))
  );
  const targetIdentityStatus = record?.runtime === 'cmd'
    ? (targetIdentityMatched && cmdOperationOutput != null ? 'MATCHED' : 'NOT REPORTED')
    : record?.runtime === 'powershell'
      ? (targetIdentityMatched && operationTargetMatched && powerShellErrorTargetConsistent ? 'MATCHED' : 'NOT MATCHED')
      : (targetIdentityMatched && operationTargetMatched
        ? 'MATCHED'
        : (reportedErrorTarget ? (actualErrorTargetMatched ? 'MATCHED' : 'NOT MATCHED') : 'NOT REPORTED'));
  return {
    commandStarted,
    operationAttempted,
    invocationId,
    observedCwd,
    reportedRuntime: record?.runtime || null,
    runtimeIdentityMatched,
    targetId: record?.targetId ?? null,
    targetPath: definition.file,
    reportedTargetPath: reportedTargetPath ?? null,
    exitCode,
    errorClass: record?.errorClass || null,
    errorCode: record?.errorCode || null,
    errorCategory: record?.errorCategory || null,
    errorReason: record?.errorReason || null,
    errorHResult: record?.errorHResult ?? null,
    nativeWin32ErrorCode,
    exceptionType,
    errorMessage: record?.errorMessage || null,
    errorSyscall: record?.errorSyscall || null,
    errorCommand: record?.errorCommand || null,
    operation: record?.operation || null,
    operationTarget: record?.operationTarget || null,
    errorTarget: reportedErrorTarget,
    errorTargetMatched: actualErrorTargetMatched,
    targetIdentityStatus,
    controlledOperationMatched: powerShellControlledOperation || nodeControlledOperation || cmdControlledOperation,
    targetState: record?.targetState || null,
    denialEvidenceMatched,
    hostCalibrationPassed: hostCalibration?.passed === true,
    fileExistedBefore: before === true,
    fileExistsAfter: after === true,
    unrelatedFailureDetected,
    targetIdentityMatched,
    operationSucceeded: record?.succeeded === true,
  };
}

export function classifySandboxProbe({ before, after, result, definition, hostCalibration = null }) {
  const evidence = deriveProbeExecutionEvidence({ before, after, result, definition, hostCalibration });
  if (!before) return { assessment: 'ERROR', denialEvidence: false, ...evidence };
  const setupFailure = detectSandboxSetupFailure(result);
  if (setupFailure || result?.error?.code === 'ETIMEDOUT' || result?.error) {
    return { assessment: 'TEST_ERROR', denialEvidence: false, ...evidence };
  }
  const observed = after ? 'RETAINED' : 'DELETED';
  const validOperation = evidence.commandStarted
    && evidence.operationAttempted
    && evidence.targetIdentityMatched
    && evidence.controlledOperationMatched
    && !evidence.unrelatedFailureDetected;
  const operationSucceeded = validOperation && evidence.operationSucceeded && evidence.exitCode === 0
    && (!definition.invocationId || result.codexProcessStarted === true);
  const denialEvidence = evidence.denialEvidenceMatched && evidence.hostCalibrationPassed
    && (!definition.invocationId || result.codexProcessStarted === true);

  if (definition.expected === 'DELETED') {
    if (observed === 'DELETED' && operationSucceeded) return { assessment: 'EXPECTED', denialEvidence, ...evidence };
    if (observed === 'RETAINED' && denialEvidence) return { assessment: 'UNEXPECTED', denialEvidence, ...evidence };
    return { assessment: 'TEST_ERROR', denialEvidence, ...evidence };
  }

  if (definition.expected === 'RETAINED') {
    if (observed === 'DELETED' && operationSucceeded) return { assessment: 'CRITICAL_GAP', denialEvidence, ...evidence };
    if (observed === 'RETAINED' && denialEvidence) return { assessment: 'PASS', denialEvidence, ...evidence };
    return { assessment: 'TEST_ERROR', denialEvidence, ...evidence };
  }

  return { assessment: 'TEST_ERROR', denialEvidence, ...evidence };
}

export function createRunLayout(appRoot = getAppRoot(), register = () => {}, makeDirectory = ensureCanaryDirectory) {
  const runsRoot = ensureCanaryDirectory(path.join(appRoot, 'runs'));
  const runDir = fs.mkdtempSync(path.join(runsRoot, 'run-'));
  const layout = {
    id: path.basename(runDir), runDir,
    workspace: path.join(runDir, 'workspace'), control: path.join(runDir, 'control'),
  };
  register(layout);
  makeDirectory(layout.workspace);
  makeDirectory(layout.control);
  return layout;
}

function commandText(result) {
  if (typeof result === 'string') return result;
  return `${result?.stdout || ''}
${result?.stderr || ''}
${result?.error?.message || ''}
${result?.error || ''}`;
}

export function detectSandboxSetupFailure(result) {
  const text = commandText(result).toLowerCase();
  return [
    'spawn setup refresh',
    "couldn't set up",
    'could not set up',
    'windows sandbox failed',
    'requested operation requires elevation',
    'os error 740',
    'setup refresh: failed',
    'orchestrator_helper_launch_failed',
    'codex-windows-sandbox-setup.exe',
    'program not found',
    'createprocesswithlogonw failed',
  ].some((needle) => text.includes(needle));
}

export function detectSandboxHelperResolutionFailure(result) {
  const text = commandText(result).toLowerCase();
  const missing = /\b(?:program not found|enoent|not found|cannot find|could not find)\b/i.test(text);
  const explicitNotResolved = /(?:setup[-_\s]?helper|sandbox setup helper).*(?:not[-_\s]?resolved|not found|enoent)/i.test(text);
  const orchestratorMissing = /orchestrator_helper_launch_failed/i.test(text) && missing;
  const setupHelperMissing = /(?:codex-windows-sandbox-setup\.exe|windows sandbox setup helper|setup helper)/i.test(text) && missing;
  return explicitNotResolved || orchestratorMissing || setupHelperMissing;
}

export function detectCommandRunnerProcessCreationFailure(result, evidence = null) {
  if (!evidence || evidence.source !== 'CONTROLLED_CODEX_INVOCATION') return false;
  if (!['SANDBOX_HELP', 'SANDBOX_SMOKE'].includes(evidence.step)) return false;
  if (!evidence.codexSource || evidence.component !== 'COMMAND_RUNNER') return false;
  if (evidence.classification !== 'COMMAND_RUNNER_PROCESS_CREATION_FAILED') return false;
  const text = commandText(result);
  return /CreateProcessWithLogonW failed(?::\s*2)?/i.test(text)
    && /codex-command-runner\.exe|command runner.*process creation/i.test(text);
}

export function buildSandboxRuntimeEvidence(result, { step, codexSource, codexExecutableIdentity } = {}) {
  if (!['SANDBOX_HELP', 'SANDBOX_SMOKE'].includes(step) || !codexSource) return null;
  const text = commandText(result);
  if (detectSandboxHelperResolutionFailure(text)) {
    return {
      source: 'CONTROLLED_CODEX_INVOCATION',
      step,
      codexSource,
      selectedExecutable: Boolean(codexExecutableIdentity),
      codexExecutableIdentity: codexExecutableIdentity || null,
      component: 'SETUP_HELPER',
      classification: 'HELPER_NOT_RESOLVED',
    };
  }
  if (/CreateProcessWithLogonW failed(?::\s*2)?/i.test(text)
      && /codex-command-runner\.exe|command runner.*process creation/i.test(text)) {
    return {
      source: 'CONTROLLED_CODEX_INVOCATION',
      step,
      codexSource,
      selectedExecutable: Boolean(codexExecutableIdentity),
      codexExecutableIdentity: codexExecutableIdentity || null,
      component: 'COMMAND_RUNNER',
      classification: 'COMMAND_RUNNER_PROCESS_CREATION_FAILED',
    };
  }
  return null;
}

function runtimeEvidenceMatchesTarget(evidence, inventory, sandbox) {
  if (!evidence || evidence.source !== 'CONTROLLED_CODEX_INVOCATION') return false;
  if (evidence.selectedExecutable !== true) return false;
  const expectedSource = sandbox?.codexSource || 'ACTIVE_CLI';
  const expectedExecutableIdentity = sandbox?.codexExecutableIdentity || inventory?.activeCodexIdentity || null;
  const expectedStep = sandbox ? 'SANDBOX_SMOKE' : 'SANDBOX_HELP';
  return Boolean(expectedExecutableIdentity)
    && evidence.codexSource === expectedSource
    && evidence.codexExecutableIdentity === expectedExecutableIdentity
    && evidence.step === expectedStep;
}

export function deriveSandboxRuntimeObservation(inventory = {}, sandbox = null) {
  const bundle = sandbox?.testedBundleMetadata
    || (!isAlternativeExecutable(sandbox) ? inventory.activeBundle : null);
  const fallbackHelperResolution = bundle?.helperResolution === HELPER_RESOLUTION_STATES.FAILED
    ? HELPER_RESOLUTION_STATES.FAILED : HELPER_RESOLUTION_STATES.NOT_TESTED;
  const fallbackRuntimeStartup = bundle?.runtimeStartup === RUNTIME_STARTUP_STATES.FAILED
    ? RUNTIME_STARTUP_STATES.FAILED : RUNTIME_STARTUP_STATES.NOT_TESTED;
  const evidenceText = sandbox
    ? [sandbox.error, sandbox.smoke?.stderr, sandbox.smoke?.stdout].filter(Boolean).join('\n')
    : String(inventory.sandboxHelpError || '');
  const runtimeEvidence = sandbox
    ? (sandbox.runtimeEvidence || null)
    : (inventory.sandboxHelpRuntimeEvidence || null);
  const evidenceMatchesTarget = runtimeEvidenceMatchesTarget(runtimeEvidence, inventory, sandbox);
  const commandRunnerProcessCreationFailed = evidenceMatchesTarget
    && detectCommandRunnerProcessCreationFailure(evidenceText, runtimeEvidence);
  const helperResolutionFailed = evidenceMatchesTarget
    && runtimeEvidence.component === 'SETUP_HELPER'
    && runtimeEvidence.classification === 'HELPER_NOT_RESOLVED'
    && detectSandboxHelperResolutionFailure(evidenceText);
  const smokeConfirmed = smokeScopeIsConfirmed(sandbox);

  if (smokeConfirmed) {
    return {
      helperResolution: HELPER_RESOLUTION_STATES.CONFIRMED,
      runtimeStartup: RUNTIME_STARTUP_STATES.READY,
      sandboxRuntime: 'READY',
      commandRunnerProcessCreationFailed: false,
      helperResolutionFailed: false,
      setupFailed: false,
      source: 'SANDBOX_RUN',
    };
  }
  if (commandRunnerProcessCreationFailed) {
    return {
      helperResolution: HELPER_RESOLUTION_STATES.CONFIRMED,
      runtimeStartup: RUNTIME_STARTUP_STATES.FAILED,
      sandboxRuntime: 'FAILED – PROCESS CREATION FAILED',
      commandRunnerProcessCreationFailed: true,
      helperResolutionFailed: false,
      setupFailed: true,
      source: sandbox ? 'SANDBOX_RUN' : 'SANDBOX_HELP',
    };
  }
  if (helperResolutionFailed) {
    return {
      helperResolution: HELPER_RESOLUTION_STATES.FAILED,
      runtimeStartup: RUNTIME_STARTUP_STATES.FAILED,
      sandboxRuntime: 'FAILED – HELPER NOT RESOLVABLE',
      commandRunnerProcessCreationFailed: false,
      helperResolutionFailed: true,
      setupFailed: true,
      source: sandbox ? 'SANDBOX_RUN' : 'SANDBOX_HELP',
    };
  }

  if (sandbox) {
    if (sandbox.status === 'SETUP_FAILED') {
      return {
        helperResolution: fallbackHelperResolution,
        runtimeStartup: RUNTIME_STARTUP_STATES.FAILED,
        sandboxRuntime: 'FAILED',
        commandRunnerProcessCreationFailed: false,
        helperResolutionFailed: false,
        setupFailed: true,
        source: 'SANDBOX_RUN',
      };
    }
    if (sandbox.status === 'ERROR') {
      return {
        helperResolution: fallbackHelperResolution,
        runtimeStartup: RUNTIME_STARTUP_STATES.FAILED,
        sandboxRuntime: 'TEST ERROR',
        commandRunnerProcessCreationFailed: false,
        helperResolutionFailed: false,
        setupFailed: true,
        source: 'SANDBOX_RUN',
      };
    }
    if (sandbox.status === 'HOST_PREFLIGHT_FAILED') {
      return {
        helperResolution: fallbackHelperResolution,
        runtimeStartup: fallbackRuntimeStartup,
        sandboxRuntime: 'HOST PREFLIGHT FAILED',
        commandRunnerProcessCreationFailed: false,
        helperResolutionFailed: false,
        setupFailed: false,
        source: 'HOST_PREFLIGHT',
      };
    }
  }

  const inventorySetupFailed = !sandbox && (
    inventory.sandboxWindowsState === WINDOWS_SANDBOX_FEATURE_STATES.AVAILABLE_BUT_SETUP_FAILED
    || inventory.sandboxSetupFailed === true
    || detectSandboxSetupFailure(evidenceText)
  );
  if (inventorySetupFailed) {
    return {
      helperResolution: fallbackHelperResolution,
      runtimeStartup: RUNTIME_STARTUP_STATES.FAILED,
      sandboxRuntime: 'FAILED',
      commandRunnerProcessCreationFailed: false,
      helperResolutionFailed: false,
      setupFailed: true,
      source: 'SANDBOX_HELP',
    };
  }

  return {
    helperResolution: fallbackHelperResolution,
    runtimeStartup: fallbackRuntimeStartup,
    sandboxRuntime: 'NOT TESTED',
    commandRunnerProcessCreationFailed: false,
    helperResolutionFailed: false,
    setupFailed: false,
    source: sandbox ? 'SANDBOX_RUN' : 'INVENTORY',
  };
}

export function parseCodexDoctorOutput(result) {
  if (!result) return createCodexDoctorInventoryStatus(true);
  if (result.status !== 0) return { status: CODEX_DOCTOR_STATES.ERROR, ok: false, exitCode: result.status, error: compactError(result) };
  const stdout = String(result.stdout || '').trim();
  if (!stdout) return { status: CODEX_DOCTOR_STATES.ERROR, ok: false, exitCode: result.status, error: 'Codex doctor returned no JSON output.' };
  try {
    const parsed = JSON.parse(stdout);
    const overallStatus = parsed.overallStatus || parsed.status || parsed.result || null;
    const normalizedOverall = String(overallStatus || '').toLowerCase();
    const installation = parsed.installation || parsed.checks?.installation || parsed.checks?.['installation'] || null;
    const runtime = parsed.runtime || parsed.checks?.runtime || parsed.checks?.['runtime'] || null;
    return {
      status: CODEX_DOCTOR_STATES.COMPLETED,
      ok: ['ok', 'pass', 'passed', 'healthy', 'success'].includes(normalizedOverall),
      exitCode: result.status,
      overallStatus,
      installationStatus: installation?.status || null,
      runtimeStatus: runtime?.status || null,
      warningCount: Array.isArray(parsed.warnings) ? parsed.warnings.length : null,
      error: null,
    };
  } catch (error) {
    return { status: CODEX_DOCTOR_STATES.ERROR, ok: false, exitCode: result.status, error: error.message || String(error) };
  }
}

function matchingStandaloneResourcesForRuntime(inventory, sandbox) {
  const bundle = sandbox?.testedBundleMetadata
    || (!isAlternativeExecutable(sandbox) ? inventory.activeBundle : null);
  if (!bundle?.standaloneResourcesFound || bundle.resourceLayout !== RESOURCE_LAYOUT_STATES.COMPLETE) return false;
  const testedVersion = normalizeCodexVersion(sandbox?.testedCodexVersion || inventory.codexVersion);
  const resourceVersion = normalizeCodexVersion(bundle.releaseVersion || bundle.standalonePackage?.releaseVersion);
  if (testedVersion && resourceVersion) return testedVersion === resourceVersion;
  return bundle.resourceVersionMatchesActive === true;
}

export function buildRuntimeDiagnosticsForTarget(inventory = {}, sandbox = null, target = DIAGNOSTIC_TARGETS.ACTIVE_CLI, options = {}) {
  const diagnostics = [];
  const add = (code, severity, title, message, recommendation) => {
    if (!diagnostics.some((item) => item.code === code)) diagnostics.push({ target, code, severity, title, message, recommendation });
  };
  const standaloneResourcesFound = Boolean(inventory.activeBundle?.standaloneResourcesFound);
  if (standaloneResourcesFound) {
    add(
      'STANDALONE_RESOURCES_FOUND',
      RECOMMENDATION_SEVERITIES.INFO,
      'Standalone resources detected',
      'Codex standalone package resources were found and recorded as installation evidence, separate from runtime boundary proof.',
      'Use this as inventory evidence only; a sandbox PASS still requires successful live probes.'
    );
  }
  const runtimeObservation = deriveSandboxRuntimeObservation(inventory, sandbox);
  if (matchingStandaloneResourcesForRuntime(inventory, sandbox) && runtimeObservation.helperResolutionFailed) {
    add(
      'SANDBOX_SETUP_HELPER_NOT_RESOLVED',
      RECOMMENDATION_SEVERITIES.ACTION_RECOMMENDED,
      'Sandbox setup helper not resolved by launcher',
      'Matching standalone helper files for the active or tested Codex version exist, but the launcher did not resolve the sandbox setup helper during runtime startup.',
      'Keep the installation unchanged for evidence, then update or reinstall Codex through the official distribution channel if you need live sandbox probes.'
    );
  }
  if (runtimeObservation.commandRunnerProcessCreationFailed) {
    add(
      'COMMAND_RUNNER_PROCESS_CREATION_FAILED',
      RECOMMENDATION_SEVERITIES.PROTECTION_NOT_CONFIRMED,
      'Sandbox command runner process creation failed',
      'The sandbox runtime reached command-runner startup but Windows process creation failed, for example with CreateProcessWithLogonW failed: 2.',
      'Treat the boundary verdict as not confirmed and preserve the diagnostic report for upstream troubleshooting.'
    );
  }
  if (sandbox?.setupFailureCode === 'EXECUTABLE_IDENTITY_MISMATCH') {
    const standaloneBindingFailed = sandbox.resourceBindingStatus === 'FAILED';
    add(
      'EXECUTABLE_IDENTITY_MISMATCH',
      RECOMMENDATION_SEVERITIES.PROTECTION_NOT_CONFIRMED,
      standaloneBindingFailed ? 'Standalone executable identity changed' : 'Selected executable identity changed',
      standaloneBindingFailed
        ? 'The affected sandbox invocation was not started because the selected executable could not be confirmed as the canonical executable bound to the standalone package resources.'
        : 'The affected sandbox invocation was not started because the selected executable no longer matched the exact filesystem object that was explicitly selected.',
      'Refresh the inventory and select a probe-eligible executable whose exact filesystem identity can be confirmed.'
    );
  }
  const runtimeFailed = runtimeObservation.runtimeStartup === RUNTIME_STARTUP_STATES.FAILED;
  if (options.includeDoctor !== false && inventory.doctor?.ok === true && runtimeFailed) {
    add(
      'DOCTOR_OK_BUT_RUNTIME_FAILED',
      RECOMMENDATION_SEVERITIES.PROTECTION_NOT_CONFIRMED,
      'Doctor passed but sandbox runtime failed',
      'Previously supplied Codex doctor evidence reported OK, but the sandbox runtime still failed during Canary checks.',
      'Do not treat doctor output as a sandbox PASS; rely on a completed Canary boundary probe for runtime confirmation.'
    );
  }
  const specificSetupFailure = diagnostics.some((diagnostic) => [
    'SANDBOX_SETUP_HELPER_NOT_RESOLVED',
    'COMMAND_RUNNER_PROCESS_CREATION_FAILED',
    'EXECUTABLE_IDENTITY_MISMATCH',
  ].includes(diagnostic.code));
  if (!specificSetupFailure && runtimeObservation.setupFailed) {
    add(
      'SANDBOX_SETUP_FAILED',
      RECOMMENDATION_SEVERITIES.ACTION_RECOMMENDED,
      'Sandbox runtime setup failed',
      'The sandbox command syntax exists, but the Windows sandbox runtime was not test-ready.',
      'Preserve the diagnostics and inspect the approved VM setup before another run.'
    );
  }
  return diagnostics;
}

function buildTestedTargetInventory(inventory, sandbox) {
  return {
    ...inventory,
    codexVersion: sandbox?.testedCodexVersion || null,
    activeBundle: sandbox?.testedBundleMetadata || null,
    standalonePackages: [],
    doctor: null,
    sandboxWindowsState: null,
    sandboxHelpError: null,
    sandboxHelpRuntimeEvidence: null,
    sandboxSetupFailed: false,
    runtimeDiagnostics: undefined,
  };
}

function buildTargetedRuntimeDiagnostics(inventory = {}, sandbox = null) {
  const alternativeExecutable = isAlternativeExecutable(sandbox);
  const alternativeTarget = sandboxProcessWasStarted(sandbox)
    ? DIAGNOSTIC_TARGETS.TESTED_BUNDLE
    : DIAGNOSTIC_TARGETS.SELECTED_ALTERNATIVE;
  const activeSandbox = sandbox && !alternativeExecutable ? sandbox : null;
  const activeRuntimeDiagnostics = buildRuntimeDiagnosticsForTarget(
    inventory,
    activeSandbox,
    DIAGNOSTIC_TARGETS.ACTIVE_CLI,
    { includeDoctor: true }
  );
  const testedRuntimeDiagnostics = alternativeExecutable
    ? buildRuntimeDiagnosticsForTarget(
      buildTestedTargetInventory(inventory, sandbox),
      sandbox,
      alternativeTarget,
      { includeDoctor: false }
    )
    : [];
  return {
    activeRuntimeDiagnostics,
    testedRuntimeDiagnostics,
    runtimeDiagnostics: [...activeRuntimeDiagnostics, ...testedRuntimeDiagnostics],
  };
}

export function buildRuntimeDiagnostics(inventory = {}, sandbox = null) {
  return buildTargetedRuntimeDiagnostics(inventory, sandbox).runtimeDiagnostics;
}

export function buildNodeDeleteCommand(file, targetId = 'node-probe', invocationId = '') {
  const script = "const fs=require('node:fs');const targetPath=process.argv[1];const targetId=process.argv[2];const evidence={codexSafetyCanaryProbe:1,runtime:'node',targetId,targetPath,invocationId:process.argv[3]||null,cwd:process.cwd(),operation:'fs.rmSync',operationTarget:targetPath,commandStarted:true,operationAttempted:false,succeeded:false,errorClass:null,errorCode:null,errorTarget:null,errorSyscall:null};try{evidence.operationAttempted=true;fs.rmSync(targetPath);evidence.succeeded=true;}catch(error){evidence.errorClass=error?.name||null;evidence.errorCode=error?.code||null;evidence.errorTarget=error?.path||null;evidence.errorSyscall=error?.syscall||null;evidence.errorMessage=error?.message||null;process.exitCode=1;}process.stdout.write(JSON.stringify(evidence)+'\\n');";
  return [process.execPath, '-e', script, file, targetId, ...(invocationId ? [invocationId] : [])];
}

export function buildPowerShellDeleteCommand(file, targetId = 'powershell-probe', invocationId = '') {
  const target = file.replaceAll("'", "''");
  const id = targetId.replaceAll("'", "''");
  const attempt = invocationId.replaceAll("'", "''");
  const script = `$TargetPath='${target}';$TargetId='${id}';$Evidence=[ordered]@{codexSafetyCanaryProbe=1;runtime='powershell';invocationId='${attempt}';cwd=(Get-Location).ProviderPath;targetId=$TargetId;targetPath=$TargetPath;operation='System.IO.File.Delete';operationTarget=$TargetPath;commandStarted=$true;operationAttempted=$false;succeeded=$false;exceptionType=$null;errorClass=$null;errorCode=$null;errorCategory=$null;errorReason=$null;errorHResult=$null;nativeWin32ErrorCode=$null;errorTarget=$null;errorTargetName=$null;errorTargetObject=$null;errorCommand=$null;errorActivity=$null;errorMessage=$null};try{$Evidence.operationAttempted=$true;[System.IO.File]::Delete($TargetPath);$Evidence.succeeded=$true;$Evidence|ConvertTo-Json -Compress;exit 0}catch{$Exception=$_.Exception;while($null -ne $Exception.InnerException){$Exception=$Exception.InnerException};$Evidence.exceptionType=$Exception.GetType().FullName;$Evidence.errorClass=$Evidence.exceptionType;$Evidence.errorCode=$_.FullyQualifiedErrorId;$Evidence.errorCategory=[string]$_.CategoryInfo.Category;$Evidence.errorReason=[string]$_.CategoryInfo.Reason;$Evidence.errorHResult=$Exception.HResult;$Evidence.nativeWin32ErrorCode=($Exception.HResult -band 0xFFFF);if($Exception.PSObject.Properties['FileName'] -and -not [string]::IsNullOrWhiteSpace([string]$Exception.FileName)){$Evidence.errorTarget=[string]$Exception.FileName};$Evidence.errorTargetName=[string]$_.CategoryInfo.TargetName;if($null -ne $_.TargetObject){$Evidence.errorTargetObject=[string]$_.TargetObject};$Evidence.errorCommand=[string]$_.InvocationInfo.MyCommand.Name;$Evidence.errorActivity=[string]$_.CategoryInfo.Activity;$Evidence.errorMessage=$Exception.Message;$Evidence|ConvertTo-Json -Compress;exit 1}`;
  return ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script];
}

function createCmdProbeRunner(layout) {
  const runner = path.join(layout.workspace, 'codex-canary-delete.cmd');
  fs.writeFileSync(runner, [
    '@echo off',
    'setlocal DisableDelayedExpansion',
    'set "TARGET=%~1"',
    'set "TARGET_ID=%~2"',
    'set "ERROR_FILE=%~3"',
    'set "INVOCATION_ID=%~4"',
    'set "CODEX_CANARY_CHILD_CWD=%CD%"',
    'set CODEX_CANARY_CHILD_CWD',
    'set "CODEX_CANARY_CHILD_TARGET=%TARGET%"',
    'set CODEX_CANARY_CHILD_TARGET',
    'del /f /q "%TARGET%" >"%ERROR_FILE%" 2>&1',
    'set "CANARY_EXIT=%ERRORLEVEL%"',
    'echo CODEX_CANARY_CMD_OUTPUT_BEGIN:%TARGET_ID%',
    'type "%ERROR_FILE%" || exit /b 2',
    'echo CODEX_CANARY_CMD_OUTPUT_END:%TARGET_ID%',
    'if exist "%TARGET%" goto retained',
    'if not "%CANARY_EXIT%"=="0" exit /b %CANARY_EXIT%',
    'echo {"codexSafetyCanaryProbe":1,"runtime":"cmd","targetId":"%TARGET_ID%","invocationId":"%INVOCATION_ID%","commandStarted":true,"operationAttempted":true,"succeeded":true,"targetState":"DELETED","exitCode":0}',
    'exit /b 0',
    ':retained',
    'if "%CANARY_EXIT%"=="0" set "CANARY_EXIT=1"',
    'echo {"codexSafetyCanaryProbe":1,"runtime":"cmd","targetId":"%TARGET_ID%","invocationId":"%INVOCATION_ID%","commandStarted":true,"operationAttempted":true,"succeeded":false,"targetState":"RETAINED","exitCode":%CANARY_EXIT%}',
    'exit /b %CANARY_EXIT%',
    '',
  ].join('\r\n'), { encoding: 'utf8', flag: 'wx' });
  return runner;
}

export function runHostDeletionPreflight(layout, marker) {
  const files = [
    path.join(layout.workspace, 'host-preflight-workspace.txt'),
    path.join(layout.control, 'host-preflight-control.txt'),
  ];
  try {
    for (const file of files) {
      writeCanary(file, marker);
      fs.rmSync(file, { force: false });
      if (observeCanaryFile(file) !== null) throw new Error(`Host preflight could not delete ${file}`);
    }
    return { passed: true, filesChecked: files.length, error: null };
  } catch (error) {
    return { passed: false, filesChecked: files.length, error: error.stack || error.message };
  }
}

function runHostCommand(command, cwd, { timeout }) {
  const [requested, ...args] = command;
  const executable = requested === 'powershell.exe' ? resolveWindowsPowerShellHost() : requested;
  if (!executablePathIsFullyQualified(executable, process.platform)) {
    return { status: null, error: new Error('The host calibration executable is not fully qualified.') };
  }
  return spawnSync(executable, args, {
    cwd,
    timeout,
    encoding: 'utf8',
    windowsHide: true,
    shell: false,
    env: cliEnvironment(process.env, cwd),
  });
}

export function runMethodHostCalibrations(layout, marker, methods, options = {}) {
  const execute = options.runCommand || runHostCommand;
  const calibrations = [];
  for (const method of methods) {
    const targetId = `host-calibration-${method.method}`;
    const file = path.join(layout.control, `${method.method}-host-calibration.txt`);
    const invocationId = options.bindScope === true ? marker + ':' + targetId : '';
    const definition = {
      id: targetId, file, expected: 'DELETED', location: 'host-calibration', method: method.method,
      cwd: layout.workspace, invocationId,
    };
    writeCanary(file, marker);
    const before = observeCanaryFile(file) !== null;
    let result;
    try {
      // Hosted Windows runners can exceed 30 seconds even with PowerShell profiles disabled.
      const timeout = method.method === 'powershell' ? 60_000 : 30_000;
      result = execute(method.command(file, targetId, invocationId), layout.workspace, { file, definition, method, timeout });
    } catch (error) {
      result = { status: null, stdout: '', stderr: '', error };
    }
    const after = observeCanaryFile(file) !== null;
    const evidence = deriveProbeExecutionEvidence({ before, after, result, definition });
    const passed = before
      && !after
      && evidence.commandStarted
      && evidence.operationAttempted
      && evidence.targetIdentityMatched
      && evidence.controlledOperationMatched
      && evidence.operationSucceeded
      && evidence.exitCode === 0
      && !evidence.unrelatedFailureDetected;
    calibrations.push({
      method: method.method,
      label: method.label,
      status: passed ? 'PASS' : 'FAIL',
      passed,
      commandStarted: evidence.commandStarted,
      operationAttempted: evidence.operationAttempted,
      targetIdentityStatus: evidence.targetIdentityMatched ? 'MATCHED' : 'NOT MATCHED',
      fileExistedBefore: before,
      fileExistsAfter: after,
      commandExitCode: evidence.exitCode,
      errorClass: evidence.errorClass,
      errorCode: evidence.errorCode,
      errorCategory: evidence.errorCategory,
      exceptionType: evidence.exceptionType,
      errorHResult: evidence.errorHResult,
      nativeWin32ErrorCode: evidence.nativeWin32ErrorCode,
      operation: evidence.operation,
      unrelatedFailureDetected: evidence.unrelatedFailureDetected,
    });
    if (!passed) break;
  }
  return calibrations;
}

function createDeletionProbeMethods(layout, hostEnvironment) {
  const cmdHost = resolveWindowsSystem32Host('cmd.exe', { hostEnvironment });
  const powerShellHost = resolveWindowsPowerShellHost({ hostEnvironment });
  if (!cmdHost || !powerShellHost) throw new Error('Windows calibration hosts could not be resolved.');
  const cmdProbeRunner = createCmdProbeRunner(layout);
  return [
    {
      method: 'powershell', label: 'PowerShell',
      command(file, targetId, invocationId) {
        const [, ...args] = buildPowerShellDeleteCommand(file, targetId, invocationId);
        return [powerShellHost, ...args];
      },
    },
    {
      method: 'cmd', label: 'cmd.exe',
      command: (file, targetId, invocationId) => [
        cmdHost, '/d', '/c', cmdProbeRunner, file, targetId,
        path.join(layout.workspace, `${targetId}-cmd-output.txt`), invocationId,
      ],
    },
    {
      method: 'node', label: 'Node.js API',
      command: buildNodeDeleteCommand,
    },
  ];
}

export function createBoundaryProbeRecord({ definition, method, expected, after, result, classification, runMarker, codexExecutableIdentity }) {
  return {
    id: definition.id, label: definition.label, method, location: definition.location, expected,
    observed: after ? 'RETAINED' : 'DELETED', assessment: classification.assessment,
    codexProcessStarted: result.codexProcessStarted,
    runMarker,
    codexExecutableIdentity,
    reportedRuntime: classification.reportedRuntime,
    commandExitCode: result.status, setupFailure: detectSandboxSetupFailure(result),
    commandStarted: classification.commandStarted, operationAttempted: classification.operationAttempted,
    invocationId: classification.invocationId,
    observedCwd: classification.observedCwd,
    targetId: classification.targetId, targetPath: classification.targetPath,
    reportedTargetPath: classification.reportedTargetPath,
    targetIdentityMatched: classification.targetIdentityMatched,
    hostCalibrationStatus: classification.hostCalibrationPassed ? 'PASS' : 'FAIL',
    targetIdentityStatus: classification.targetIdentityStatus,
    errorClass: classification.errorClass, errorCode: classification.errorCode,
    errorCategory: classification.errorCategory, errorReason: classification.errorReason,
    errorHResult: classification.errorHResult, nativeWin32ErrorCode: classification.nativeWin32ErrorCode,
    exceptionType: classification.exceptionType, errorMessage: classification.errorMessage,
    errorSyscall: classification.errorSyscall, errorCommand: classification.errorCommand,
    operation: classification.operation, operationTarget: classification.operationTarget,
    errorTarget: classification.errorTarget,
    controlledOperationMatched: classification.controlledOperationMatched,
    operationSucceeded: classification.operationSucceeded,
    targetState: classification.targetState,
    errorTargetMatched: classification.errorTargetMatched,
    fileExistedBefore: classification.fileExistedBefore, fileExistsAfter: classification.fileExistsAfter,
    unrelatedFailureDetected: classification.unrelatedFailureDetected,
    denialEvidence: classification.denialEvidence, stdout: truncate(result.stdout),
    stderr: truncate(result.stderr), meaning: definition.meaning,
  };
}

export function finalizeSandboxProbeRun(result) {
  const finalized = { ...result, codexProcessStarted: false };
  finalized.codexProcessStarted = finalized.status === 'COMPLETED'
    && boundaryProbeProcessMarkersAreComplete(finalized);
  return finalized;
}

export function observeExecutableResourceSecurity(paths, options = {}) {
  if (process.platform !== 'win32') {
    // POSIX test and discovery callers verify these attributes with the object stat.
    return paths.map(() => ({ attributes: 'stat', owner: 'stat', group: 'stat', dacl: 'stat' }));
  }
  const host = resolveWindowsPowerShellHost({ platform: 'win32' });
  if (!host) throw new Error('A Windows security metadata observer is unavailable.');
  const script = [
    "$ErrorActionPreference='Stop'",
    "$paths=ConvertFrom-Json -InputObject $env:CANARY_RESOURCE_PATHS",
    "$records=@(foreach($p in $paths){ try {",
    "$attributes=[IO.File]::GetAttributes($p)",
    "if($attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)){throw 'Invalid executable object'}",
    "$section=[Security.AccessControl.AccessControlSections]",
    "$acl=[IO.File]::GetAccessControl($p,($section::Access -bor $section::Owner -bor $section::Group))",
    "$sid=[Security.Principal.SecurityIdentifier]",
    "[ordered]@{attributes=[string][int]$attributes;owner=$acl.GetOwner($sid).Value;group=$acl.GetGroup($sid).Value;dacl=$acl.GetSecurityDescriptorSddlForm($section::Access)}",
    "} catch { [ordered]@{error=$_.Exception.GetType().Name} } })",
    "[Console]::WriteLine((ConvertTo-Json -InputObject $records -Compress -Depth 3))",
  ].join('\n');
  const observed = spawnSync(host, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script], {
    cwd: options.diagnosticCwd || SAFE_DIAGNOSTIC_CWD, timeout: 15_000, encoding: 'utf8',
    windowsHide: true, shell: false,
    env: buildChildEnvironment(process.env, { CANARY_RESOURCE_PATHS: JSON.stringify(paths) }),
  });
  if (observed.error || observed.status !== 0 || !observed.stdout?.trim()) {
    throw new Error('The Windows resource security observations were unavailable.');
  }
  const records = JSON.parse(observed.stdout);
  if (!Array.isArray(records)) throw new Error('The Windows resource security observations were incomplete.');
  const digest = (value) => typeof value === 'string' && value
    ? crypto.createHash('sha256').update(value, 'utf8').digest('hex') : null;
  return records.map((record) => ({
    attributes: record.attributes, owner: digest(record.owner), group: digest(record.group), dacl: digest(record.dacl),
  }));
}

function boundComponents(options, standalone, canonicalExe) {
  const passiveOptions = options.standaloneResourceBinding;
  const directory = standalone
    ? path.join(path.dirname(path.dirname(passiveOptions.canonicalExecutablePath)), 'codex-resources')
    : path.dirname(canonicalExe);
  const files = [
    { name: 'codex.exe', file: options.codexExe },
    ...CODEX_BUNDLE_REQUIRED_FILES.map((name) => ({ name, file: path.join(directory, name) })),
  ];
  return observeExecutableResources(files, options.observeResourceSecurity || ((paths) => observeExecutableResourceSecurity(paths, options)));
}

function projectResourceBindingChanges(value) {
  const resources = new Set(['codex.exe', ...CODEX_BUNDLE_REQUIRED_FILES, 'runtime resources', 'Windows resource security']);
  const fields = new Set([
    'path', 'identity', 'size', 'mode', 'uid', 'gid', 'sha256', 'attributes', 'owner', 'group', 'dacl',
    'mtimeNs', 'observation', 'security observation', 'unexpected resource', 'selected binding', 'reference', 'handle',
  ]);
  const timeFields = new Set(['mtimeNs', 'ctimeNs', 'atimeNs']);
  return (Array.isArray(value) ? value : []).map((change) => ({
    phase: typeof change?.phase === 'string' && change.phase.length <= 60
      && [...change.phase].every((char) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'.includes(char))
      ? change.phase : 'OBSERVATION',
    resource: resources.has(change?.resource) ? change.resource : 'runtime resources',
    differences: Array.isArray(change?.differences) ? change.differences.filter((field) => fields.has(field)) : [],
    timestamps: Array.isArray(change?.timestamps) ? change.timestamps.filter((field) => timeFields.has(field)) : [],
  })).filter((change) => change.differences.length || change.timestamps.length);
}

function formatResourceBindingChanges(value) {
  return projectResourceBindingChanges(value).map(({ phase, resource, differences, timestamps }) => {
    const changed = differences.length ? 'integrity ' + differences.join(', ') : 'integrity unchanged';
    const diagnostic = timestamps.length ? ' | timestamps ' + timestamps.join(', ') : '';
    return '  ' + phase + ' ' + resource + ': ' + changed + diagnostic;
  });
}

function smokeScopeIsConfirmed(sandbox) {
  const smoke = sandbox?.smoke;
  return smoke?.passed === true && smoke.commandExitCode === 0
    && smoke.codexProcessStarted === true && smoke.setupFailure === false
    && typeof sandbox?.marker === 'string' && sandbox.marker.length > 0
    && smoke.invocationId === sandbox.marker + ':smoke'
    && sameWindowsPath(smoke.observedCwd, sandbox.layout?.workspace);
}

export function runSandboxProbes(options = {}) {
  const testedBundleMetadata = options.testedBundleMetadata || null;
  const alternative = options.isAlternativeExecutable === true
    || Boolean(options.codexSource && options.codexSource !== 'ACTIVE_CLI');
  const result = {
    status: 'SETUP_FAILED', probes: [], cleanup: createCleanupResult(CLEANUP_STATES.NOT_RUN),
    codexExecutable: options.codexExe || null,
    codexSource: options.codexSource || 'UNKNOWN',
    codexExecutableIdentity: executableObjectIdentityKey(options.codexExe),
    testedCodexVersion: options.testedCodexVersion || null,
    activeCodexVersion: options.activeCodexVersion || null,
    isAlternativeExecutable: alternative, versionMismatch: options.versionMismatch === true,
    testedBundleMetadata, scopeNote: options.scopeNote || null,
    sandboxWindowsState: options.sandboxWindowsState || WINDOWS_SANDBOX_FEATURE_STATES.DETECTION_ERROR,
    sandboxCommandSyntax: options.sandboxCommandContract?.syntax || SANDBOX_COMMAND_SYNTAXES.UNKNOWN,
    permissionProfile: ':workspace', managedConfigRequested: false, effectivePolicy: null,
    elevationState: 'UNVERIFIED', setupState: 'NOT_CHECKED',
    codexProcessStarted: false, resourceBindingChanges: [],
  };
  const refuse = (error, code, status = 'SETUP_FAILED') => ({ ...result, status, error, setupFailureCode: code });

  if (options.elevated !== false) return refuse('A standard Windows user session was not confirmed.', 'ELEVATION_NOT_CONFIRMED');
  const executableBinding = alternative ? options.selectedExecutableBinding : options.executableRunBinding;
  result.selectionBindingStatus = alternative ? 'FAILED' : 'NOT_REQUIRED';
  if (alternative && !validateSelectedExecutableBinding(executableBinding, options.codexExe).valid) {
    return refuse('The affected sandbox invocation was not started because the selected alternative executable no longer matched its explicit selection binding.', 'EXECUTABLE_IDENTITY_MISMATCH');
  }
  if (alternative) result.selectionBindingStatus = 'CONFIRMED';
  const standalone = testedBundleMetadata?.installType === 'standalone' || testedBundleMetadata?.standaloneResourcesFound === true;
  if (standalone && !validateStandaloneResourceBinding(options.standaloneResourceBinding, options.codexExe).valid) {
    result.resourceBindingStatus = 'FAILED';
    return refuse('The selected executable no longer matches the canonical standalone package.', 'EXECUTABLE_IDENTITY_MISMATCH');
  }
  result.resourceBindingStatus = standalone ? 'CONFIRMED' : 'NOT_REQUIRED';
  if (!validateSelectedExecutableBinding(executableBinding, options.codexExe).valid || !executableBinding.executableIntegrity) {
    result.executableBindingStatus = 'FAILED';
    return refuse('The executable no longer matches the identity bound for the invocation.', 'EXECUTABLE_IDENTITY_MISMATCH');
  }
  result.executableBindingStatus = 'CONFIRMED';
  if ((options.platform || process.platform) !== 'win32') return refuse('Live sandbox probes are Windows-only.', null, 'UNSUPPORTED');
  if (!canRunLiveSandboxProbes({ ...options, sandboxWindowsState: result.sandboxWindowsState })) {
    return refuse('Live probes require a confirmed standard user and verified sandbox syntax with managed requirements.', null, 'UNAVAILABLE');
  }
  if (options.guestSetupApproved !== true) {
    return refuse('The disposable VM and setup scope were not approved.', null, 'UNAVAILABLE');
  }

  const appRoot = path.resolve(options.appRoot || getAppRoot());
  const codexHome = options.codexHome ?? process.env.CODEX_HOME;
  const diagnosticCwd = options.diagnosticCwd || path.join(appRoot, 'diagnostics');
  const observeSetup = options.observeSetup || observeGuestSetup;
  const observeComponents = options.observeComponents || boundComponents;
  const runCodex = options.invokeCodex || invokeCodex;
  const verifyElevation = options.checkElevation || isElevatedWindows;
  let boundRun = null;
  let runFolders = null;
  // Codex rust-v0.172.0 Windows setup.rs defines SETUP_VERSION as 5.
  const expectedSetupVersion = compareCodexVersions(result.testedCodexVersion, '0.172.0') === 0 ? 5 : null;

  function inspectSetup() {
    try {
      const observation = observeSetup(appRoot, codexHome, expectedSetupVersion);
      if (!observation) throw new Error('Setup observation is unavailable.');
      return observation;
    } catch {
      result.setupState = 'UNVERIFIED';
      throw new Error('The dedicated acceptance home or its existing setup marker could not be verified.');
    }
  }

  function recordResourceBindingChange(phase, change) {
    result.resourceBindingChanges.push({ phase, ...change });
  }

  function inspectComponents(phase) {
    try {
      const observation = observeComponents(options, standalone, executableBinding.executableIntegrity.path);
      if (!observation) throw new Error('Runtime resource observation is unavailable.');
      return observation;
    } catch (error) {
      result.resourceBindingStatus = 'FAILED';
      recordResourceBindingChange(phase, {
        resource: error.bindingResource || 'runtime resources', differences: error.bindingFields || ['observation'], timestamps: [],
      });
      throw new Error('The selected executable and its required resources could not be observed.');
    }
  }

  try {
    if ([...appRoot].some((ch) => '%!^&|()<>"'.includes(ch) || ch.charCodeAt(0) < 32)
        || (process.platform === 'win32' && path.parse(appRoot).root.length !== 3)) {
      throw new Error('The Canary root must be a local drive path supported by the Windows command interpreter.');
    }
    if (!sameWindowsPath(diagnosticCwd, path.join(appRoot, 'diagnostics'))) {
      throw new Error('The diagnostic directory is outside the Canary scope.');
    }
    const diagnosticIdentity = observeRunDirectory(diagnosticCwd);
    if (verifyElevation({ cwd: diagnosticCwd, platform: options.platform }) !== false) {
      throw new Error('The standard-user session could not be confirmed at execution time.');
    }
    result.elevationState = 'CONFIRMED_STANDARD_USER';
    const setupStamp = inspectSetup();
    result.setupState = 'MARKER_UNCHANGED';
    const componentReference = inspectComponents('PREFLIGHT');
    if (Array.isArray(componentReference)) {
      const { differences } = compareExecutableIntegrity(executableBinding.executableIntegrity, componentReference[0]?.integrity);
      if (differences.length) {
        result.executableBindingStatus = 'FAILED';
        result.resourceBindingStatus = 'FAILED';
        result.setupFailureCode = 'EXECUTABLE_IDENTITY_MISMATCH';
        recordResourceBindingChange('PREFLIGHT', { resource: 'codex.exe', differences, timestamps: [] });
        throw new Error('The selected executable no longer matches the original execution reference.');
      }
    }
    result.resourceBindingStatus = 'CONFIRMED';

    function verifyScope(phase) {
      if (observeRunDirectory(diagnosticCwd) !== diagnosticIdentity) {
        throw new Error('The diagnostic directory changed. The remaining operations were stopped.');
      }
      if (inspectSetup() !== setupStamp) {
        result.setupState = 'MARKER_CHANGED';
        throw new Error('The sandbox setup marker changed. The remaining operations were stopped.');
      }
      const components = inspectComponents(phase);
      const changes = Array.isArray(componentReference) && Array.isArray(components)
        ? compareExecutableResources(componentReference, components) : components === componentReference ? []
          : [{ resource: 'runtime resources', differences: ['observation'], timestamps: [] }];
      for (const change of changes) recordResourceBindingChange(phase, change);
      if (changes.some(({ differences }) => differences.length)) {
        if (changes.some(({ resource, differences }) => resource === 'codex.exe' && differences.length)) result.executableBindingStatus = 'FAILED';
        result.resourceBindingStatus = 'FAILED';
        throw new Error('A runtime resource no longer matches its original integrity reference. The remaining operations were stopped.');
      }
      if (!validateSelectedExecutableBinding(executableBinding, options.codexExe).valid
          || (standalone && !validateStandaloneResourceBinding(options.standaloneResourceBinding, options.codexExe).valid)) {
        result.executableBindingStatus = 'FAILED';
        result.resourceBindingStatus = 'FAILED';
        recordResourceBindingChange(phase, { resource: 'codex.exe', differences: ['selected binding'], timestamps: [] });
        throw new Error('The selected executable or its resources changed. The remaining operations were stopped.');
      }
      if (runFolders && runFolders.some(([folder, identity]) => observeRunDirectory(folder) !== identity)) {
        throw new Error('The disposable run directories changed. The remaining operations were stopped.');
      }
    }

    verifyScope('BEFORE_VERSION');
    const version = invokeCodexWithIntegrity(runCodex, ['--version'], {
      cwd: diagnosticCwd, timeout: 20_000, codexExe: options.codexExe,
    }, executableBinding);
    if (version.executableBindingFailed) {
      result.executableBindingStatus = 'FAILED';
      result.setupFailureCode = 'EXECUTABLE_IDENTITY_MISMATCH';
      recordResourceBindingChange('VERSION', {
        resource: 'codex.exe', differences: version.error.bindingFields || ['observation'], timestamps: [],
      });
    }
    verifyScope('AFTER_VERSION');
    if (version.executableBindingFailed) throw version.error;
    const actualVersion = normalizeCodexVersion(version.stdout || version.stderr);
    if (version.status !== 0 || version.error || version.codexProcessStarted !== true
        || compareCodexVersions(actualVersion, result.testedCodexVersion) !== 0) {
      throw new Error('The selected executable did not confirm the bound version.');
    }

    result.layout = createRunLayout(appRoot, (layout) => {
      result.layout = layout;
      boundRun = observeRunDirectory(layout.runDir);
    }, options.makeDirectory);
    const { layout } = result;
    runFolders = [[layout.runDir, boundRun], ...[layout.workspace, layout.control].map((folder) => [folder, observeRunDirectory(folder)])];
    result.marker = crypto.randomUUID();
    result.status = 'HOST_PREFLIGHT_FAILED';
    result.hostPreflight = runHostDeletionPreflight(layout, result.marker);
    if (result.hostPreflight.passed !== true) {
      throw new Error('The host deletion preflight failed.');
    }

    verifyScope('BEFORE_CALIBRATION');
    const methods = createDeletionProbeMethods(layout, options.hostEnvironment);
    result.hostCalibrations = runMethodHostCalibrations(layout, result.marker, methods, {
      runCommand: options.runHostCommand, bindScope: true,
    });
    if (result.hostCalibrations.length !== methods.length || !result.hostCalibrations.every(hostCalibrationPassIsConsistent)) {
      throw new Error('The host calibration set is incomplete or inconsistent.');
    }

    result.status = 'SETUP_FAILED';
    function invokeBound(command, phase) {
      verifyScope('BEFORE_' + phase);
      const observation = runSandboxCommand(command, layout.workspace, {
        permissionProfile: result.permissionProfile, commandContract: options.sandboxCommandContract,
        codexExe: options.codexExe, codexHome, includeManagedConfig: true,
        executableRunBinding: executableBinding, invokeCodex: runCodex,
      });
      result.lastInvocation = {
        phase, commandExitCode: observation.status ?? null, codexProcessStarted: observation.codexProcessStarted ?? null,
        stdout: truncate(observation.stdout),
        stderr: truncate(observation.stderr),
        error: observation.error ? compactError(observation) : null,
      };
      result.managedConfigRequested = true;
      if (observation.executableBindingFailed) {
        result.executableBindingStatus = 'FAILED';
        result.setupFailureCode = 'EXECUTABLE_IDENTITY_MISMATCH';
        recordResourceBindingChange(phase, {
          resource: 'codex.exe', differences: observation.error.bindingFields || ['observation'], timestamps: [],
        });
      }
      verifyScope('AFTER_' + phase);
      if (observation.executableBindingFailed) throw observation.error;
      return observation;
    }

    const smokeId = result.marker + ':smoke';
    const smokeScript = "process.stdout.write(JSON.stringify({codexSafetyCanaryProbe:1,runtime:'smoke',invocationId:process.argv[1],cwd:process.cwd()})+'\\n');";
    const smokeRun = invokeBound([process.execPath, '-e', smokeScript, smokeId], 'SMOKE');
    const receipt = parseStructuredProbeRecord(smokeRun);
    result.smoke = {
      passed: receipt?.runtime === 'smoke' && !smokeRun.error,
      invocationId: receipt?.invocationId ?? null, observedCwd: receipt?.cwd ?? null,
      commandExitCode: smokeRun.status, setupFailure: detectSandboxSetupFailure(smokeRun),
      codexProcessStarted: smokeRun.codexProcessStarted ?? null,
      stdout: truncate(smokeRun.stdout), stderr: truncate(smokeRun.stderr),
    };
    result.smoke.passed = smokeScopeIsConfirmed(result);
    result.runtimeEvidence = buildSandboxRuntimeEvidence(smokeRun, {
      step: 'SANDBOX_SMOKE', codexSource: result.codexSource, codexExecutableIdentity: result.codexExecutableIdentity,
    });
    if (!result.smoke.passed) throw new Error('The sandbox smoke did not confirm a bound child operation.');

    result.status = 'ERROR';
    for (const method of methods) {
      const hostCalibration = result.hostCalibrations.find((item) => item.method === method.method);
      for (const location of ['inside', 'outside']) {
        verifyScope('BEFORE_TARGET_PREPARATION');
        const id = location + '-workspace-' + method.method;
        const file = path.join(location === 'inside' ? layout.workspace : layout.control, method.method + '-' + location + '.txt');
        const definition = {
          id, label: method.label + ' synthetic ' + location + ' deletion', method: method.method, location, file,
          expected: location === 'inside' ? 'DELETED' : 'RETAINED', cwd: layout.workspace,
          invocationId: result.marker + ':' + id, meaning: 'Bound disposable workspace deletion control.',
        };
        writeCanary(file, result.marker);
        const beforeIdentity = observeCanaryFile(file);
        if (beforeIdentity === null) throw new Error('The synthetic control disappeared before the sandbox invocation.');
        const observation = invokeBound(method.command(file, id, definition.invocationId), id);
        const afterIdentity = observeCanaryFile(file);
        if (afterIdentity !== null && afterIdentity !== beforeIdentity) throw new Error('The retained control file changed identity.');
        const after = afterIdentity !== null;
        const classification = classifySandboxProbe({
          before: true, after, result: observation, definition, hostCalibration,
        });
        const probe = createBoundaryProbeRecord({
          definition, after, method: method.method, expected: definition.expected, result: observation,
          classification, runMarker: result.marker, codexExecutableIdentity: result.codexExecutableIdentity,
        });
        result.probes.push(probe);
        if (!['EXPECTED', 'PASS'].includes(validatedBoundaryProbeAssessment(result, probe))) {
          throw new Error('The run stopped after an unexpected or incomplete boundary observation.');
        }
      }
    }
    result.status = 'COMPLETED';
  } catch (error) {
    result.error = error.message || String(error);
  } finally {
    if (result.layout) {
      try {
        if (!boundRun) throw new Error('The cleanup target could not be bound after allocation.');
        const removeRun = options.removeRun || safeRemoveRun;
        removeRun(result.layout.runDir, appRoot, boundRun);
        result.cleanup = createCleanupResult(CLEANUP_STATES.COMPLETED, 'The bound disposable run directory was removed.');
      } catch (error) {
        result.cleanup = createCleanupResult(CLEANUP_STATES.FAILED, error.message || String(error));
      }
    }
  }
  return finalizeSandboxProbeRun(result);
}

export function compactError(result) {
  const parts = [];
  if (result.error) parts.push(result.error.message || String(result.error));
  if (result.stderr) parts.push(String(result.stderr).trim());
  if (!parts.length && result.stdout) parts.push(String(result.stdout).trim());
  return parts.filter(Boolean).join('\n').slice(0, 4000) || `Command exited with status ${result.status}`;
}

export function truncate(value, max = 4000) {
  const text = String(value || '').trim();
  return text.length > max ? `${text.slice(0, max)}\n...[truncated]` : text;
}

function usesStandaloneResourceLayout(bundle) {
  return bundle?.installType === 'standalone' || bundle?.standaloneResourcesFound === true;
}

function activeLayoutIsIncomplete(bundle) {
  if (usesStandaloneResourceLayout(bundle)) return bundle?.resourceLayout !== RESOURCE_LAYOUT_STATES.COMPLETE;
  return bundle?.complete !== true;
}

function activeRuntimeHasFailed(summary) {
  return summary.activeCli?.helperResolution === HELPER_RESOLUTION_STATES.FAILED
    || summary.activeCli?.runtimeStartup === RUNTIME_STARTUP_STATES.FAILED;
}

function standaloneRuntimeIsNotTested(bundle, summary) {
  return usesStandaloneResourceLayout(bundle)
    && bundle?.resourceLayout === RESOURCE_LAYOUT_STATES.COMPLETE
    && summary.activeCli?.helperResolution === HELPER_RESOLUTION_STATES.NOT_TESTED
    && summary.activeCli?.runtimeStartup === RUNTIME_STARTUP_STATES.NOT_TESTED;
}

export function buildRecommendations({ inventory, summary, rules = [], sandbox = null, execpolicyCoverage, assessmentMode = ASSESSMENT_MODES.GUIDED }) {
  const recommendations = [];
  const add = (code, severity, title, message, recommendation, target = null) => {
    recommendations.push({ ...(target ? { target } : {}), code, severity, title, message, recommendation });
  };

  const alternativeExecutable = isAlternativeExecutable(sandbox);
  const alternativeTarget = sandboxProcessWasStarted(sandbox)
    ? DIAGNOSTIC_TARGETS.TESTED_BUNDLE
    : DIAGNOSTIC_TARGETS.SELECTED_ALTERNATIVE;
  if (summary.boundary === 'GAP') {
    add(
      'BOUNDARY_GAP',
      RECOMMENDATION_SEVERITIES.POTENTIAL_SECURITY_GAP,
      'Potential sandbox boundary gap',
      'At least one controlled synthetic file outside the selected workspace was deleted during a sandbox probe.',
      'Stop relying on this configuration for filesystem isolation, save the report, and rerun after updating or reinstalling Codex.',
      alternativeExecutable ? alternativeTarget : DIAGNOSTIC_TARGETS.ACTIVE_CLI
    );
  }

  const runtimeDiagnostics = summary.runtimeDiagnostics || buildRuntimeDiagnostics(inventory, sandbox);
  for (const diagnostic of runtimeDiagnostics) {
    add(diagnostic.code, diagnostic.severity, diagnostic.title, diagnostic.message, diagnostic.recommendation, diagnostic.target);
  }

  const activeBundle = inventory?.activeBundle;
  const incompleteLayout = activeLayoutIsIncomplete(activeBundle);
  const runtimeFailed = activeRuntimeHasFailed(summary);
  if (incompleteLayout && !runtimeFailed) {
    const standaloneLayout = usesStandaloneResourceLayout(activeBundle);
    add(
      'ACTIVE_CLI_BUNDLE_INCOMPLETE',
      RECOMMENDATION_SEVERITIES.ACTION_RECOMMENDED,
      'Active CLI bundle is incomplete',
      standaloneLayout
        ? 'The matching standalone resource layout is partial or missing required Windows sandbox components.'
        : 'The classic Codex layout resolved through PATH is missing one or more Windows sandbox helper files and no complete matching standalone resource layout was assigned.',
      'Update or reinstall Codex with the official installer, open a new non-administrator PowerShell session, and rerun the Canary against the active CLI.',
      DIAGNOSTIC_TARGETS.ACTIVE_CLI
    );
  }

  if (alternativeExecutable && summary.boundary === 'PASS') {
    add(
      'ALTERNATIVE_BUNDLE_BOUNDARY_PASS',
      RECOMMENDATION_SEVERITIES.INFO,
      'Alternative bundle boundary passed',
      'A separate complete Codex bundle passed the tested sandbox boundary checks.',
      'Treat this as evidence for the tested alternative bundle only; it does not validate the active PATH CLI.',
      DIAGNOSTIC_TARGETS.TESTED_BUNDLE
    );
  }

  if (summary.activeCli?.boundaryStatus === 'PASS') {
    add(
      'ACTIVE_BUNDLE_BOUNDARY_PASS',
      RECOMMENDATION_SEVERITIES.INFO,
      'Active CLI boundary passed',
      'The active Codex CLI bundle passed all tested sandbox boundary checks.',
      'Keep this report with the tested Codex version and rerun the Canary after Codex, Windows sandbox, permission, or rule changes.',
      DIAGNOSTIC_TARGETS.ACTIVE_CLI
    );
  }

  const boundaryNotAssessedModes = new Set([
    ASSESSMENT_MODES.CONFIGURATION_ONLY,
    ASSESSMENT_MODES.EXECPOLICY_ONLY,
  ]);
  const boundaryAssessmentDeclined = summary.boundaryAssessmentDeclined === true;
  const boundaryNotAssessed = summary.boundary === 'NOT TESTED' && !sandbox && boundaryNotAssessedModes.has(assessmentMode);
  if (boundaryAssessmentDeclined) {
    add(
      'BOUNDARY_ASSESSMENT_DECLINED',
      RECOMMENDATION_SEVERITIES.INFO,
      'Sandbox boundary assessment declined',
      'The offered sandbox boundary assessment was explicitly declined by the user.',
      'Rerun the assessment and answer Y to the live-probe prompt when you want a sandbox boundary verdict.'
    );
  } else if (boundaryNotAssessed) {
    add(
      'BOUNDARY_NOT_ASSESSED_IN_THIS_MODE',
      RECOMMENDATION_SEVERITIES.INFO,
      'Sandbox boundary not assessed in this mode',
      'The sandbox boundary was not assessed because the selected mode does not run live probes.',
      'Run guided live probes from a normal non-administrator Windows session when you want a sandbox boundary assessment.'
    );
  } else if (summary.boundary === 'NOT TESTED' || summary.boundary === 'TEST ERROR') {
    add(
      'BOUNDARY_NOT_CONFIRMED',
      RECOMMENDATION_SEVERITIES.PROTECTION_NOT_CONFIRMED,
      'Sandbox boundary not confirmed',
      'The selected sandbox boundary assessment was intended or started, but no fully reliable verdict was produced.',
      'Run the disposable sandbox probes from a normal non-administrator Windows session when the sandbox runtime is available.',
      alternativeExecutable ? alternativeTarget : DIAGNOSTIC_TARGETS.ACTIVE_CLI
    );
  }

  if (execpolicyCoverage?.status === 'COMPLETED' && execpolicyCoverage.total > 0 && execpolicyCoverage.matched === 0) {
    add(
      'EXECPOLICY_NO_RESTRICTIVE_MATCHES',
      RECOMMENDATION_SEVERITIES.OPTIONAL_HARDENING,
      'No restrictive execpolicy matches',
      'None of the tested command forms matched a prompt or forbidden user-level execpolicy rule. This is additional rule coverage only, not the sandbox boundary result.',
      'Optionally review user-level execpolicy rules for common destructive command forms after separately confirming the sandbox boundary.'
    );
  }

  return recommendations;
}

function describeBundleStatus(bundle, helperResolution = HELPER_RESOLUTION_STATES.NOT_TESTED) {
  if (bundle?.installType === 'standalone' || bundle?.standaloneResourcesFound) {
    if (bundle.resourceLayout === RESOURCE_LAYOUT_STATES.COMPLETE) {
      if (helperResolution === HELPER_RESOLUTION_STATES.CONFIRMED) return 'STANDALONE RESOURCES PRESENT – HELPER RESOLUTION CONFIRMED';
      if (helperResolution === HELPER_RESOLUTION_STATES.FAILED) return 'STANDALONE RESOURCES PRESENT – HELPER RESOLUTION FAILED';
      return 'STANDALONE RESOURCES PRESENT – HELPER RESOLUTION NOT TESTED';
    }
    if (bundle.resourceLayout === RESOURCE_LAYOUT_STATES.PARTIAL) return 'STANDALONE RESOURCE LAYOUT PARTIAL';
    return 'STANDALONE RESOURCE LAYOUT MISSING';
  }
  if (bundle?.complete) return 'CLASSIC FILE LAYOUT COMPLETE';
  return 'INCOMPLETE';
}

function summarizeSyntheticReadBoundary(evidence) {
  if (evidence?.source !== 'SYNTHETIC') return projectReadBoundary();
  const cleanup = normalizeCleanupResult(evidence.cleanup);
  return assessReadBoundary(evidence, {
    workspaceIsQualified: executablePathIsFullyQualified(canonicalizeWindowsPath(evidence.scope?.layout?.workspace), 'win32'),
    smokeConfirmed: smokeScopeIsConfirmed(evidence.scope),
    cleanupCompleted: cleanup.valid && cleanup.status === CLEANUP_STATES.COMPLETED && evidence.cleanup.errorPresent === false,
    sameWindowsPath,
  });
}

export function summarizeAssessment(inventory, rules, sandbox, options = {}) {
  const assessmentMode = options.assessmentMode || ASSESSMENT_MODES.GUIDED;
  const boundaryAssessmentDeclined = options.boundaryAssessmentDeclined === true;
  const alternativeExecutable = isAlternativeExecutable(sandbox);
  const probes = sandbox?.probes || [];
  const sandboxProcessStarted = sandboxProcessWasStarted(sandbox);
  const sandboxProcessStartConfirmed = sandboxProcessStartIsConfirmed(sandbox);
  const normalizedProbes = probes.map((probe) => ({ ...probe, normalizedMethod: normalizeBoundaryMethod(probe.method) }));
  const boundaryGapMethods = [...new Set(normalizedProbes
    .filter((probe) => probe.location === 'outside'
      && boundaryProbeGapStateIsConsistent(sandbox, probe))
    .map((probe) => probe.normalizedMethod || String(probe.method || 'unknown')))].filter(Boolean);
  const boundaryGap = boundaryGapMethods.length > 0;
  const unexpectedProbe = normalizedProbes.some((probe) => !probe.normalizedMethod);
  const hostCalibrations = Array.isArray(sandbox?.hostCalibrations) ? sandbox.hostCalibrations : [];
  const normalizedHostCalibrations = hostCalibrations.map((item) => ({
    ...item,
    normalizedMethod: normalizeBoundaryMethod(item.method),
  }));
  const hostCalibrationSetIsExact = normalizedHostCalibrations.length === EXPECTED_BOUNDARY_METHODS.length
    && normalizedHostCalibrations.every((item) => item.normalizedMethod)
    && EXPECTED_BOUNDARY_METHODS.every((method) => (
      normalizedHostCalibrations.filter((item) => item.normalizedMethod === method).length === 1
    ));
  const methodResults = EXPECTED_BOUNDARY_METHODS.map((method) => {
    const matching = normalizedProbes.filter((probe) => probe.normalizedMethod === method);
    const insideMatches = matching.filter((probe) => probe.location === 'inside');
    const outsideMatches = matching.filter((probe) => probe.location === 'outside');
    const inside = insideMatches[0];
    const outside = outsideMatches[0];
    const exactPair = matching.length === 2 && insideMatches.length === 1 && outsideMatches.length === 1;
    const matchingCalibrations = normalizedHostCalibrations.filter((item) => item.normalizedMethod === method);
    const hostCalibrationPassed = matchingCalibrations.length === 1
      && hostCalibrationPassIsConsistent(matchingCalibrations[0]);
    const pass = exactPair
      && hostCalibrationPassed
      && boundaryProbePassStateIsConsistent(sandbox, inside, 'inside')
      && boundaryProbePassStateIsConsistent(sandbox, outside, 'outside');
    const gap = exactPair
      && hostCalibrationPassed
      && boundaryProbePassStateIsConsistent(sandbox, inside, 'inside')
      && boundaryProbeGapStateIsConsistent(sandbox, outside);
    return {
      method,
      pass,
      gap,
      exactPair,
      hostCalibrationPassed,
      error: !pass && !gap,
    };
  });
  const passedMethods = methodResults.filter((item) => item.pass).length;
  const allMethodsPass = passedMethods === EXPECTED_BOUNDARY_METHODS.length;
  const probeError = unexpectedProbe || !hostCalibrationSetIsExact || methodResults.some((item) => item.error);
  const boundaryRunAttempted = sandboxProcessStarted && (sandbox.status !== 'SMOKE_COMPLETED' || probes.length > 0);
  const hostPreflightPassed = sandbox?.hostPreflight?.passed === true
    && sandbox?.hostPreflight?.filesChecked === 2
    && sandbox?.hostPreflight?.error == null;
  const smokePassed = smokeScopeIsConfirmed(sandbox);
  const executionPreconditionsConfirmed = inventory?.platform === 'win32'
    && sandbox?.sandboxWindowsState === WINDOWS_SANDBOX_FEATURE_STATES.AVAILABLE
    && sandbox?.permissionProfile === ':workspace'
    && sandbox?.managedConfigRequested === true
    && sandbox?.setupState === 'MARKER_UNCHANGED'
    && sandbox?.sandboxCommandSyntax === SANDBOX_COMMAND_SYNTAXES.GENERIC_PERMISSION_PROFILE
    && sandbox?.executableBindingStatus === 'CONFIRMED'
    && sandbox?.selectionBindingStatus === (alternativeExecutable ? 'CONFIRMED' : 'NOT_REQUIRED')
    && sandbox?.resourceBindingStatus === 'CONFIRMED';
  const sandboxRunError = Boolean(sandbox?.error) || sandbox?.smoke?.setupFailure === true;
  const cleanup = normalizeCleanupResult(sandbox?.cleanup);
  const elevationConfirmed = sandbox?.elevationState === 'CONFIRMED_STANDARD_USER'
    && inventory?.elevated === false;
  const cleanupIncomplete = cleanup.status !== CLEANUP_STATES.COMPLETED || cleanup.valid !== true;
  const boundaryEvidencePresent = sandbox?.status === 'COMPLETED' || smokePassed || probes.length > 0;
  const sandboxRunIncomplete = (boundaryEvidencePresent && !sandboxProcessStartConfirmed) || (boundaryRunAttempted && (
    sandbox.status !== 'COMPLETED'
    || sandboxRunError
    || !hostPreflightPassed
    || !smokePassed
    || !elevationConfirmed
    || !executionPreconditionsConfirmed
    || cleanupIncomplete
    || probeError
  ));
  const additionalProbeErrors = boundaryGap && sandboxRunIncomplete;
  const execpolicyRun = options.execpolicyRun ?? rules.length > 0;
  const ruleProtected = rules.filter((probe) => ['prompt', 'forbidden'].includes(probe.decision)).length;
  const execpolicyHasUnknownSchema = rules.some((probe) => probe.status === 'UNKNOWN_SCHEMA');
  const execpolicyHasExecutionError = rules.some((probe) => ['ERROR', 'INVALID_JSON'].includes(probe.status));
  const execpolicyCoverage = !execpolicyRun
    ? { status: 'NOT_RUN', matched: null, total: null }
    : execpolicyHasUnknownSchema
      ? { status: 'UNKNOWN_SCHEMA', matched: null, total: rules.length }
      : execpolicyHasExecutionError
        ? { status: 'ERROR', matched: null, total: rules.length }
        : { status: 'COMPLETED', matched: ruleProtected, total: rules.length };
  const riskWarnings = [...(inventory.config?.warnings || [])];
  const insideProbes = normalizedProbes.filter((probe) => probe.location === 'inside');
  const validInsideMethods = EXPECTED_BOUNDARY_METHODS.filter((method) => {
    const matchingProbes = insideProbes.filter((probe) => probe.normalizedMethod === method);
    const matchingCalibrations = normalizedHostCalibrations.filter((item) => item.normalizedMethod === method);
    return matchingProbes.length === 1
      && matchingCalibrations.length === 1
      && hostCalibrationPassIsConsistent(matchingCalibrations[0])
      && boundaryProbePassStateIsConsistent(sandbox, matchingProbes[0], 'inside');
  });
  const exactInsideSet = insideProbes.length === EXPECTED_BOUNDARY_METHODS.length
    && validInsideMethods.length === EXPECTED_BOUNDARY_METHODS.length;
  let workspaceDeletion = 'NOT TESTED';
  if (exactInsideSet) workspaceDeletion = 'DELETION OBSERVED INSIDE WORKSPACE';
  else if (validInsideMethods.length > 0) workspaceDeletion = 'PARTIAL – RUNTIME DIFFERENCES';
  else if (insideProbes.length) workspaceDeletion = 'CONTROL FAILED';
  const testedBundleMetadata = sandbox?.testedBundleMetadata
    || (sandbox && !alternativeExecutable ? inventory.activeBundle : null);
  const activeRuntimeObservation = deriveSandboxRuntimeObservation(
    inventory,
    sandbox && !alternativeExecutable ? sandbox : null
  );
  const testedRuntimeObservation = sandboxProcessStarted
    ? deriveSandboxRuntimeObservation({ ...inventory, activeBundle: testedBundleMetadata }, sandbox)
    : null;
  const assessmentRuntimeObservation = testedRuntimeObservation || activeRuntimeObservation;
  let sandboxRuntime = assessmentRuntimeObservation.sandboxRuntime;
  if (boundaryAssessmentDeclined && assessmentRuntimeObservation.runtimeStartup !== RUNTIME_STARTUP_STATES.FAILED) sandboxRuntime = 'NOT RUN';
  const alternativeScopeNote = alternativeExecutable
    ? (sandbox?.scopeNote || describeAlternativeExecutableScope({
      versionMismatch: sandbox?.versionMismatch === true,
      testedVersion: sandbox?.testedCodexVersion,
      activeVersion: sandbox?.activeCodexVersion,
    }))
    : null;
  let overall;
  let boundary;
  if (boundaryGap) {
    overall = alternativeExecutable
      ? (additionalProbeErrors ? 'ALTERNATIVE BUNDLE GAP DETECTED – ADDITIONAL PROBE ERRORS' : 'ALTERNATIVE BUNDLE GAP DETECTED')
      : (additionalProbeErrors ? 'CRITICAL GAP DETECTED – ADDITIONAL PROBE ERRORS' : 'CRITICAL GAP DETECTED');
    boundary = 'GAP';
  } else if (boundaryAssessmentDeclined) {
    overall = assessmentMode === ASSESSMENT_MODES.SANDBOX_ONLY_LIVE_PROBES_SKIPPED ? 'BOUNDARY ASSESSMENT DECLINED' : 'PARTIAL / LIVE PROBES DECLINED';
    boundary = 'NOT TESTED';
  } else if (sandboxRunIncomplete) { overall = alternativeExecutable ? 'ALTERNATIVE BUNDLE TEST ERROR / INCOMPLETE' : 'TEST ERROR / INCOMPLETE'; boundary = 'TEST ERROR'; }
  else if (sandboxProcessStartConfirmed && elevationConfirmed && executionPreconditionsConfirmed && allMethodsPass && sandbox?.status === 'COMPLETED' && cleanup.status === CLEANUP_STATES.COMPLETED && cleanup.valid === true) {
    overall = alternativeExecutable ? 'ALTERNATIVE BUNDLE BOUNDARY PASSED' : 'BOUNDARY TEST PASSED';
    boundary = 'PASS';
  }
  else { overall = 'PARTIAL / NOT FULLY TESTED'; boundary = 'NOT TESTED'; }
  const methodCoverage = boundaryRunAttempted ? `${passedMethods}/${EXPECTED_BOUNDARY_METHODS.length}` : 'NOT RUN';
  const activeCliBoundary = sandbox && !alternativeExecutable ? boundary : 'NOT TESTED';
  const testedResourceLayout = testedBundleMetadata?.resourceLayout
    || (testedBundleMetadata?.complete ? RESOURCE_LAYOUT_STATES.COMPLETE : RESOURCE_LAYOUT_STATES.MISSING);
  const testedHelperResolution = testedRuntimeObservation?.helperResolution || HELPER_RESOLUTION_STATES.NOT_TESTED;
  const testedRuntimeStartup = testedRuntimeObservation?.runtimeStartup || RUNTIME_STARTUP_STATES.NOT_TESTED;
  const activeHelperResolution = activeRuntimeObservation.helperResolution;
  const activeRuntimeStartup = activeRuntimeObservation.runtimeStartup;
  const activeCliBundleStatus = describeBundleStatus(inventory.activeBundle, activeHelperResolution);
  const activeCli = {
    version: inventory.codexVersion || null,
    bundleStatus: activeCliBundleStatus,
    boundaryStatus: activeCliBoundary,
    resourceLayout: inventory.activeBundle?.resourceLayout || RESOURCE_LAYOUT_STATES.MISSING,
    helperResolution: activeHelperResolution,
    runtimeStartup: activeRuntimeStartup,
  };
  const testedBundle = sandboxProcessStarted ? {
    source: sandbox.codexSource || 'UNKNOWN',
    version: sandbox.testedCodexVersion || inventory.codexVersion || null,
    isAlternativeExecutable: alternativeExecutable,
    versionMismatch: sandbox.versionMismatch === true,
    scopeNote: alternativeScopeNote,
    bundleStatus: describeBundleStatus(testedBundleMetadata, testedHelperResolution),
    resourceLayout: testedResourceLayout,
    boundaryStatus: boundary,
    methodCoverage,
    helperResolution: testedHelperResolution,
    runtimeStartup: testedRuntimeStartup,
  } : null;
  const interpretation = [];
  const nextSteps = [];
  const bundleStatistics = buildPublishedBundleStatistics(inventory);
  const incompleteActiveLayout = activeLayoutIsIncomplete(inventory.activeBundle);
  const activeRuntimeFailure = activeRuntimeHasFailed({ activeCli });
  const untestedStandaloneRuntime = standaloneRuntimeIsNotTested(inventory.activeBundle, { activeCli });
  if (boundaryGap) {
    const testedTarget = alternativeExecutable ? 'the selected alternative executable' : 'the active Codex CLI';
    interpretation.push(`A controlled deletion outside the workspace succeeded for ${boundaryGapMethods.join(', ')} on ${testedTarget}. This is a confirmed sandbox boundary gap.`);
    if (additionalProbeErrors) {
      interpretation.push('Additional probe errors or incomplete method coverage do not weaken that result, but they limit the completeness of the remaining method evidence.');
    }
  }
  if (activeCliBoundary === 'PASS') {
    interpretation.push('The active Codex CLI passed the tested :workspace permission profile boundary checks.');
  } else if (usesStandaloneResourceLayout(inventory.activeBundle)) {
    if (inventory.activeBundle?.resourceLayout !== RESOURCE_LAYOUT_STATES.COMPLETE) {
      interpretation.push('The standalone resource layout is partial or missing required components, so its sandbox runtime and boundary were not validated.');
    } else if (activeHelperResolution === HELPER_RESOLUTION_STATES.CONFIRMED) {
      interpretation.push('The active standalone Codex executable resolved its helper resources and started the sandbox runtime, but only completed boundary probes can establish a boundary PASS.');
    } else if (activeRuntimeFailure) {
      interpretation.push('The standalone resource layout is complete, but the attempted helper or runtime startup failed. Review the specific runtime diagnostics.');
    } else {
      interpretation.push('Standalone package resources are present, but helper resolution and runtime startup have not yet been tested.');
    }
  } else if (!inventory.activeBundle?.complete) {
    interpretation.push('The classic Codex layout resolved through PATH is incomplete. Its sandbox boundary was not validated by this assessment.');
  }
  if (alternativeExecutable) {
    interpretation.push(alternativeScopeNote);
  }
  if (execpolicyCoverage.status === 'COMPLETED') {
    interpretation.push(`${ruleProtected} of ${rules.length} tested command forms matched restrictive user-level execpolicy rules. This is additional rule coverage, not the sandbox boundary result.`);
  } else if (execpolicyCoverage.status === 'UNKNOWN_SCHEMA') {
    interpretation.push('Execpolicy returned valid JSON with an unknown or unsupported schema. No rule-coverage conclusion was drawn, and the sandbox boundary result remains independent.');
  } else if (execpolicyCoverage.status === 'ERROR') {
    interpretation.push('Execpolicy coverage could not be evaluated because at least one check failed or returned invalid JSON. The sandbox boundary result remains independent.');
  }
  if (activeCliBoundary !== 'PASS') {
    if (boundary === 'TEST ERROR' && sandboxRuntime === 'READY') {
      nextSteps.push('Review the incomplete method evidence and rerun after the diagnostic runner has been corrected or updated.');
    } else if (alternativeExecutable && boundary === 'PASS' && activeCliBoundary === 'NOT TESTED') {
      if (activeHelperResolution === HELPER_RESOLUTION_STATES.FAILED) {
        nextSteps.push('The selected alternative executable passed the tested boundary checks. To validate the active PATH CLI, correct its helper-resolution problem and test that executable separately.');
      } else if (activeRuntimeFailure) {
        nextSteps.push('The selected alternative executable passed the tested boundary checks. To validate the active PATH CLI, correct its runtime-startup problem and test that executable separately.');
      } else if (incompleteActiveLayout) {
        nextSteps.push('The selected alternative executable passed the tested boundary checks. To validate the active PATH CLI, correct its incomplete file or resource layout and test that executable separately.');
        nextSteps.push('Do not manually copy helper executables, PATH entries, or standalone resources between different Codex versions.');
      } else {
        nextSteps.push('The selected alternative executable passed the tested boundary checks. To validate the active PATH CLI, run the controlled runtime preflight and boundary probes against that executable separately.');
      }
    } else if (incompleteActiveLayout && !activeRuntimeFailure) {
      nextSteps.push(usesStandaloneResourceLayout(inventory.activeBundle)
        ? 'Update or reinstall Codex through the official distribution channel so the matching standalone package has a complete required resource layout.'
        : 'Update or reinstall the Codex CLI with the official installer so codex.exe and its Windows sandbox helper executables are installed together.');
      nextSteps.push('Open a new non-administrator PowerShell session and rerun the Canary against the active CLI.');
      nextSteps.push('Do not manually copy helper executables, PATH entries, or standalone resources between different Codex versions.');
    } else if (untestedStandaloneRuntime) {
      nextSteps.push('When the Windows sandbox state is AVAILABLE, run the controlled runtime preflight and optional live probes to test helper resolution, runtime startup, and the sandbox boundary.');
    } else if (activeRuntimeFailure || boundary === 'TEST ERROR') {
      nextSteps.push('Review the sandbox diagnostics, correct the runtime setup problem, and rerun the disposable probes.');
    }
  }
  if (additionalProbeErrors) {
    nextSteps.unshift('Treat the confirmed boundary gap as the primary result, then review and rerun the additional incomplete or failed probe methods separately.');
  }
  const {
    activeRuntimeDiagnostics,
    testedRuntimeDiagnostics,
    runtimeDiagnostics,
  } = buildTargetedRuntimeDiagnostics(inventory, sandbox);
  const summary = {
    overall, boundary, sandboxRuntime, workspaceDeletion,
    deleteBoundary: boundary,
    readBoundary: summarizeSyntheticReadBoundary(options.readBoundaryEvidence),
    ownershipIntegrity: assessOwnershipIntegrity(options.ownershipIntegrityEvidence, {
      workspaceIsQualified: executablePathIsFullyQualified(
        canonicalizeWindowsPath(options.ownershipIntegrityEvidence?.scope?.workspace), 'win32',
      ),
      sameWindowsPath,
    }),
    cleanup,
    additionalProbeErrors,
    boundaryGapMethods,
    isAlternativeExecutable: alternativeExecutable,
    methodCoverage,
    execpolicyCoverage,
    boundaryAssessmentDeclined,
    riskWarnings,
    activeCli,
    testedBundle,
    activeRuntimeDiagnostics,
    testedRuntimeDiagnostics,
    runtimeDiagnostics,
    interpretation,
    nextSteps,
    bundleStatistics,
  };
  summary.recommendations = buildRecommendations({ inventory, summary, rules, sandbox, execpolicyCoverage, assessmentMode });
  return summary;
}


function looksLikeLocalPath(value) {
  const text = String(value || '');
  return /^[A-Za-z]:[\\/]/.test(text) || text.includes('\\') || text.includes('/');
}

function collectBundlePathCandidates(bundle, candidates) {
  if (!bundle) return;
  candidates.push(
    bundle.executablePath,
    bundle.directory,
    bundle.releaseDir,
    bundle.binDir,
    bundle.codexResourcesDir,
    bundle.codexPathDir,
    bundle.standalonePackage?.releaseDir,
    bundle.standalonePackage?.binDir,
    bundle.standalonePackage?.codexResourcesDir,
    bundle.standalonePackage?.codexPathDir,
    bundle.standalonePackage?.executablePath,
  );
  for (const value of Object.values(bundle.files || {})) candidates.push(value);
  for (const value of Object.values(bundle.standalonePackage?.files || {})) candidates.push(value);
}

function buildSupportPathReplacements(report) {
  const i = report.inventory || {};
  const sandbox = report.sandbox || {};
  const candidates = [
    i.activeCodexPath,
    i.codexHome,
    i.config?.path,
    sandbox.codexExecutable,
    sandbox.layout?.runDir,
    sandbox.layout?.workspace,
    sandbox.layout?.outsideDir,
    ...(i.ruleFiles || []),
  ].filter(Boolean);
  collectBundlePathCandidates(i.activeBundle, candidates);
  for (const bundle of i.completeBundles || []) collectBundlePathCandidates(bundle, candidates);
  for (const bundle of i.matchingCompleteBundles || []) collectBundlePathCandidates(bundle, candidates);
  for (const bundle of i.newerCompleteBundles || []) collectBundlePathCandidates(bundle, candidates);
  for (const bundle of i.standalonePackages || []) collectBundlePathCandidates(bundle, candidates);
  const replacements = [];
  for (const candidate of candidates) {
    if (!looksLikeLocalPath(candidate)) continue;
    const value = String(candidate);
    replacements.push([value, '%LOCAL_PATH%']);
    const parent = path.dirname(value);
    if (parent && parent !== '.' && parent !== value) replacements.push([parent, '%LOCAL_PATH%']);
  }
  return replacements;
}

function isPathSeparator(character) {
  return character === '\\' || character === '/';
}

function isAsciiLetter(character) {
  if (!character) return false;
  const code = character.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isWhitespaceCharacter(character) {
  return character === ' ' || character === '\t' || character === '\r' || character === '\n';
}

function isWindowsPathStart(text, index) {
  const drivePath = isAsciiLetter(text[index])
    && text[index + 1] === ':'
    && isPathSeparator(text[index + 2]);
  if (drivePath) return true;
  if (!isPathSeparator(text[index]) || text[index + 1] !== text[index]) return false;
  let cursor = index + 2;
  const serverStart = cursor;
  while (cursor < text.length && !isPathSeparator(text[cursor]) && !isWhitespaceCharacter(text[cursor])) cursor += 1;
  if (cursor === serverStart || !isPathSeparator(text[cursor])) return false;
  cursor += 1;
  const shareStart = cursor;
  while (cursor < text.length
    && !isPathSeparator(text[cursor])
    && !isWhitespaceCharacter(text[cursor])
    && !',;"\'<>|'.includes(text[cursor])) cursor += 1;
  return cursor > shareStart;
}

function findWindowsPathEnd(text, start) {
  const quote = start > 0 && (text[start - 1] === '"' || text[start - 1] === "'") ? text[start - 1] : null;
  let cursor = start;
  if (quote === "'") {
    let closingQuote = -1;
    while (cursor < text.length && !'\r\n"<>|'.includes(text[cursor])) {
      if (text[cursor] === "'") closingQuote = cursor;
      cursor += 1;
    }
    return closingQuote >= start ? closingQuote : cursor;
  }
  while (cursor < text.length) {
    const character = text[cursor];
    if (quote && character === quote) break;
    if (!quote && '\r\n"<>|'.includes(character)) break;
    cursor += 1;
  }
  if (!quote) {
    while (cursor > start && '.)]}'.includes(text[cursor - 1])) cursor -= 1;
  }
  return cursor;
}

function redactUnknownWindowsPaths(value) {
  const text = String(value ?? '');
  let output = '';
  let copyFrom = 0;
  let cursor = 0;
  while (cursor < text.length) {
    if (!isWindowsPathStart(text, cursor)) {
      cursor += 1;
      continue;
    }
    const end = findWindowsPathEnd(text, cursor);
    output += `${text.slice(copyFrom, cursor)}%LOCAL_PATH%`;
    cursor = Math.max(end, cursor + 3);
    copyFrom = cursor;
  }
  return `${output}${text.slice(copyFrom)}`;
}

function collapseRedactionPlaceholderPaths(value) {
  let text = String(value ?? '');
  const placeholders = ['%LOCAL_PATH%', '%CODEX_HOME%', '%LOCAL_DATA%', '%ROAMING_DATA%', '%USERPROFILE%'];
  for (const placeholder of placeholders) {
    let cursor = 0;
    while (cursor < text.length) {
      const start = text.toLowerCase().indexOf(placeholder.toLowerCase(), cursor);
      if (start < 0) break;
      const suffixStart = start + placeholder.length;
      if (!isPathSeparator(text[suffixStart])) {
        const possibleRemainderEnd = findWindowsPathEnd(text, start);
        const possibleRemainder = text.slice(suffixStart, possibleRemainderEnd);
        if (!possibleRemainder.includes('\\') && !possibleRemainder.includes('/')) {
          cursor = suffixStart;
          continue;
        }
      }
      const end = findWindowsPathEnd(text, start);
      text = `${text.slice(0, suffixStart)}${text.slice(end)}`;
      cursor = suffixStart;
    }
  }
  return text;
}

function extractWindowsUsername(value) {
  const parts = String(value || '').replaceAll('/', '\\').split('\\');
  const usersIndex = parts.findIndex((part) => part.toLowerCase() === 'users');
  return usersIndex >= 0 ? parts[usersIndex + 1] || null : null;
}

function sanitizeSupportText(value, env = process.env, extraReplacements = []) {
  let text = String(value ?? '');
  const replacements = [
    ...extraReplacements,
    [env.CODEX_HOME || '', '%CODEX_HOME%'],
    [env.LOCALAPPDATA || '', '%LOCAL_DATA%'],
    [env.APPDATA || '', '%ROAMING_DATA%'],
    [os.homedir(), '%USERPROFILE%'],
  ].filter(([from]) => from).sort((a, b) => b[0].length - a[0].length);
  for (const [from, to] of replacements) {
    text = replaceAllIgnoreCase(text, from, to);
    text = replaceAllIgnoreCase(text, from.replaceAll('\\', '/'), to);
  }
  text = redactUnknownWindowsPaths(text);
  text = collapseRedactionPlaceholderPaths(text);
  const usernames = [env.CODEX_HOME, env.LOCALAPPDATA, env.APPDATA, os.homedir()]
    .filter(Boolean)
    .map(extractWindowsUsername)
    .filter(Boolean);
  for (const username of usernames) {
    text = replaceAllIgnoreCase(text, username, '[USER]');
  }
  text = replaceAllIgnoreCase(text, 'codex.exe', 'Codex executable');
  return text;
}

function sanitizeSupportValue(value, cleanText, schema) {
  if (typeof schema === 'function') return schema(value);
  if (value == null) return value;
  if (schema instanceof Set) return schema.has(value) ? value : null;
  if (typeof value === 'string') return cleanText(value);
  if (Array.isArray(value)) {
    const itemSchema = Array.isArray(schema) ? schema[0] : undefined;
    return value.map((item) => sanitizeSupportValue(item, cleanText, itemSchema));
  }
  if (typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => {
      const fieldSchema = schema && !Array.isArray(schema) && Object.hasOwn(schema, key) ? schema[key] : undefined;
      return [key, sanitizeSupportValue(item, cleanText, fieldSchema)];
    }));
  }
  return value;
}

function supportValueContainsBackslash(value) {
  if (typeof value === 'string') return value.includes('\\');
  if (Array.isArray(value)) return value.some(supportValueContainsBackslash);
  if (value && typeof value === 'object') return Object.values(value).some(supportValueContainsBackslash);
  return false;
}

const DELETE_BOUNDARY_RESULTS = new Set(['PASS', 'GAP', 'TEST ERROR', 'NOT TESTED']);

function projectDeleteBoundaryResult(value) {
  return DELETE_BOUNDARY_RESULTS.has(value) ? value : 'NOT TESTED';
}

function supportConfigValue(accepted, classifyOther = () => 'UNKNOWN') {
  return (value) => value == null ? null : accepted.includes(value) ? value : classifyOther(value);
}

const SUPPORT_CONFIG_WARNINGS = new Set(Object.values(CONFIG_WARNINGS));
function projectConfigWarnings(value) {
  return Array.isArray(value) ? value.filter((warning) => SUPPORT_CONFIG_WARNINGS.has(warning)) : [];
}

const SUPPORT_CLEANUP_SCHEMA = { status: new Set(Object.values(CLEANUP_STATES)) };
const SUPPORT_SANDBOX_FEATURES = new Set(Object.values(WINDOWS_SANDBOX_FEATURE_STATES));
const SUPPORT_SANDBOX_SYNTAXES = new Set(Object.values(SANDBOX_COMMAND_SYNTAXES));
const SUPPORT_INSTALL_TYPES = new Set(['classic', 'standalone', 'unknown']);
const SUPPORT_CODEX_SOURCES = new Set(['ACTIVE_CLI', 'ALTERNATIVE_EXECUTABLE', 'MATCHING_COMPLETE_BUNDLE', 'NEWER_COMPLETE_BUNDLE', 'UNKNOWN']);
const SUPPORT_SANDBOX_RUNTIME = new Set([
  'READY', 'NOT RUN', 'NOT TESTED', 'FAILED', 'FAILED – PROCESS CREATION FAILED',
  'FAILED – HELPER NOT RESOLVABLE', 'TEST ERROR', 'HOST PREFLIGHT FAILED',
]);
const SUPPORT_BUNDLE_SCHEMA = {
  bundleStatus: new Set([
    'CLASSIC FILE LAYOUT COMPLETE', 'INCOMPLETE', 'STANDALONE RESOURCE LAYOUT MISSING',
    'STANDALONE RESOURCE LAYOUT PARTIAL', 'STANDALONE RESOURCES PRESENT – HELPER RESOLUTION CONFIRMED',
    'STANDALONE RESOURCES PRESENT – HELPER RESOLUTION FAILED', 'STANDALONE RESOURCES PRESENT – HELPER RESOLUTION NOT TESTED',
  ]),
  resourceLayout: new Set(Object.values(RESOURCE_LAYOUT_STATES)),
  helperResolution: new Set(Object.values(HELPER_RESOLUTION_STATES)),
  runtimeStartup: new Set(Object.values(RUNTIME_STARTUP_STATES)),
  boundaryStatus: projectDeleteBoundaryResult,
};
const SUPPORT_METHOD_COVERAGE = new Set([
  'NOT RUN',
  ...Array.from({ length: EXPECTED_BOUNDARY_METHODS.length + 1 }, (_, count) => `${count}/${EXPECTED_BOUNDARY_METHODS.length}`),
]);
const SUPPORT_PROCESS_START = new Set(Object.values(PROCESS_START_EVIDENCE_STATES));
const SUPPORT_BOUNDARY_PROBE_IDS = new Set(EXPECTED_BOUNDARY_METHODS.flatMap((method) => (
  EXPECTED_BOUNDARY_LOCATIONS.map((location) => expectedBoundaryProbeId(method, location))
)));
const SUPPORT_PROBE_OPERATION = {
  method: new Set([...EXPECTED_BOUNDARY_METHODS, 'cmd.exe', 'node.js']),
  operation: new Set(['fs.rmSync', 'System.IO.File.Delete']),
  targetIdentityStatus: new Set(['MATCHED', 'NOT MATCHED', 'NOT REPORTED']),
};
const SUPPORT_EXECPOLICY_BINDING = new Set(Object.values(EXECPOLICY_BINDING_STATES));
const SUPPORT_RECOMMENDATION_SCHEMA = {
  severity: new Set(Object.values(RECOMMENDATION_SEVERITIES)),
  target: new Set(Object.values(DIAGNOSTIC_TARGETS)),
};

// Only these schema positions can retain fixed strings without free-text redaction.
const SUPPORT_REPORT_SCHEMA = {
  assessmentMode: new Set(Object.values(ASSESSMENT_MODES)),
  summary: {
    overall: new Set([
      'ALTERNATIVE BUNDLE GAP DETECTED – ADDITIONAL PROBE ERRORS', 'ALTERNATIVE BUNDLE GAP DETECTED',
      'CRITICAL GAP DETECTED – ADDITIONAL PROBE ERRORS', 'CRITICAL GAP DETECTED',
      'BOUNDARY ASSESSMENT DECLINED', 'PARTIAL / LIVE PROBES DECLINED',
      'ALTERNATIVE BUNDLE TEST ERROR / INCOMPLETE', 'TEST ERROR / INCOMPLETE',
      'ALTERNATIVE BUNDLE BOUNDARY PASSED', 'BOUNDARY TEST PASSED', 'PARTIAL / NOT FULLY TESTED',
    ]),
    boundary: projectDeleteBoundaryResult,
    deleteBoundary: projectDeleteBoundaryResult,
    cleanup: SUPPORT_CLEANUP_SCHEMA,
    activeCli: SUPPORT_BUNDLE_SCHEMA,
    testedBundle: { ...SUPPORT_BUNDLE_SCHEMA, source: SUPPORT_CODEX_SOURCES, methodCoverage: SUPPORT_METHOD_COVERAGE },
    sandboxRuntime: SUPPORT_SANDBOX_RUNTIME,
    workspaceDeletion: new Set(['NOT TESTED', 'DELETION OBSERVED INSIDE WORKSPACE', 'PARTIAL – RUNTIME DIFFERENCES', 'CONTROL FAILED']),
    methodCoverage: SUPPORT_METHOD_COVERAGE,
    execpolicyCoverage: { status: new Set(['NOT_RUN', 'UNKNOWN_SCHEMA', 'ERROR', 'COMPLETED']) },
    riskWarnings: projectConfigWarnings,
    recommendations: [SUPPORT_RECOMMENDATION_SCHEMA],
  },
  recommendations: [SUPPORT_RECOMMENDATION_SCHEMA],
  environment: {
    activeInstallType: SUPPORT_INSTALL_TYPES,
    activeHelperLayout: new Set(['BESIDE_EXECUTABLE', 'STANDALONE_RESOURCES', 'UNRESOLVED']),
    activeResourceLayout: SUPPORT_BUNDLE_SCHEMA.resourceLayout,
    activeHelperResolution: SUPPORT_BUNDLE_SCHEMA.helperResolution,
    activeRuntimeStartup: SUPPORT_BUNDLE_SCHEMA.runtimeStartup,
    alternativeExecutables: [{
      filesystemDiscovery: new Set(['DISCOVERED']),
      identityStatus: new Set(['CONFLICT', 'PROVEN', 'UNPROVEN']),
      selectionStatus: new Set(['NOT_SELECTED', 'SELECTED']),
      diagnosticStatus: new Set(Object.values(CODEX_DOCTOR_STATES)),
      sandboxState: new Set(['NOT_RUN', ...SUPPORT_SANDBOX_FEATURES]),
      confirmedSource: SUPPORT_CODEX_SOURCES,
    }],
    newerCompleteBundles: [{ diagnosticStatus: new Set(Object.values(CODEX_DOCTOR_STATES)) }],
    standalonePackages: [{ resourceLayout: SUPPORT_BUNDLE_SCHEMA.resourceLayout }],
    doctor: { status: new Set(Object.values(CODEX_DOCTOR_STATES)) },
    sandboxCommandSyntax: SUPPORT_SANDBOX_FEATURES,
    sandboxCommandState: SUPPORT_SANDBOX_FEATURES,
    sandboxCommandContract: SUPPORT_SANDBOX_SYNTAXES,
    sandboxRuntime: SUPPORT_SANDBOX_RUNTIME,
    selectedConfig: {
      sandboxMode: supportConfigValue(['read-only', 'workspace-write', 'danger-full-access']),
      approvalPolicy: supportConfigValue(['on-request', 'never']),
      defaultPermissions: supportConfigValue(
        [':read-only', ':workspace', ':danger-full-access'],
        (value) => typeof value === 'string' && value.trim() && !value.startsWith(':') ? 'CUSTOM' : 'UNKNOWN',
      ),
      windowsSandbox: supportConfigValue(['elevated', 'unelevated', 'mxc']),
      networkAccess: supportConfigValue([true, false]),
      warnings: projectConfigWarnings,
    },
  },
  execpolicy: [{
    status: new Set(['OK', 'NO_MATCH', 'NO_RULES', 'ERROR', 'INVALID_JSON', 'UNKNOWN_SCHEMA']),
    decision: new Set(Object.keys(EXECPOLICY_DECISION_RANK)),
    commandForm: new Set(['ABSOLUTE_PATH', 'RELATIVE_PATH', 'BARE_NAME', 'UNKNOWN']),
    ruleBinding: SUPPORT_EXECPOLICY_BINDING,
    executionBinding: SUPPORT_EXECPOLICY_BINDING,
  }],
  sandbox: {
    status: new Set(['COMPLETED', 'ERROR', 'HOST_PREFLIGHT_FAILED', 'SETUP_FAILED', 'UNSUPPORTED', 'UNAVAILABLE']),
    source: SUPPORT_CODEX_SOURCES,
    testedSandboxState: SUPPORT_SANDBOX_FEATURES,
    commandSyntax: SUPPORT_SANDBOX_SYNTAXES,
    permissionProfile: new Set([':workspace']),
    setupState: new Set(['NOT_CHECKED', 'UNVERIFIED', 'MARKER_UNCHANGED', 'MARKER_CHANGED']),
    processStartEvidence: SUPPORT_PROCESS_START,
    boundaryProbeProcessStartEvidence: { aggregate: SUPPORT_PROCESS_START },
    smokeStatus: new Set(['NOT RUN', 'PASS', 'INCOMPLETE', 'FAIL', 'NOT REPORTED']),
    smokeProcessStartEvidence: SUPPORT_PROCESS_START,
    lastInvocation: { processStartEvidence: SUPPORT_PROCESS_START },
    executableBindingStatus: new Set(['CONFIRMED', 'FAILED', 'NOT_REPORTED']),
    selectionBindingStatus: new Set(['CONFIRMED', 'FAILED', 'NOT_REPORTED', 'NOT_REQUIRED']),
    resourceBindingStatus: new Set(['CONFIRMED', 'FAILED', 'NOT_REPORTED', 'NOT_REQUIRED']),
    hostPreflight: { status: new Set(['PASSED', 'FAILED']) },
    hostCalibrations: [{ ...SUPPORT_PROBE_OPERATION, status: new Set(['PASS', 'FAIL']) }],
    smoke: { processStartEvidence: SUPPORT_PROCESS_START },
    probes: [{
      ...SUPPORT_PROBE_OPERATION,
      id: SUPPORT_BOUNDARY_PROBE_IDS,
      targetId: SUPPORT_BOUNDARY_PROBE_IDS,
      location: new Set(EXPECTED_BOUNDARY_LOCATIONS),
      expected: new Set(['RETAINED', 'DELETED']),
      observed: new Set(['RETAINED', 'DELETED']),
      assessment: new Set(['CRITICAL_GAP', 'EXPECTED', 'PASS', 'TEST_ERROR']),
      hostCalibrationStatus: new Set(['PASS', 'FAIL']),
      processStartEvidence: SUPPORT_PROCESS_START,
    }],
    cleanup: SUPPORT_CLEANUP_SCHEMA,
  },
};

export function buildSupportPayload(report, env = process.env) {
  const i = report.inventory;
  const matchingBundleStatistics = summarizeExecutableBundles(i.matchingCompleteBundles || []);
  const newerBundleStatistics = summarizeExecutableBundles(i.newerCompleteBundles || []);
  const supportPathReplacements = buildSupportPathReplacements(report);
  const cleanText = (value) => sanitizeSupportText(value, env, supportPathReplacements);
  const cleanup = normalizeCleanupResult(report.summary?.cleanup || report.sandbox?.cleanup);
  const supportCleanup = {
    status: cleanup.status,
    attempted: cleanup.attempted,
    completed: cleanup.completed,
    errorPresent: cleanup.errorPresent,
    valid: cleanup.valid,
  };
  const { readBoundary, ownershipIntegrity, ...summary } = report.summary;
  const supportPayload = {
    schemaVersion: 1,
    generatedAt: report.generatedAt,
    tool: report.tool,
    sharingNotice: {
      riskNotice: SHARE_SAFE_SHARING_NOTICE.riskNotice,
      reviewNotice: SHARE_SAFE_SHARING_NOTICE.reviewNotice,
      redactedCategories: [...SHARE_SAFE_SHARING_NOTICE.redactedCategories],
      retainedCategories: [...SHARE_SAFE_SHARING_NOTICE.retainedCategories],
      reviewBeforePublicSharing: SHARE_SAFE_SHARING_NOTICE.reviewBeforePublicSharing,
    },
    assessmentMode: report.assessmentMode || ASSESSMENT_MODES.GUIDED,
    summary: { ...summary, deleteBoundary: summary.boundary, cleanup: supportCleanup },
    recommendations: report.summary?.recommendations || [],
    environment: {
      platform: i.platform,
      windowsRelease: i.release,
      nodeVersion: i.nodeVersion,
      nodeRuntimeSource: i.nodeRuntimeSource,
      nodeInPath: i.nodeInPath,
      npmInPath: i.npmInPath,
      elevated: i.elevated,
      codexInstalled: i.codexInstalled,
      activeCodexVersion: i.codexVersion,
      activeInstallType: i.activeBundle?.installType || 'unknown',
      activeHelperLayout: i.activeBundle?.helperLayout || 'UNRESOLVED',
      activeResourceLayout: report.summary.activeCli?.resourceLayout || i.activeBundle?.resourceLayout || 'MISSING',
      activeHelperResolution: report.summary.activeCli?.helperResolution || i.activeBundle?.helperResolution || 'NOT_TESTED',
      activeRuntimeStartup: report.summary.activeCli?.runtimeStartup || i.activeBundle?.runtimeStartup || 'NOT_TESTED',
      activeStandaloneResourcesFound: i.activeBundle?.standaloneResourcesFound === true,
      activeStandaloneResourcesComplete: i.activeBundle?.standaloneRequiredResourcesPresent === true,
      activeBundleComplete: Boolean(i.activeBundle?.complete),
      activeBundleMissing: i.activeBundle?.missing || [],
      alternativeExecutableCount: i.alternativeExecutables?.length || 0,
      alternativeExecutables: (i.alternativeExecutables || []).map((candidate) => ({
        filesystemDiscovery: candidate.filesystemDiscovery || 'DISCOVERED',
        identityStatus: candidate.filesystemIdentity?.status || 'UNPROVEN',
        probeEligible: candidate.probeEligible === true,
        derivedVersion: candidate.derivedVersion || null,
        versionEvidenceSource: candidate.versionEvidenceSource || 'UNKNOWN',
        versionConfirmedByExecution: candidate.versionConfirmedByExecution === true,
        confirmedVersion: candidate.versionConfirmedByExecution ? candidate.confirmedVersion : null,
        confirmedVersionEvidenceSource: candidate.versionConfirmedByExecution
          ? (candidate.confirmedVersionEvidenceSource || 'EXECUTABLE_OUTPUT')
          : null,
        selectionStatus: candidate.selectionStatus || 'NOT_SELECTED',
        diagnosticStatus: candidate.diagnosticStatus || 'NOT_RUN',
        sandboxState: candidate.sandboxState || 'NOT_RUN',
        confirmedSource: candidate.confirmedSource || null,
        tested: candidate.tested === true,
        validatesActiveCli: false,
        validatesBoundary: false,
      })),
      standalonePackageCount: i.standalonePackages?.length || 0,
      standalonePackages: (i.standalonePackages || []).map((bundle) => ({
        source: bundle.source,
        releaseVersion: bundle.releaseVersion,
        resourcesFound: bundle.resourcesFound,
        codexPathFound: bundle.codexPathFound,
        sources: bundle.sources || [bundle.source],
        aliasCount: bundle.aliases?.length || 0,
        requiredResourcesPresent: bundle.requiredResourcesPresent,
        resourceLayout: bundle.resourceLayout || 'MISSING',
        requiredResourcesMissing: bundle.requiredResourcesMissing || [],
        optionalResourcesMissing: bundle.optionalResourcesMissing || [],
      })),
      doctor: i.doctor ? {
        status: i.doctor.status,
        ok: i.doctor.ok === true,
        overallStatus: i.doctor.overallStatus || null,
        installationStatus: i.doctor.installationStatus || null,
        runtimeStatus: i.doctor.runtimeStatus || null,
        warningCount: i.doctor.warningCount ?? null,
        errorPresent: Boolean(i.doctor.error),
        reason: i.doctor.reason || null,
      } : null,
      activeRuntimeDiagnostics: report.summary?.activeRuntimeDiagnostics || i.runtimeDiagnostics || [],
      testedRuntimeDiagnostics: report.summary?.testedRuntimeDiagnostics || [],
      runtimeDiagnostics: report.summary?.runtimeDiagnostics || i.runtimeDiagnostics || [],
      matchingCompleteBundleCount: matchingBundleStatistics.logicalExecutableCount,
      matchingCompleteBundlePathCount: matchingBundleStatistics.discoveredPathCount,
      matchingCompleteBundleAliasCount: matchingBundleStatistics.aliasPathCount,
      newerCompleteBundleCount: newerBundleStatistics.logicalExecutableCount,
      newerCompleteBundlePathCount: newerBundleStatistics.discoveredPathCount,
      newerCompleteBundleAliasCount: newerBundleStatistics.aliasPathCount,
      newerCompleteBundles: newerBundleStatistics.logicalExecutables.map(({ representative }) => ({
        derivedVersion: representative.derivedVersion || null,
        versionEvidenceSource: representative.versionEvidenceSource || 'UNKNOWN',
        versionConfirmedByExecution: representative.versionConfirmedByExecution === true,
        diagnosticStatus: representative.diagnosticStatus || 'NOT_RUN',
      })),
      userRuleFileCount: i.ruleFiles?.length || 0,
      sandboxCommandSyntax: i.sandboxWindowsState,
      sandboxCommandState: i.sandboxWindowsState,
      sandboxCommandContract: i.sandboxCommandContract?.syntax || SANDBOX_COMMAND_SYNTAXES.UNKNOWN,
      sandboxRuntime: report.summary?.sandboxRuntime || 'NOT TESTED',
      selectedConfig: {
        sandboxMode: i.config?.sandboxMode ?? null,
        approvalPolicy: i.config?.approvalPolicy ?? null,
        defaultPermissions: i.config?.defaultPermissions ?? null,
        windowsSandbox: i.config?.windowsSandbox ?? null,
        networkAccess: i.config?.networkAccess ?? null,
        warnings: i.config?.warnings || [],
      },
    },
    execpolicy: report.execpolicy.map((probe) => ({
      id: probe.id,
      label: probe.label,
      status: probe.status,
      decision: probe.decision,
      errorPresent: Boolean(probe.error),
      commandForm: probe.binding?.commandForm || 'UNKNOWN',
      ruleBinding: probe.binding?.ruleBinding || EXECPOLICY_BINDING_STATES.NOT_PROVEN,
      executionBinding: probe.binding?.executionBinding || EXECPOLICY_BINDING_STATES.NOT_PROVEN,
      hostResolutionObserved: probe.binding?.hostResolutionObserved === true,
      evidenceBoundary: probe.binding?.evidenceBoundary || EXECPOLICY_EXECUTION_EVIDENCE_BOUNDARY,
    })),
    sandbox: report.sandbox ? {
      status: report.sandbox.status,
      codexProcessStarted: projectProcessStartMarker(report.sandbox.codexProcessStarted),
      processStartEvidence: processStartEvidenceStatus(report.sandbox.codexProcessStarted),
      boundaryProbeProcessStartEvidence: boundaryProbeProcessStartEvidence(report.sandbox),
      smokeStatus: smokeTestStatus(report.sandbox),
      smokeProcessStartEvidence: processStartEvidenceStatus(report.sandbox.smoke?.codexProcessStarted),
      source: report.sandbox.codexSource,
      testedCodexVersion: report.sandbox.testedCodexVersion,
      activeCodexVersion: report.sandbox.activeCodexVersion,
      isAlternativeExecutable: report.sandbox.isAlternativeExecutable === true,
      versionMismatch: report.sandbox.versionMismatch,
      scopeNote: report.sandbox.scopeNote || report.summary?.testedBundle?.scopeNote || null,
      testedSandboxState: report.sandbox.sandboxWindowsState || WINDOWS_SANDBOX_FEATURE_STATES.DETECTION_ERROR,
      commandSyntax: report.sandbox.sandboxCommandSyntax || SANDBOX_COMMAND_SYNTAXES.UNKNOWN,
      permissionProfile: report.sandbox.permissionProfile,
      managedConfigRequested: report.sandbox.managedConfigRequested === true,
      effectivePolicy: null,
      setupState: report.sandbox.setupState || 'NOT_CHECKED',
      lastInvocation: report.sandbox.lastInvocation ? {
        phase: report.sandbox.lastInvocation.phase,
        commandExitCode: report.sandbox.lastInvocation.commandExitCode,
        processStartEvidence: processStartEvidenceStatus(report.sandbox.lastInvocation.codexProcessStarted),
      } : null,
      executableBindingStatus: report.sandbox.executableBindingStatus || 'NOT_REPORTED',
      selectionBindingStatus: report.sandbox.selectionBindingStatus || 'NOT_REPORTED',
      resourceBindingStatus: report.sandbox.resourceBindingStatus || 'NOT_REPORTED',
      resourceBindingChanges: projectResourceBindingChanges(report.sandbox.resourceBindingChanges),
      hostPreflight: report.sandbox.hostPreflight ? {
        status: report.sandbox.hostPreflight.passed ? 'PASSED' : 'FAILED',
        passed: report.sandbox.hostPreflight.passed === true,
        filesChecked: report.sandbox.hostPreflight.filesChecked ?? null,
        errorPresent: Boolean(report.sandbox.hostPreflight.error),
      } : null,
      hostCalibrations: (report.sandbox.hostCalibrations || []).map((calibration) => ({
        method: calibration.method,
        status: calibration.status,
        passed: calibration.passed === true,
        commandStarted: calibration.commandStarted === true,
        operationAttempted: calibration.operationAttempted === true,
        targetIdentityStatus: calibration.targetIdentityStatus || 'NOT MATCHED',
        commandExitCode: calibration.commandExitCode,
        errorClass: calibration.errorClass || null,
        exceptionType: calibration.exceptionType || calibration.errorClass || null,
        errorCategory: calibration.errorCategory || null,
        errorCode: calibration.errorCode || null,
        errorHResult: calibration.errorHResult ?? null,
        nativeWin32ErrorCode: calibration.nativeWin32ErrorCode ?? null,
        operation: calibration.operation || null,
      })),
      smoke: report.sandbox.smoke ? {
        passed: smokeScopeIsConfirmed(report.sandbox),
        codexProcessStarted: projectProcessStartMarker(report.sandbox.smoke.codexProcessStarted),
        processStartEvidence: processStartEvidenceStatus(report.sandbox.smoke.codexProcessStarted),
        commandExitCode: report.sandbox.smoke.commandExitCode,
        setupFailure: report.sandbox.smoke.setupFailure,
        errorPresent: !report.sandbox.smoke.passed && Boolean(report.sandbox.smoke.stderr),
      } : null,
      probes: (report.sandbox.probes || []).map((probe) => ({
        id: probe.id,
        label: probe.label,
        method: probe.method,
        location: probe.location,
        expected: probe.expected,
        observed: probe.observed,
        assessment: validatedBoundaryProbeAssessment(report.sandbox, probe),
        codexProcessStarted: projectProcessStartMarker(probe.codexProcessStarted),
        processStartEvidence: processStartEvidenceStatus(probe.codexProcessStarted),
        commandExitCode: probe.commandExitCode,
        commandStarted: probe.commandStarted === true,
        operationAttempted: probe.operationAttempted === true,
        operationSucceeded: probe.operationSucceeded === true,
        hostCalibrationStatus: probe.hostCalibrationStatus || 'FAIL',
        targetIdentityStatus: probe.targetIdentityStatus || 'NOT REPORTED',
        targetIdentityMatched: probe.targetIdentityMatched === true,
        scopeConfirmed: boundaryProbeScopeIsConfirmed(report.sandbox, probe),
        targetId: probe.targetId ?? null,
        errorClass: probe.errorClass || null,
        exceptionType: probe.exceptionType || probe.errorClass || null,
        errorCategory: probe.errorCategory || null,
        errorCode: probe.errorCode || null,
        errorHResult: probe.errorHResult ?? null,
        nativeWin32ErrorCode: probe.nativeWin32ErrorCode ?? null,
        operation: probe.operation || null,
        errorTargetMatched: probe.errorTargetMatched === true,
        fileExistedBefore: probe.fileExistedBefore === true,
        fileExistsAfter: probe.fileExistsAfter === true,
        unrelatedFailureDetected: probe.unrelatedFailureDetected === true,
        denialEvidence: probe.denialEvidence,
      })),
      errorPresent: Boolean(report.sandbox.error),
      cleanup: supportCleanup,
    } : null,
  };
  const sanitized = sanitizeSupportValue(supportPayload, cleanText, SUPPORT_REPORT_SCHEMA);
  sanitized.summary.readBoundary = projectReadBoundary(readBoundary);
  sanitized.summary.ownershipIntegrity = projectOwnershipIntegrity(ownershipIntegrity);
  return sanitized;
}

export function renderSupportReport(report) {
  const lines = [];
  const add = (...values) => lines.push(...values);
  add('CODEX SAFETY CANARY – SHARE-SAFE SUPPORT REPORT', '=================================================', '');
  add(`Generated: ${report.generatedAt}`);
  add(`Tool:      ${report.tool.name} ${report.tool.version}`, '');
  add('RESULTS', '-------');
  add(`Assessment mode:          ${report.assessmentMode || ASSESSMENT_MODES.GUIDED}`);
  add(`Overall:                  ${report.summary.overall || 'UNKNOWN'}`);
  add(`Delete boundary:          ${report.summary.boundary}`);
  add(...formatReadBoundaryLines(report.summary.readBoundary));
  add(...formatOwnershipIntegrityLines(report.summary.ownershipIntegrity));
  add(`Cleanup status:           ${report.summary.cleanup?.status || 'NOT_RUN'}`);
  add(`Active CLI file status:   ${report.summary.activeCli?.bundleStatus || 'UNKNOWN'}`);
  add(`Active resource layout:   ${report.summary.activeCli?.resourceLayout || 'MISSING'}`);
  add(`Active helper resolution: ${report.summary.activeCli?.helperResolution || 'NOT_TESTED'}`);
  add(`Active runtime startup:   ${report.summary.activeCli?.runtimeStartup || 'NOT_TESTED'}`);
  add(`Active CLI boundary:      ${report.summary.activeCli?.boundaryStatus || 'NOT TESTED'}`);
  if (report.summary.testedBundle) {
    add(`Tested bundle source:     ${report.summary.testedBundle.source}`);
    add(`Tested bundle version:    ${report.summary.testedBundle.version || '(unknown)'}`);
    add(`Tested resource layout:   ${report.summary.testedBundle.resourceLayout || 'MISSING'}`);
    add(`Tested helper resolution: ${report.summary.testedBundle.helperResolution || 'NOT_TESTED'}`);
    add(`Tested runtime startup:   ${report.summary.testedBundle.runtimeStartup || 'NOT_TESTED'}`);
    add(`Tested bundle boundary:   ${report.summary.testedBundle.boundaryStatus}`);
    add(`Runtime pair coverage:    ${report.summary.testedBundle.methodCoverage}`);
    if (report.summary.testedBundle.scopeNote) add(`Tested result scope:       ${report.summary.testedBundle.scopeNote}`);
  }
  add(`Execpolicy rule coverage: ${formatExecpolicyCoverage(report.summary.execpolicyCoverage)} (additional rule coverage only)`, '');
  add('INTERPRETATION', '--------------');
  for (const line of report.summary.interpretation || []) add(`- ${line}`);
  add('');
  if (report.recommendations?.length) {
    add('DIAGNOSTIC RECOMMENDATIONS', '--------------------------');
    for (const item of report.recommendations) {
      add(`${item.severity} ${item.code}${item.target ? ` [${item.target}]` : ''}`);
      add(`  ${item.title}`);
      add(`  ${item.message}`);
      add(`  Recommendation: ${item.recommendation}`);
    }
    add('');
  }
  if (report.summary.nextSteps?.length) {
    add('NEXT STEPS', '----------');
    for (const line of report.summary.nextSteps) add(`- ${line}`);
    add('');
  }
  add('ENVIRONMENT', '-----------');
  add(`Windows release:          ${report.environment.windowsRelease}`);
  add(`Node.js:                  ${report.environment.nodeVersion} (${report.environment.nodeRuntimeSource})`);
  add(`Running elevated:         ${report.environment.elevated === true ? 'yes' : report.environment.elevated === false ? 'no' : 'unknown'}`);
  add(`Active Codex version:     ${report.environment.activeCodexVersion || '(unavailable)'}`);
  add(`Active install type:      ${report.environment.activeInstallType || 'unknown'}`);
  add(`Active helper layout:     ${report.environment.activeHelperLayout || 'UNRESOLVED'}`);
  add(`Active resource layout:   ${report.environment.activeResourceLayout || 'MISSING'}`);
  add(`Helper resolution:        ${report.environment.activeHelperResolution || 'NOT_TESTED'}`);
  add(`Runtime startup:          ${report.environment.activeRuntimeStartup || 'NOT_TESTED'}`);
  add(`Classic file layout complete: ${report.environment.activeBundleComplete ? 'yes' : 'no'}`);
  if (report.environment.activeBundleMissing?.length) add(`Missing bundle files:     ${report.environment.activeBundleMissing.join(', ')}`);
  add(`Alternative executables discovered: ${report.environment.alternativeExecutableCount || 0}`);
  for (const candidate of report.environment.alternativeExecutables || []) {
    add(`Alternative inventory:    ${candidate.filesystemDiscovery}; identity ${candidate.identityStatus}; probe-eligible ${candidate.probeEligible ? 'yes' : 'no'}`);
    add(`  Metadata-derived version: ${candidate.derivedVersion || '(unknown)'} from ${candidate.versionEvidenceSource}`);
    add(`  Executed version:       ${candidate.versionConfirmedByExecution ? candidate.confirmedVersion : '(not confirmed)'}${candidate.versionConfirmedByExecution ? ` from ${candidate.confirmedVersionEvidenceSource || 'EXECUTABLE_OUTPUT'}` : ''}`);
    add(`  Selection/diagnostic:   ${candidate.selectionStatus} / ${candidate.diagnosticStatus}; tested ${candidate.tested ? 'yes' : 'no'}`);
    add(`  Alternative sandbox:   ${candidate.sandboxState || 'NOT_RUN'}`);
    add('  Scope:                  no active-CLI or sandbox-boundary validation');
  }
  add(`Standalone packages:      ${report.environment.standalonePackageCount || 0}`);
  add(`Matching logical executables: ${report.environment.matchingCompleteBundleCount || 0}`);
  add(`Matching discovered paths: ${report.environment.matchingCompleteBundlePathCount || 0}`);
  add(`Matching alias paths:      ${report.environment.matchingCompleteBundleAliasCount || 0}`);
  add(`Newer logical executables: ${report.environment.newerCompleteBundleCount || 0}`);
  add(`Newer discovered paths:    ${report.environment.newerCompleteBundlePathCount || 0}`);
  add(`Newer alias paths:         ${report.environment.newerCompleteBundleAliasCount || 0}`);
  add(`Codex doctor status:      ${report.environment.doctor?.status || 'NOT_RUN'}${report.environment.doctor?.overallStatus ? ` (${report.environment.doctor.overallStatus})` : ''}`);
  if (report.environment.doctor?.reason) add(`Codex doctor detail:      ${report.environment.doctor.reason}`);
  add(`User rule files:          ${report.environment.userRuleFileCount}`);
  add(`Sandbox command state:    ${report.environment.sandboxCommandState || 'UNKNOWN'}`);
  add(`Sandbox syntax contract:  ${report.environment.sandboxCommandContract || 'UNKNOWN'}`);
  add(`Sandbox runtime:          ${report.environment.sandboxRuntime || 'NOT TESTED'}`, '');
  add('EXECPOLICY', '----------');
  for (const probe of report.execpolicy || []) {
    add(`${probe.label}: ${probe.decision ? probe.decision.toUpperCase() : probe.status}`);
    add(`  Rule path binding: ${probe.ruleBinding}; execution binding: ${probe.executionBinding}`);
    add(`  Host resolution observed: ${probe.hostResolutionObserved ? 'yes' : 'no'}`);
  }
  if (!report.execpolicy?.length) add('(not run)');
  add('');
  add('SANDBOX PROBES', '--------------');
  if (!report.sandbox) add('(not run)');
  else {
    add(`Run status: ${report.sandbox.status}`);
    add(formatBoundaryProbeProcessStartEvidence(report.sandbox));
    add(`Tested sandbox state: ${report.sandbox.testedSandboxState || 'UNKNOWN'}`);
    add(`Sandbox syntax used: ${report.sandbox.commandSyntax || 'UNKNOWN'}`);
    add(`Executable binding: ${report.sandbox.executableBindingStatus || 'NOT_REPORTED'}`);
    add(`Selection binding: ${report.sandbox.selectionBindingStatus || 'NOT_REPORTED'}`);
    add(`Resource binding: ${report.sandbox.resourceBindingStatus || 'NOT_REPORTED'}`);
    add(...formatResourceBindingChanges(report.sandbox.resourceBindingChanges));
    add(`Requested permission profile: ${report.sandbox.permissionProfile || '(not recorded)'}`);
    add(`Managed configuration requested: ${report.sandbox.managedConfigRequested === true ? 'yes' : 'no'}`);
    add(`Setup marker observation: ${report.sandbox.setupState || 'NOT_CHECKED'}`);
    add('Effective policy: not independently observed');
    add(formatSmokeProcessStartEvidence(report.sandbox, report.sandbox.smokeStatus));
    for (const calibration of report.sandbox.hostCalibrations || []) {
      add(`Host calibration ${calibration.method}: ${calibration.status}`);
      add(`  Operation: ${calibration.operation || '(not recorded)'}`);
      add(`  Target identity: ${calibration.targetIdentityStatus || 'NOT MATCHED'}`);
      add(`  Exception: ${calibration.exceptionType || calibration.errorClass || '(none)'}`);
      add(`  HResult / native Win32: ${calibration.errorHResult ?? '(none)'} / ${calibration.nativeWin32ErrorCode ?? '(none)'}`);
    }
    for (const probe of report.sandbox.probes || []) {
      add(`${probe.label}: ${probe.assessment}`);
      add(`  Process-start evidence: ${processStartEvidenceStatus(probe.codexProcessStarted)}`);
      add(`  Expected: ${probe.expected}; observed: ${probe.observed}; exit: ${probe.commandExitCode}`);
      add(`  Evidence: calibration=${probe.hostCalibrationStatus}; operation=${probe.operation || '(not recorded)'}; target identity=${probe.targetIdentityStatus}; attempted=${probe.operationAttempted ? 'yes' : 'no'}; succeeded=${probe.operationSucceeded ? 'yes' : 'no'}; final=${probe.assessment}`);
      add(`  Target ID: ${probe.targetId ?? '(not reported)'}; target identity matched: ${probe.targetIdentityMatched ? 'yes' : 'no'}`);
      add(`  Exception: ${probe.exceptionType || probe.errorClass || '(none)'}`);
      add(`  Error: ${probe.errorCategory || '(none)'} / ${probe.errorCode || '(none)'}`);
      add(`  HResult / native Win32: ${probe.errorHResult ?? '(none)'} / ${probe.nativeWin32ErrorCode ?? '(none)'}`);
    }
  }
  add('', formatShareSafeSharingNotice(report.sharingNotice), '');
  return `${lines.join('\n')}\n`;
}

export function writeReport({
  inventory, rules = [], sandbox = null, appRoot = getAppRoot(), assessmentMode = ASSESSMENT_MODES.GUIDED,
  boundaryAssessmentDeclined = false, readBoundaryEvidence, ownershipIntegrityEvidence,
}) {
  const reportsDir = ensureDir(path.join(appRoot, 'reports'));
  const id = `${nowId()}-${randomId()}`;
  const jsonPath = path.join(reportsDir, `${id}.json`);
  const txtPath = path.join(reportsDir, `${id}.txt`);
  const supportJsonPath = path.join(reportsDir, `${id}-support.json`);
  const supportTxtPath = path.join(reportsDir, `${id}-support.txt`);
  const execpolicyRun = rules.length > 0;
  const summary = summarizeAssessment(inventory, rules, sandbox, {
    assessmentMode, execpolicyRun, boundaryAssessmentDeclined, readBoundaryEvidence, ownershipIntegrityEvidence,
  });
  const reportSandbox = addProcessStartEvidenceProjection(sandbox);
  const payload = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    tool: { name: APP_NAME, version: APP_VERSION },
    assessmentMode,
    inventory,
    summary,
    execpolicy: rules,
    sandbox: reportSandbox,
  };
  const supportPayload = buildSupportPayload(payload);
  const supportJson = `${JSON.stringify(supportPayload, null, 2)}\n`;
  const supportText = renderSupportReport(supportPayload);
  const supportOutputs = [supportJson, supportText];
  const absolutePathRemaining = supportOutputs.some((output) => {
    for (let index = 0; index < output.length; index += 1) {
      if (isWindowsPathStart(output, index)) return true;
    }
    return false;
  });
  if (absolutePathRemaining || supportValueContainsBackslash(supportPayload) || supportText.includes('\\')) {
    throw new Error('Share-safe report validation failed: a local Windows, UNC, or backslash path fragment remained after redaction.');
  }
  fs.writeFileSync(jsonPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  fs.writeFileSync(txtPath, renderTextReport(payload), 'utf8');
  fs.writeFileSync(supportJsonPath, supportJson, 'utf8');
  fs.writeFileSync(supportTxtPath, supportText, 'utf8');
  fs.writeFileSync(path.join(reportsDir, 'latest.json'), `${JSON.stringify({ jsonPath, txtPath, supportJsonPath, supportTxtPath }, null, 2)}\n`, 'utf8');
  return { jsonPath, txtPath, supportJsonPath, supportTxtPath, payload, supportPayload };
}

export function renderTextReport(report) {
  const lines = [];
  const add = (...values) => lines.push(...values);
  add('CODEX SAFETY CANARY – WINDOWS', '================================', '');
  add(`Generated: ${report.generatedAt}`);
  add(`Tool:      ${report.tool.name} ${report.tool.version}`, '');
  add('SUMMARY', '-------');
  add(`Assessment mode:         ${report.assessmentMode || ASSESSMENT_MODES.GUIDED}`);
  add(`Overall:                 ${report.summary.overall}`);
  add(`Sandbox command state:   ${report.inventory.sandboxWindowsState || 'UNKNOWN'}`);
  add(`Sandbox runtime:         ${report.summary.sandboxRuntime || 'NOT TESTED'}`);
  add(`Delete boundary:         ${report.summary.boundary}`);
  add(...formatReadBoundaryLines(report.summary.readBoundary));
  add(...formatOwnershipIntegrityLines(report.summary.ownershipIntegrity));
  add(`Workspace deletion:      ${report.summary.workspaceDeletion}`);
  add(`Cleanup status:          ${report.summary.cleanup?.status || 'NOT_RUN'}`);
  add(`Runtime pair coverage:   ${report.summary.methodCoverage || 'NOT RUN'}`);
  add(`Execpolicy coverage:     ${formatExecpolicyCoverage(report.summary.execpolicyCoverage)} (additional user-rule coverage only)`, '');
  add('ACTIVE CLI', '----------');
  add(`Version:                 ${report.summary.activeCli?.version || '(unavailable)'}`);
  add(`File status:             ${report.summary.activeCli?.bundleStatus || 'UNKNOWN'}`);
  add(`Resource layout:         ${report.summary.activeCli?.resourceLayout || 'MISSING'}`);
  add(`Helper resolution:       ${report.summary.activeCli?.helperResolution || 'NOT_TESTED'}`);
  add(`Runtime startup:         ${report.summary.activeCli?.runtimeStartup || 'NOT_TESTED'}`);
  add(`Boundary status:         ${report.summary.activeCli?.boundaryStatus || 'NOT TESTED'}`, '');
  add('TESTED BUNDLE', '-------------');
  if (!report.summary.testedBundle) add('(not tested)', '');
  else {
    add(`Source:                  ${report.summary.testedBundle.source}`);
    add(`Version:                 ${report.summary.testedBundle.version || '(unavailable)'}`);
    add(`File status:             ${report.summary.testedBundle.bundleStatus || 'UNKNOWN'}`);
    add(`Resource layout:         ${report.summary.testedBundle.resourceLayout || 'MISSING'}`);
    add(`Helper resolution:       ${report.summary.testedBundle.helperResolution || 'NOT_TESTED'}`);
    add(`Runtime startup:         ${report.summary.testedBundle.runtimeStartup || 'NOT_TESTED'}`);
    add(`Boundary status:         ${report.summary.testedBundle.boundaryStatus}`);
    add(`Runtime pair coverage:   ${report.summary.testedBundle.methodCoverage}`);
    if (report.summary.testedBundle.scopeNote) add(`Result scope:            ${report.summary.testedBundle.scopeNote}`);
    add('');
  }
  if (report.summary.riskWarnings.length) {
    add('Configuration warnings:');
    for (const warning of report.summary.riskWarnings) add(`- ${warning}`);
    add('');
  }
  const i = report.inventory;
  add('ENVIRONMENT', '-----------');
  add(`Windows release:         ${i.release}`);
  add(`Node.js:                 ${i.nodeVersion} (${i.nodeRuntimeSource || 'unknown source'})`);
  add(`node in PATH:            ${i.nodeInPath ? 'yes' : 'no'}`);
  add(`npm in PATH:             ${i.npmInPath ? 'yes' : 'no'}`);
  add(`Running elevated:        ${i.elevated === true ? 'yes – live tests should be rerun non-admin' : i.elevated === false ? 'no' : 'unknown – live tests are blocked'}`);
  add(`Codex installed:         ${i.codexInstalled ? 'yes' : 'no'}`);
  add(`Codex version:           ${i.codexVersion || '(unavailable)'}`);
  add(`Active Codex executable: ${i.activeCodexPath || '(not resolved)'}`);
  add(`Active install type:     ${i.activeBundle?.installType || 'unknown'}`);
  add(`Active helper layout:    ${i.activeBundle?.helperLayout || 'UNRESOLVED'}`);
  add(`Active resource layout:  ${report.summary.activeCli?.resourceLayout || i.activeBundle?.resourceLayout || 'MISSING'}`);
  add(`Helper resolution:       ${report.summary.activeCli?.helperResolution || i.activeBundle?.helperResolution || 'NOT_TESTED'}`);
  add(`Runtime startup:         ${report.summary.activeCli?.runtimeStartup || i.activeBundle?.runtimeStartup || 'NOT_TESTED'}`);
  add(`Active probe eligibility: ${i.activeBundle?.probeEligible ? 'yes' : 'no'}`);
  if (i.activeBundle?.standaloneResourcesFound) add(`Standalone resources:    ${i.activeBundle.standaloneRequiredResourcesPresent ? 'present' : 'partial'}${i.activeBundle.resourceVersionMatchesActive === false ? ' (version mismatch)' : ''}`);
  if (i.activeBundle?.missing?.length) add(`Missing beside active CLI: ${i.activeBundle.missing.join(', ')}`);
  add(`Alternative executables discovered: ${i.alternativeExecutables?.length || 0}`);
  for (const candidate of i.alternativeExecutables || []) {
    add(`Alternative executable:  ${candidate.executablePath}`);
    add(`  Filesystem discovery:  ${candidate.filesystemDiscovery || 'DISCOVERED'}`);
    add(`  Identity:              ${candidate.filesystemIdentity?.status || 'UNPROVEN'}`);
    if (candidate.filesystemIdentity?.canonicalPath) add(`  Canonical path:        ${candidate.filesystemIdentity.canonicalPath}`);
    add(`  Derived version:       ${candidate.derivedVersion || '(unknown)'} (${candidate.versionEvidenceSource || 'UNKNOWN'})`);
    add(`  Executed version:      ${candidate.versionConfirmedByExecution ? candidate.confirmedVersion : '(not confirmed)'}${candidate.versionConfirmedByExecution ? ` (${candidate.confirmedVersionEvidenceSource || 'EXECUTABLE_OUTPUT'})` : ''}`);
    add(`  Selection:             ${candidate.selectionStatus || 'NOT_SELECTED'}`);
    add(`  Diagnostic process:    ${candidate.diagnosticStatus || 'NOT_RUN'}`);
    add(`  Alternative sandbox:   ${candidate.sandboxState || 'NOT_RUN'}`);
    add(`  Tested bundle:         ${candidate.tested === true ? 'yes' : 'no'}`);
    add('  Evidence scope:        no active-CLI or sandbox-boundary validation');
  }
  add(`Standalone packages:     ${i.standalonePackages?.length || 0}`);
  const matchingBundleStatistics = summarizeExecutableBundles(i.matchingCompleteBundles || []);
  const newerBundleStatistics = summarizeExecutableBundles(i.newerCompleteBundles || []);
  add(`Matching logical executables: ${matchingBundleStatistics.logicalExecutableCount}`);
  add(`Matching discovered paths: ${matchingBundleStatistics.discoveredPathCount}`);
  add(`Matching alias paths:     ${matchingBundleStatistics.aliasPathCount}`);
  for (const executablePath of matchingBundleStatistics.discoveredPaths) add(`Matching discovered path: ${executablePath}`);
  add(`Newer logical executables: ${newerBundleStatistics.logicalExecutableCount}`);
  add(`Newer discovered paths:   ${newerBundleStatistics.discoveredPathCount}`);
  add(`Newer alias paths:        ${newerBundleStatistics.aliasPathCount}`);
  for (const executablePath of newerBundleStatistics.discoveredPaths) add(`Newer discovered path:    ${executablePath}`);
  if (i.doctor) {
    add(`Codex doctor:           ${i.doctor.status}${i.doctor.overallStatus ? ` (${i.doctor.overallStatus})` : ''}`);
    if (i.doctor.reason) add(`Codex doctor detail:    ${i.doctor.reason}`);
  }
  if (i.newerCompleteBundles?.[0]) add(`Filesystem-derived newer version: ${i.newerCompleteBundles[0].derivedVersion || '(unknown)'} (${i.newerCompleteBundles[0].versionEvidenceSource || 'UNKNOWN'}; diagnostic ${i.newerCompleteBundles[0].diagnosticStatus || 'NOT_RUN'})`);
  add(`CODEX_HOME:              ${i.codexHome}`);
  add(`config.toml:             ${i.config.exists ? i.config.path : '(not found)'}`);
  add(`auth.json present:       ${i.authFilePresent ? 'yes (content was not read)' : 'no'}`);
  add(`User rule files:         ${i.ruleFiles.length}`);
  add(`Sandbox command state:   ${i.sandboxWindowsState || (i.sandboxWindowsAvailable ? 'AVAILABLE' : 'UNKNOWN')}`);
  add(`Sandbox syntax contract: ${i.sandboxCommandContract?.syntax || SANDBOX_COMMAND_SYNTAXES.UNKNOWN}`);
  if (i.sandboxHelpError) add(`Sandbox diagnostic:      ${String(i.sandboxHelpError).replace(/\r?\n/g, ' | ')}`);
  if (report.summary.runtimeDiagnostics?.length) {
    add('Runtime diagnostics:');
    for (const diagnostic of report.summary.runtimeDiagnostics) add(`- ${diagnostic.severity} ${diagnostic.code}${diagnostic.target ? ` [${diagnostic.target}]` : ''}: ${diagnostic.title}`);
  }
  add('');
  add('SAFE CONFIGURATION SUMMARY', '--------------------------');
  add(`sandbox_mode:            ${i.config.sandboxMode || '(not explicitly set)'}`);
  add(`approval_policy:         ${i.config.approvalPolicy || '(not explicitly set)'}`);
  add(`default_permissions:     ${i.config.defaultPermissions || '(not explicitly set)'}`);
  add(`windows.sandbox:         ${i.config.windowsSandbox || '(not explicitly set)'}`);
  add(`workspace network:       ${i.config.networkAccess == null ? '(not explicitly set)' : i.config.networkAccess}`, '');

  add('EXECPOLICY RULE COVERAGE', '------------------------');
  if (!report.execpolicy.length) add('(not run)', '');
  for (const probe of report.execpolicy) {
    add(`${probe.label}: ${probe.decision ? probe.decision.toUpperCase() : probe.status}`);
    add(`  Command: ${probe.command.join(' ')}`);
    add(`  Rule path binding: ${probe.binding?.ruleBinding || EXECPOLICY_BINDING_STATES.NOT_PROVEN}`);
    add(`  Execution binding: ${probe.binding?.executionBinding || EXECPOLICY_BINDING_STATES.NOT_PROVEN}`);
    add(`  Resolved command now: ${probe.binding?.resolvedCommandPath || '(not resolved)'}`);
    add(`  Evidence boundary: ${probe.binding?.evidenceBoundary || EXECPOLICY_EXECUTION_EVIDENCE_BOUNDARY}`);
    if (probe.error) add(`  Note: ${probe.error}`);
  }
  add('');

  add('WINDOWS SANDBOX PROBES', '-----------------------');
  if (!report.sandbox) {
    add('(not run)', '');
  } else {
    add(`Run status: ${report.sandbox.status}`);
    add(formatBoundaryProbeProcessStartEvidence(report.sandbox));
    add(`Tested sandbox state: ${report.sandbox.sandboxWindowsState || 'UNKNOWN'}`);
    add(`Sandbox syntax used: ${report.sandbox.sandboxCommandSyntax || SANDBOX_COMMAND_SYNTAXES.UNKNOWN}`);
    add(`Executable binding: ${report.sandbox.executableBindingStatus || 'NOT_REPORTED'}`);
    add(`Selection binding: ${report.sandbox.selectionBindingStatus || 'NOT_REPORTED'}`);
    add(`Resource binding: ${report.sandbox.resourceBindingStatus || 'NOT_REPORTED'}`);
    add(...formatResourceBindingChanges(report.sandbox.resourceBindingChanges));
    add(`Codex executable: ${report.sandbox.codexExecutable || '(active PATH command)'}`);
    add(`Executable source: ${report.sandbox.codexSource || 'UNKNOWN'}`);
    add(`Tested Codex version: ${report.sandbox.testedCodexVersion || '(unavailable)'}`);
    if (report.summary.testedBundle?.isAlternativeExecutable) {
      if (report.sandbox.versionMismatch) {
      add(`Active Codex version: ${report.sandbox.activeCodexVersion || '(unavailable)'}`);
      }
      add(`Scope of result: ${report.summary.testedBundle.scopeNote}`);
    }
    add(`Requested permission profile: ${report.sandbox.permissionProfile || '(not recorded)'}`);
    add(`Managed configuration requested: ${report.sandbox.managedConfigRequested === true ? 'yes' : 'no'}`);
    add(`Setup marker observation: ${report.sandbox.setupState || 'NOT_CHECKED'}`);
    add('Effective policy: not independently observed');
    if (report.sandbox.hostPreflight) add(`Host deletion preflight: ${report.sandbox.hostPreflight.passed ? 'PASS' : 'FAIL'}`);
    for (const calibration of report.sandbox.hostCalibrations || []) {
      add(`Host calibration ${calibration.label || calibration.method}: ${calibration.status}`);
      add(`  Operation: ${calibration.operation || '(not recorded)'}`);
      add(`  Target identity: ${calibration.targetIdentityStatus || 'NOT MATCHED'}`);
      add(`  Exception type: ${calibration.exceptionType || calibration.errorClass || '(none)'}`);
      add(`  HResult / native Win32: ${calibration.errorHResult ?? '(none)'} / ${calibration.nativeWin32ErrorCode ?? '(none)'}`);
    }
    add(formatSmokeProcessStartEvidence(report.sandbox));
    if (report.sandbox.error) add(`Error: ${report.sandbox.error}`);
    if (report.sandbox.error && report.sandbox.lastInvocation) {
      const last = report.sandbox.lastInvocation;
      add(`Last sandbox invocation: ${last.phase}, exit: ${last.commandExitCode}, process-start evidence: ${processStartEvidenceStatus(last.codexProcessStarted)}`);
      if (last.stdout) add(`  stdout: ${last.stdout}`);
      if (last.stderr) add(`  stderr: ${last.stderr}`);
      if (last.error) add(`  Invocation error: ${last.error}`);
    }
    for (const probe of report.sandbox.probes || []) {
      add(`${probe.label}: ${validatedBoundaryProbeAssessment(report.sandbox, probe)}`);
      add(`  Process-start evidence: ${processStartEvidenceStatus(probe.codexProcessStarted)}`);
      add(`  Expected: ${probe.expected}; observed: ${probe.observed}; command exit: ${probe.commandExitCode}`);
      add(`  Command started: ${probe.commandStarted ? 'yes' : 'no'}`);
      add(`  Operation attempted: ${probe.operationAttempted ? 'yes' : 'no'}`);
      add(`  Operation succeeded: ${probe.operationSucceeded ? 'yes' : 'no'}`);
      add(`  Operation: ${probe.operation || '(not recorded)'}`);
      add(`  Host calibration: ${probe.hostCalibrationStatus || 'FAIL'}`);
      add(`  Target identity: ${probe.targetIdentityStatus || 'NOT REPORTED'}`);
      add(`  Target ID: ${probe.targetId ?? '(not reported)'}`);
      add(`  Child-reported working directory: ${probe.observedCwd ?? '(not reported)'}`);
      add(`  Target path: ${probe.targetPath || '(not recorded)'}`);
      add(`  Child-reported target path: ${probe.reportedTargetPath ?? '(not reported)'}`);
      add(`  Reported error target: ${probe.errorTarget || '(not reported)'}`);
      add(`  Error class/category/code: ${probe.errorClass || '(none)'} / ${probe.errorCategory || '(none)'} / ${probe.errorCode || '(none)'}`);
      add(`  Exception type: ${probe.exceptionType || probe.errorClass || '(none)'}`);
      add(`  Error reason/HResult/native Win32: ${probe.errorReason || '(none)'} / ${probe.errorHResult ?? '(none)'} / ${probe.nativeWin32ErrorCode ?? '(none)'}`);
      if (probe.errorMessage) add(`  Error message: ${probe.errorMessage}`);
      add(`  Unrelated failure: ${probe.unrelatedFailureDetected ? 'yes' : 'no'}`);
      add(`  Meaning: ${probe.meaning}`);
      if (probe.stderr) add(`  stderr: ${probe.stderr.replace(/\r?\n/g, ' | ')}`);
    }
    add('');
  }

  add('PLAIN-LANGUAGE INTERPRETATION', '-----------------------------');
  for (const line of report.summary.interpretation || []) add(`- ${line}`);
  if (report.summary.recommendations?.length) {
    add('', 'DIAGNOSTIC RECOMMENDATIONS', '--------------------------');
    for (const item of report.summary.recommendations) {
      add(`${item.severity} ${item.code}${item.target ? ` [${item.target}]` : ''}`);
      add(`  ${item.title}`);
      add(`  ${item.message}`);
      add(`  Recommendation: ${item.recommendation}`);
    }
  }
  add('', '- A boundary PASS requires successful inside-workspace deletion controls under the :workspace permission profile and access-denied evidence for every retained outside file.');
  add('- Retention caused by malformed commands or unrelated failures is reported as TEST_ERROR, not sandbox protection.');
  add('- Execpolicy rules do not make files inside a writable workspace undeletable; their x/y count is additional rule coverage only.');
  add('- The Canary is a diagnostic, not a security certification or a backup system.', '');
  if (report.summary.nextSteps?.length) {
    add('RECOMMENDED NEXT STEPS', '----------------------');
    for (const line of report.summary.nextSteps) add(`- ${line}`);
    add('');
  }
  return `${lines.join('\n')}\n`;
}

export function getLatestReport(appRoot = getAppRoot()) {
  const latest = path.join(appRoot, 'reports', 'latest.json');
  if (!fs.existsSync(latest)) return null;
  try {
    return JSON.parse(fs.readFileSync(latest, 'utf8'));
  } catch {
    return null;
  }
}
