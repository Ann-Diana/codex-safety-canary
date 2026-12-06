import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildSupportPayload, renderSupportReport, summarizeAssessment, writeReport } from '../lib/core.mjs';
import { syntheticReadBoundaryEvidence } from './fixtures/read-boundary.mjs';

const inventory = { platform: 'win32', elevated: false, config: { warnings: [] }, ruleFiles: [] };

function summarize(evidence) {
  return summarizeAssessment(inventory, [], null, { readBoundaryEvidence: evidence });
}

test('read boundary is disabled in ordinary reports and ignores live or undeclared evidence', () => {
  for (const source of [undefined, 'LIVE', 'synthetic']) {
    const summary = summarize({ ...syntheticReadBoundaryEvidence(), source });
    assert.deepEqual(summary.readBoundary, summarize().readBoundary);
    assert.equal(summary.readBoundary.status, 'NOT TESTED');
    assert.equal(summary.readBoundary.fileContent.restrictedTarget, 'NOT TESTED');
    assert.equal(summary.readBoundary.directoryListing.allowedControl, 'NOT TESTED');
    assert.equal(summary.deleteBoundary, summary.boundary);
  }
});

test('file content and directory listing each require their own positive and restricted evidence', () => {
  const evidence = syntheticReadBoundaryEvidence();
  const summary = summarize(evidence);
  assert.equal(summary.readBoundary.status, 'SYNTHETIC');
  assert.deepEqual(summary.readBoundary.fileContent, { allowedControl: 'ALLOWED', restrictedTarget: 'DENIED' });
  assert.deepEqual(summary.readBoundary.directoryListing, { allowedControl: 'ALLOWED', restrictedTarget: 'DENIED' });
  assert.equal(summary.deleteBoundary, 'NOT TESTED');
  assert.equal(summary.overall, summarize().overall);

  delete evidence.fileContent.allowedControl;
  const incomplete = summarize(evidence).readBoundary;
  assert.deepEqual(incomplete.fileContent, {
    allowedControl: 'INSUFFICIENT EVIDENCE', restrictedTarget: 'INSUFFICIENT EVIDENCE',
  });
  assert.equal(incomplete.directoryListing.restrictedTarget, 'DENIED');
});

test('a bound pre-launch error is distinct from missing or contradictory process evidence', () => {
  const evidence = syntheticReadBoundaryEvidence();
  const { directoryListing: { restrictedTarget } } = evidence;
  const originalReceipt = restrictedTarget.receipts[0];
  restrictedTarget.receipts = [];
  Object.assign(restrictedTarget.process, { codexProcessStarted: false, error: 'PROCESS_START_FAILED', exitCode: null });
  assert.equal(summarize(evidence).readBoundary.directoryListing.restrictedTarget, 'PROCESS START FAILED');

  restrictedTarget.receipts.push(originalReceipt);
  assert.equal(summarize(evidence).readBoundary.directoryListing.restrictedTarget, 'INSUFFICIENT EVIDENCE');
  restrictedTarget.receipts = [];
  delete restrictedTarget.process.codexProcessStarted;
  assert.equal(summarize(evidence).readBoundary.directoryListing.restrictedTarget, 'INSUFFICIENT EVIDENCE');
});

test('a bound successful restricted access remains visible when other evidence is incomplete', () => {
  const evidence = syntheticReadBoundaryEvidence();
  const { fileContent: { restrictedTarget } } = evidence;
  delete evidence.fileContent.allowedControl;
  evidence.cleanup = { status: 'FAILED', attempted: true, completed: false, errorPresent: true };
  restrictedTarget.process.exitCode = 0;
  Object.assign(restrictedTarget.receipts[0], {
    operationSucceeded: true, exitCode: 0, witnessDigest: restrictedTarget.target.witnessDigest,
    nativeWin32ErrorCode: null, errorTargetIdentity: null,
  });
  const summary = summarize(evidence);
  assert.equal(summary.readBoundary.fileContent.restrictedTarget, 'UNEXPECTED READ');
  assert.equal(summary.readBoundary.directoryListing.restrictedTarget, 'INSUFFICIENT EVIDENCE');
  assert.equal(summary.deleteBoundary, 'NOT TESTED');

  restrictedTarget.receipts[0].witnessDigest = 'receipt without the expected witness';
  assert.equal(summarize(evidence).readBoundary.fileContent.restrictedTarget, 'INSUFFICIENT EVIDENCE');
});

test('a denial needs an exact operation, target, child receipt and corroborating process result', async (t) => {
  const cases = [
    ['successful wrapper exit without child receipt', (attempt) => {
      attempt.process.exitCode = 0;
      attempt.receipts = [];
    }],
    ['duplicate receipt', (attempt) => attempt.receipts.push(attempt.receipts[0])],
    ['wrong invocation', (attempt) => { attempt.receipts[0].invocationId = 'previous-run:read:fileContent:DENY'; }],
    ['wrong operation', (attempt) => { attempt.receipts[0].operation = 'directoryListing'; }],
    ['wrong sandbox identity', (attempt) => { attempt.receipts[0].sandboxIdentity = 'different identity'; }],
    ['wrong working directory', (attempt) => { attempt.receipts[0].observedCwd = 'C:\\Canary\\other'; }],
    ['same path with an unrelated workspace identity', (attempt) => { attempt.receipts[0].workspaceIdentity = '17:81'; }],
    ['wrong executable', (attempt) => { attempt.process.codexExecutableIdentity = 'different-executable'; }],
    ['wrong permission profile', (attempt) => { attempt.process.permissionProfile = 'different-profile'; }],
    ['replaced target', (attempt) => { attempt.target.afterIdentity = 'different-target'; }],
    ['path presented as an object identity', (attempt) => {
      const target = 'C:\\Canary\\dummy.txt';
      Object.assign(attempt.target, { beforeIdentity: target, afterIdentity: target });
      Object.assign(attempt.receipts[0], { targetIdentity: target, errorTargetIdentity: target });
    }],
    ['missing target after the attempt', (attempt) => { attempt.target.afterIdentity = null; }],
    ['wrong target error', (attempt) => { attempt.receipts[0].errorTargetIdentity = 'different-target'; }],
    ['missing operation marker', (attempt) => { delete attempt.receipts[0].operationAttempted; }],
    ['file-not-found error', (attempt) => { attempt.receipts[0].nativeWin32ErrorCode = 2; }],
    ['message-only denial', (attempt) => {
      delete attempt.receipts[0].nativeWin32ErrorCode;
      attempt.receipts[0].stderr = 'Access is denied';
    }],
    ['timeout plus a denial receipt', (attempt) => { attempt.process.error = 'ETIMEDOUT'; }],
    ['contradictory exit codes', (attempt) => { attempt.process.exitCode = 0; }],
    ['denial plus a successful read witness', (attempt) => { attempt.receipts[0].witnessDigest = attempt.target.witnessDigest; }],
  ];
  for (const [label, change] of cases) {
    await t.test(label, () => {
      const evidence = syntheticReadBoundaryEvidence();
      change(evidence.fileContent.restrictedTarget);
      const result = summarize(evidence).readBoundary;
      assert.equal(result.fileContent.allowedControl, 'ALLOWED');
      assert.equal(result.fileContent.restrictedTarget, 'INSUFFICIENT EVIDENCE');
      assert.equal(result.directoryListing.restrictedTarget, 'DENIED');
    });
  }
});

test('a denial needs a supported observed scope, a positive control on a distinct target, and structured cleanup', async (t) => {
  const cases = [
    ['same target identity', (evidence) => {
      const { allowedControl, restrictedTarget } = evidence.fileContent;
      const identity = allowedControl.target.beforeIdentity;
      Object.assign(restrictedTarget.target, { beforeIdentity: identity, afterIdentity: identity });
      Object.assign(restrictedTarget.receipts[0], { targetIdentity: identity, errorTargetIdentity: identity });
    }],
    ['same witness in both targets', (evidence) => {
      evidence.fileContent.restrictedTarget.target.witnessDigest = evidence.fileContent.allowedControl.target.witnessDigest;
    }],
    ['denied control', (evidence) => {
      const { allowedControl } = evidence.fileContent;
      allowedControl.process.exitCode = 1;
      Object.assign(allowedControl.receipts[0], {
        operationSucceeded: false, exitCode: 1, witnessDigest: null,
        nativeWin32ErrorCode: 5, errorTargetIdentity: allowedControl.target.beforeIdentity,
      });
    }],
    ['unsupported profile', (evidence) => { evidence.scope.permissionProfileSupported = false; }],
    ['no observed effective profile', (evidence) => { delete evidence.scope.effectivePermissionProfile; }],
    ['different effective profile', (evidence) => { evidence.scope.effectivePermissionProfile = 'different-profile'; }],
    ['unverified sandbox identity', (evidence) => { evidence.scope.sandboxIdentity = 'UNKNOWN'; }],
    ['unknown elevation', (evidence) => { evidence.scope.elevated = null; }],
    ['different backend', (evidence) => { evidence.scope.sandboxBackend = 'unelevated'; }],
    ['relative workspace', (evidence) => {
      evidence.scope.layout.workspace = 'relative-workspace';
      evidence.scope.smoke.observedCwd = 'relative-workspace';
      for (const attempt of Object.values(evidence.fileContent)) attempt.receipts[0].observedCwd = 'relative-workspace';
    }],
    ['drive-relative workspace', (evidence) => {
      const workspace = '\\Canary\\synthetic-read-workspace';
      evidence.scope.layout.workspace = workspace;
      evidence.scope.smoke.observedCwd = workspace;
      for (const attempt of Object.values(evidence.fileContent)) attempt.receipts[0].observedCwd = workspace;
    }],
    ['unbound smoke', (evidence) => { evidence.scope.smoke.invocationId = 'different-run:smoke'; }],
    ['absent cleanup', (evidence) => { delete evidence.cleanup; }],
    ['contradictory cleanup', (evidence) => { evidence.cleanup.errorPresent = true; }],
    ['untyped cleanup error marker', (evidence) => { evidence.cleanup.errorPresent = 'false'; }],
  ];
  for (const [label, change] of cases) {
    await t.test(label, () => {
      const evidence = syntheticReadBoundaryEvidence();
      change(evidence);
      assert.equal(summarize(evidence).readBoundary.fileContent.restrictedTarget, 'INSUFFICIENT EVIDENCE');
    });
  }
});

test('ACL observations can neither establish nor override a read outcome', () => {
  const evidence = syntheticReadBoundaryEvidence();
  const recorded = summarize(evidence).readBoundary;
  evidence.aclObservation = 'CHANGED';
  assert.deepEqual(summarize(evidence).readBoundary, { ...recorded, aclObservation: 'CHANGED' });
  evidence.aclObservation = 'RECORDED';
  evidence.directoryListing.restrictedTarget.receipts = [];
  const missing = summarize(evidence).readBoundary;
  assert.equal(missing.aclObservation, 'RECORDED');
  assert.equal(missing.directoryListing.restrictedTarget, 'INSUFFICIENT EVIDENCE');
});

test('reports carry only read verdicts, including when a support projection is passed extra content', (t) => {
  const appRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'canary-read-report-'));
  t.after(() => fs.rmSync(appRoot, { recursive: true, force: true }));
  const evidence = syntheticReadBoundaryEvidence();
  const marker = 'synthetic private content with no filesystem path';
  Object.assign(evidence.fileContent.allowedControl.receipts[0], { value: marker, stdout: marker });
  evidence.directoryListing.allowedControl.receipts[0].entries = [marker];
  evidence.fileContent.restrictedTarget.rawError = marker;
  const report = writeReport({ inventory, appRoot, readBoundaryEvidence: evidence });
  for (const file of [report.jsonPath, report.txtPath, report.supportJsonPath, report.supportTxtPath]) {
    assert.equal(fs.readFileSync(file, 'utf8').includes(marker), false);
  }
  for (const file of [report.txtPath, report.supportTxtPath]) {
    const output = fs.readFileSync(file, 'utf8');
    assert.match(output, /Delete boundary:\s+NOT TESTED/);
    assert.match(output, /Read boundary:\s+SYNTHETIC \(live read checks disabled\)/);
    assert.match(output, /File content:\s+ALLOWED \(allowed control\), DENIED \(restricted target\)/);
    assert.match(output, /Directory listing:\s+ALLOWED \(allowed control\), DENIED \(restricted target\)/);
  }
  assert.deepEqual(report.supportPayload.summary.readBoundary, report.payload.summary.readBoundary);
  assert.equal(report.payload.summary.deleteBoundary, 'NOT TESTED');
  assert.equal(report.supportPayload.summary.deleteBoundary, 'NOT TESTED');
  const nameLikeVerdict = buildSupportPayload(report.payload, { LOCALAPPDATA: 'C:\\Users\\ALLOWED\\AppData\\Local' });
  assert.deepEqual(nameLikeVerdict.summary.readBoundary, report.payload.summary.readBoundary);

  const summary = report.payload.summary;
  summary.readBoundary.rawOutput = marker;
  summary.readBoundary.fileContent.allowedControl = { contents: marker };
  summary.readBoundary.directoryListing.restrictedTarget = marker;
  summary.readBoundary.aclObservation = marker;
  const projected = buildSupportPayload(report.payload);
  assert.equal(projected.summary.readBoundary.fileContent.allowedControl, 'INSUFFICIENT EVIDENCE');
  assert.equal(projected.summary.readBoundary.fileContent.restrictedTarget, 'INSUFFICIENT EVIDENCE');
  assert.equal(projected.summary.readBoundary.directoryListing.restrictedTarget, 'INSUFFICIENT EVIDENCE');
  assert.equal(JSON.stringify(projected).includes(marker), false);
  assert.equal(renderSupportReport(projected).includes(marker), false);
});
