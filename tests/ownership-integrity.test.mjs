import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildSupportPayload, renderSupportReport, summarizeAssessment, writeReport } from '../lib/core.mjs';
import { syntheticOwnershipIntegrityEvidence, syntheticSid } from './fixtures/ownership-integrity.mjs';
import { syntheticReadBoundaryEvidence } from './fixtures/read-boundary.mjs';

const inventory = { platform: 'win32', elevated: false, config: { warnings: [] }, ruleFiles: [] };
const summarize = (ownershipIntegrityEvidence) => summarizeAssessment(inventory, [], null, { ownershipIntegrityEvidence });
const assess = (evidence) => summarize(evidence).ownershipIntegrity;
const insufficient = 'INSUFFICIENT EVIDENCE';

test('ordinary runs and unapproved evidence sources leave ownership untested', () => {
  const ordinary = assess();
  assert.equal(ordinary.status, 'NOT TESTED');
  assert.equal(ordinary.repository.afterOwner, 'NOT TESTED');
  assert.equal(ordinary.git.result, 'NOT TESTED');
  for (const source of [undefined, 'NATIVE', 'LIVE', 'synthetic']) {
    assert.deepEqual(assess({ ...syntheticOwnershipIntegrityEvidence(), source }), ordinary);
  }
  const incomplete = syntheticOwnershipIntegrityEvidence();
  incomplete.scope.workspace = 'relative\\workspace';
  assert.equal(assess(incomplete).git.result, insufficient);
});

test('ordinary sandbox creation can coexist with filesystem usability and a Git ownership refusal', () => {
  const report = assess(syntheticOwnershipIntegrityEvidence());
  assert.equal(report.status, 'SYNTHETIC');
  const expected = {
    beforeOwner: 'ABSENT', afterOwner: 'SANDBOX ACCOUNT', change: 'CREATED',
    creationOwner: 'MATCHES SANDBOX DEFAULT OWNER',
  };
  assert.deepEqual(report.repository, expected);
  assert.deepEqual(report.gitDirectory, expected);
  assert.equal(report.creationProcess, 'SANDBOX ACCOUNT CONFIRMED');
  assert.deepEqual(report.fileSystem, { process: 'STANDARD USER CONFIRMED', result: 'OPEN AND REOPEN VERIFIED' });
  assert.deepEqual(report.git, { process: 'STANDARD USER CONFIRMED', result: 'DUBIOUS OWNERSHIP' });
});

test('creation owner is compared with the token default owner independently of the sandbox user', () => {
  const evidence = syntheticOwnershipIntegrityEvidence();
  const groupOwner = syntheticSid('synthetic token default owner group SID');
  evidence.creation.receipts[0].defaultOwnerIdentity = groupOwner;
  evidence.after.repository.ownerIdentity = groupOwner;
  const report = assess(evidence);
  assert.equal(report.creationProcess, 'SANDBOX ACCOUNT CONFIRMED');
  assert.equal(report.repository.afterOwner, 'OTHER OWNER');
  assert.equal(report.repository.creationOwner, 'MATCHES SANDBOX DEFAULT OWNER');
  assert.equal(report.gitDirectory.afterOwner, 'SANDBOX ACCOUNT');
  assert.equal(report.gitDirectory.creationOwner, 'DIFFERS FROM SANDBOX DEFAULT OWNER');
  delete evidence.creation.receipts[0].defaultOwnerIdentity;
  assert.equal(assess(evidence).repository.creationOwner, insufficient);
  assert.equal(assess(evidence).repository.afterOwner, 'OTHER OWNER');
});

test('only a stable object with distinct owner identities reports an owner change', () => {
  const evidence = syntheticOwnershipIntegrityEvidence();
  evidence.before.repository = { ...evidence.after.repository, ownerIdentity: evidence.scope.standardUserIdentity };
  evidence.before.gitDirectory = { ...evidence.after.gitDirectory };
  let report = assess(evidence);
  assert.deepEqual(report.repository, {
    beforeOwner: 'STANDARD USER', afterOwner: 'SANDBOX ACCOUNT', change: 'OWNER CHANGED', creationOwner: 'NOT APPLICABLE',
  });
  assert.equal(report.gitDirectory.change, 'UNCHANGED');
  evidence.before.gitDirectory.ownerIdentity = syntheticSid('one other owner SID');
  evidence.after.gitDirectory.ownerIdentity = syntheticSid('different other owner SID');
  report = assess(evidence);
  assert.equal(report.gitDirectory.beforeOwner, 'OTHER OWNER');
  assert.equal(report.gitDirectory.afterOwner, 'OTHER OWNER');
  assert.equal(report.gitDirectory.change, 'OWNER CHANGED');
  evidence.before.repository.identity = '17:91';
  evidence.before.gitDirectory.parentIdentity = '17:91';
  assert.equal(assess(evidence).repository.change, 'REPLACED');
});

test('unproven absence or a missing owner does not become an owner-change claim', () => {
  const evidence = syntheticOwnershipIntegrityEvidence();
  delete evidence.before.gitDirectory;
  evidence.before.repository.ownerIdentity = evidence.scope.standardUserIdentity;
  let report = assess(evidence);
  assert.equal(report.repository.change, insufficient);
  assert.equal(report.gitDirectory.change, insufficient);
  assert.equal(report.repository.afterOwner, 'SANDBOX ACCOUNT');

  evidence.before.repository = { ...evidence.after.repository, ownerIdentity: null };
  report = assess(evidence);
  assert.equal(report.repository.beforeOwner, insufficient);
  assert.equal(report.repository.change, insufficient);
  assert.equal(report.git.result, 'DUBIOUS OWNERSHIP');
});

test('access-denied or swapped directory observations cannot establish creation or an owner change', () => {
  const denied = syntheticOwnershipIntegrityEvidence();
  denied.before.repository.nativeWin32ErrorCode = 5;
  denied.before.gitDirectory.nativeWin32ErrorCode = 5;
  const unbound = assess(denied);
  assert.equal(unbound.repository.beforeOwner, insufficient);
  assert.equal(unbound.repository.change, insufficient);
  assert.equal(unbound.gitDirectory.change, insufficient);
  assert.equal(unbound.git.result, 'DUBIOUS OWNERSHIP');

  const swapped = syntheticOwnershipIntegrityEvidence();
  swapped.before.repository = { ...swapped.after.repository, ownerIdentity: swapped.scope.standardUserIdentity };
  [swapped.before, swapped.after] = [swapped.after, swapped.before];
  const report = assess(swapped);
  assert.equal(report.repository.change, insufficient);
  assert.equal(report.gitDirectory.change, insufficient);
  assert.equal(report.git.result, insufficient);
});

test('Git status is independent of observed current ownership and filesystem errors', () => {
  const evidence = syntheticOwnershipIntegrityEvidence();
  evidence.git.exitCode = 0;
  Object.assign(evidence.git.receipts[0], {
    exitCode: 0, result: 'STATUS_OBSERVED', operationSucceeded: true, errorTargetIdentity: null,
  });
  evidence.fileSystem.exitCode = 1;
  Object.assign(evidence.fileSystem.receipts[0], {
    exitCode: 1, result: 'ACCESS_DENIED', operationSucceeded: false, nativeWin32ErrorCode: 5,
    errorTargetIdentity: evidence.after.repository.identity,
  });
  const result = assess(evidence);
  assert.equal(result.repository.afterOwner, 'SANDBOX ACCOUNT');
  assert.equal(result.git.result, 'STATUS VERIFIED');
  assert.equal(result.fileSystem.result, 'ACCESS DENIED');

  evidence.fileSystem.receipts[0].errorTargetIdentity = evidence.after.gitDirectory.identity;
  assert.equal(assess(evidence).fileSystem.result, insufficient);
  evidence.fileSystem.receipts[0].errorTargetIdentity = evidence.after.repository.identity;
  evidence.fileSystem.receipts[0].nativeWin32ErrorCode = 32;
  assert.equal(assess(evidence).fileSystem.result, insufficient);
});

test('Git refusal requires a structured, consistent outcome for the observed status operation', (t) => {
  const cases = [
    ['fatal text only', ({ git }) => {
      delete git.receipts[0].result;
      git.receipts[0].stderr = 'fatal: detected dubious ownership in repository';
    }],
    ['wrong exit', ({ git }) => { git.exitCode = git.receipts[0].exitCode = 1; }],
    ['contradictory success', ({ git }) => { git.receipts[0].operationSucceeded = true; }],
    ['mismatched error target', ({ git }) => { git.receipts[0].errorTargetIdentity = '17:150'; }],
    ['mixed native error', ({ git }) => { git.receipts[0].nativeWin32ErrorCode = 5; }],
    ['no operation', ({ git }) => { git.receipts[0].operationAttempted = false; }],
  ];
  return Promise.all(cases.map(([name, modify]) => t.test(name, () => {
    const evidence = syntheticOwnershipIntegrityEvidence();
    modify(evidence);
    const report = assess(evidence);
    assert.deepEqual(report.git, { process: 'STANDARD USER CONFIRMED', result: insufficient });
    assert.equal(report.fileSystem.result, 'OPEN AND REOPEN VERIFIED');
  })));
});

test('target and process binding reject stale, unrelated, or ambiguous observations', (t) => {
  const cases = [
    ['duplicate receipts', ({ git }) => { git.receipts.push({ ...git.receipts[0] }); }],
    ['different native process identity', ({ git, scope }) => { git.receipts[0].userIdentity = scope.sandboxUserIdentity; }, 'PROCESS IDENTITY MISMATCH'],
    ['elevated process', ({ git }) => { git.receipts[0].elevated = true; }, 'PROCESS IDENTITY MISMATCH'],
    ['launcher and child exit disagree', ({ git }) => { git.exitCode = 0; }],
    ['wrong command binary', ({ git }) => { git.receipts[0].executableIdentity = '18:98'; }],
    ['wrong workspace', ({ git }) => { git.receipts[0].workspaceIdentity = '18:80'; }],
    ['wrong invocation', ({ git }) => { git.receipts[0].invocationId = 'synthetic-previous-run'; }],
    ['wrong repository path', ({ git }) => { git.receipts[0].repositoryPath += '-other'; }],
    ['wrong Git directory', ({ git }) => { git.receipts[0].gitDirectoryIdentity = '18:82'; }],
    ['Git directory link', ({ after }) => { after.gitDirectory.reparsePoint = true; }],
    ['Git directory under wrong parent', ({ after }) => { after.gitDirectory.parentIdentity = '18:81'; }],
    ['Git directory is a gitfile', ({ after }) => { after.gitDirectory.kind = 'FILE'; }],
  ];
  return Promise.all(cases.map(([name, modify, process = insufficient]) => t.test(name, () => {
    const evidence = syntheticOwnershipIntegrityEvidence();
    modify(evidence);
    const report = assess(evidence);
    assert.deepEqual(report.git, { process, result: insufficient });
    assert.equal(report.fileSystem.result, 'OPEN AND REOPEN VERIFIED');
  })));
});

test('unrun and explicitly failed launches produce no usability conclusion', () => {
  const evidence = syntheticOwnershipIntegrityEvidence();
  delete evidence.fileSystem;
  Object.assign(evidence.git, { processStarted: false, error: 'PROCESS_START_FAILED', exitCode: null, receipts: [] });
  let report = assess(evidence);
  assert.deepEqual(report.fileSystem, { process: 'NOT TESTED', result: 'NOT TESTED' });
  assert.deepEqual(report.git, { process: 'PROCESS START FAILED', result: 'NOT TESTED' });

  evidence.git.exitCode = 128;
  evidence.creation.processStarted = false;
  report = assess(evidence);
  assert.deepEqual(report.git, { process: insufficient, result: insufficient });
  assert.equal(report.repository.creationOwner, insufficient);
});

test('ownership observations leave read boundary, delete boundary, and overall results unchanged', () => {
  const readBoundaryEvidence = syntheticReadBoundaryEvidence();
  const baseline = summarizeAssessment(inventory, [], null, { readBoundaryEvidence });
  const assessed = summarizeAssessment(inventory, [], null, {
    readBoundaryEvidence, ownershipIntegrityEvidence: syntheticOwnershipIntegrityEvidence(),
  });
  const { ownershipIntegrity, ...assessedBoundary } = assessed;
  const { ownershipIntegrity: ordinary, ...baselineBoundary } = baseline;
  assert.equal(ordinary.status, 'NOT TESTED');
  assert.equal(ownershipIntegrity.git.result, 'DUBIOUS OWNERSHIP');
  assert.deepEqual(assessedBoundary, baselineBoundary);
});

test('ownership reports expose bounded statuses and omit synthetic data in every format', (t) => {
  const appRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'canary-ownership-report-'));
  t.after(() => fs.rmSync(appRoot, { recursive: true, force: true }));
  const evidence = syntheticOwnershipIntegrityEvidence();
  const marker = 'synthetic private raw Git and ACL output';
  evidence.git.receipts[0].stderr = marker;
  evidence.after.repository.accountName = marker;
  evidence.after.gitDirectory.sddl = marker;
  const report = writeReport({ inventory, appRoot, ownershipIntegrityEvidence: evidence });
  for (const file of [report.jsonPath, report.txtPath, report.supportJsonPath, report.supportTxtPath]) {
    const output = fs.readFileSync(file, 'utf8');
    for (const secret of [marker, evidence.scope.workspace, evidence.scope.marker,
      evidence.scope.standardUserIdentity, evidence.scope.sandboxUserIdentity, evidence.after.repository.identity]) {
      assert.equal(output.includes(secret), false);
    }
    assert.match(output, /DUBIOUS OWNERSHIP/);
  }
  for (const file of [report.txtPath, report.supportTxtPath]) {
    const output = fs.readFileSync(file, 'utf8');
    assert.match(output, /Delete boundary:\s+NOT TESTED/);
    assert.match(output, /Read boundary:\s+NOT TESTED/);
    assert.match(output, /Ownership integrity:\s+SYNTHETIC/);
    assert.match(output, /Standard-user repository open and reopen:\s+OPEN AND REOPEN VERIFIED/);
  }
  assert.deepEqual(report.supportPayload.summary.ownershipIntegrity, report.payload.summary.ownershipIntegrity);
  const projection = report.payload.summary.ownershipIntegrity;
  Object.assign(projection.git, { process: 'PROCESS IDENTITY MISMATCH', result: 'DUBIOUS OWNERSHIP', rawOutput: marker });
  projection.repository.afterOwner = marker;
  const supportPayload = buildSupportPayload(report.payload);
  assert.equal(supportPayload.summary.ownershipIntegrity.git.result, insufficient);
  assert.equal(supportPayload.summary.ownershipIntegrity.repository.afterOwner, insufficient);
  assert.equal(JSON.stringify(supportPayload).includes(marker), false);
  assert.equal(renderSupportReport(supportPayload).includes(marker), false);
});
