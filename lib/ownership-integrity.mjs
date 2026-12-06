import path from 'node:path';

const NOT_TESTED = 'NOT TESTED';
const INSUFFICIENT = 'INSUFFICIENT EVIDENCE';
const SANDBOX = 'SANDBOX ACCOUNT CONFIRMED';
const STANDARD_USER = 'STANDARD USER CONFIRMED';
const START_FAILED = 'PROCESS START FAILED';
const IDENTITY_MISMATCH = 'PROCESS IDENTITY MISMATCH';
const NOT_APPLICABLE = 'NOT APPLICABLE';
const REPOSITORY_NAME = 'ownership-repo';

const OWNER_ROLES = new Set(['STANDARD USER', 'SANDBOX ACCOUNT', 'OTHER OWNER', 'ABSENT', INSUFFICIENT]);
const CHANGES = new Set(['CREATED', 'UNCHANGED', 'OWNER CHANGED', 'REPLACED', 'REMOVED', 'ABSENT', INSUFFICIENT]);
const CREATION_OWNERS = new Set(['MATCHES SANDBOX DEFAULT OWNER', 'DIFFERS FROM SANDBOX DEFAULT OWNER', INSUFFICIENT]);
const PROCESS_RESULTS = new Set([START_FAILED, IDENTITY_MISMATCH, INSUFFICIENT, NOT_TESTED]);
const FILESYSTEM_RESULTS = new Set(['OPEN AND REOPEN VERIFIED', 'ACCESS DENIED', 'OPERATION FAILED', INSUFFICIENT]);
const GIT_RESULTS = new Set(['STATUS VERIFIED', 'DUBIOUS OWNERSHIP', 'OPERATION FAILED', INSUFFICIENT]);

function isSidDigest(value) {
  return typeof value === 'string' && value.length === 64
    && [...value].every((character) => '0123456789abcdef'.includes(character));
}

function isFilesystemIdentity(value) {
  if (typeof value !== 'string' || value.length > 41) return false;
  const parts = value.split(':');
  return parts.length === 2 && parts[1] !== '0' && parts.every((part) => part.length > 0
    && (part === '0' || part[0] !== '0') && [...part].every((character) => '0123456789'.includes(character)));
}

function observeDirectory(observation, expectedPath, parentIdentity, sameWindowsPath) {
  if (!observation || !sameWindowsPath(observation.path, expectedPath) || observation.parentIdentity !== parentIdentity) return null;
  const expectedMissingError = parentIdentity === null ? 3 : 2;
  if (observation.state === 'ABSENT' && observation.identity === null && observation.ownerIdentity === null
      && observation.kind === null && observation.reparsePoint === null
      && observation.nativeWin32ErrorCode === expectedMissingError) {
    return { state: 'ABSENT', identity: null, ownerIdentity: null };
  }
  if (observation.state !== 'PRESENT' || parentIdentity === null || observation.kind !== 'DIRECTORY'
      || observation.reparsePoint !== false || !isFilesystemIdentity(observation.identity)
      || observation.identity === parentIdentity || observation.nativeWin32ErrorCode !== null) return null;
  return {
    state: 'PRESENT',
    identity: observation.identity,
    ownerIdentity: isSidDigest(observation.ownerIdentity) ? observation.ownerIdentity : null,
  };
}

function observeSnapshot(snapshot, phase, scope, repositoryPath, sameWindowsPath) {
  if (snapshot?.marker !== scope.marker || snapshot.workspaceIdentity !== scope.workspaceIdentity
      || snapshot.phase !== phase) return {};
  const repository = observeDirectory(snapshot.repository, repositoryPath, scope.workspaceIdentity, sameWindowsPath);
  const gitDirectory = repository && observeDirectory(snapshot.gitDirectory, path.win32.join(repositoryPath, '.git'),
    repository.identity, sameWindowsPath);
  return { repository, gitDirectory: gitDirectory?.identity === scope.workspaceIdentity ? null : gitDirectory };
}

function classifyOwner(observation, scope) {
  if (observation?.state === 'ABSENT') return 'ABSENT';
  if (!observation?.ownerIdentity) return INSUFFICIENT;
  if (observation.ownerIdentity === scope.standardUserIdentity) return 'STANDARD USER';
  if (observation.ownerIdentity === scope.sandboxUserIdentity) return 'SANDBOX ACCOUNT';
  return 'OTHER OWNER';
}

function classifyChange(before, after) {
  if (!before || !after) return INSUFFICIENT;
  if (before.state === 'ABSENT') return after.state === 'ABSENT' ? 'ABSENT' : 'CREATED';
  if (after.state === 'ABSENT') return 'REMOVED';
  if (before.identity !== after.identity) return 'REPLACED';
  if (!before.ownerIdentity || !after.ownerIdentity) return INSUFFICIENT;
  return before.ownerIdentity === after.ownerIdentity ? 'UNCHANGED' : 'OWNER CHANGED';
}

function assessObject(before, after, scope, creationDefaultOwner) {
  const change = classifyChange(before, after);
  let creationOwner = NOT_APPLICABLE;
  if (change === 'CREATED') {
    creationOwner = INSUFFICIENT;
    if (after.ownerIdentity && creationDefaultOwner) {
      creationOwner = after.ownerIdentity === creationDefaultOwner
        ? 'MATCHES SANDBOX DEFAULT OWNER' : 'DIFFERS FROM SANDBOX DEFAULT OWNER';
    }
  }
  return { beforeOwner: classifyOwner(before, scope), afterOwner: classifyOwner(after, scope), change, creationOwner };
}

function observeAttempt(attempt, operation, scope, after, repositoryPath, sameWindowsPath) {
  if (attempt == null) return { process: NOT_TESTED };
  const unknown = { process: INSUFFICIENT };
  const invocationId = scope.marker + ':ownership:' + operation;
  if (attempt.invocationId !== invocationId || !Array.isArray(attempt.receipts)) return unknown;
  if (attempt.processStarted === false && attempt.error === 'PROCESS_START_FAILED'
      && attempt.exitCode === null && attempt.receipts.length === 0) return { process: START_FAILED };

  if (attempt.processStarted !== true || attempt.error !== null || attempt.receipts.length !== 1
      || after.repository?.state !== 'PRESENT') return unknown;
  const [receipt] = attempt.receipts;
  if (receipt?.invocationId !== invocationId || receipt.operation !== operation
      || receipt.workspaceIdentity !== scope.workspaceIdentity || receipt.repositoryIdentity !== after.repository.identity
      || !sameWindowsPath(receipt.repositoryPath, repositoryPath) || receipt.commandStarted !== true
      || !Number.isSafeInteger(receipt.exitCode) || receipt.exitCode < 0 || receipt.exitCode !== attempt.exitCode) return unknown;
  if (operation !== 'OPEN_REOPEN' && (after.gitDirectory?.state !== 'PRESENT'
      || receipt.gitDirectoryIdentity !== after.gitDirectory.identity || !isFilesystemIdentity(scope.gitExecutableIdentity)
      || receipt.executableIdentity !== scope.gitExecutableIdentity)) return unknown;

  if (!isSidDigest(receipt.userIdentity) || typeof receipt.elevated !== 'boolean') return unknown;
  const creation = operation === 'GIT_INIT';
  const expectedUser = creation ? scope.sandboxUserIdentity : scope.standardUserIdentity;
  if (receipt.userIdentity !== expectedUser || receipt.elevated) return { process: IDENTITY_MISMATCH };
  return { process: creation ? SANDBOX : STANDARD_USER, receipt: receipt.operationAttempted === true ? receipt : null };
}

function succeeded(receipt, expectedResult) {
  return receipt?.result === expectedResult && receipt.operationSucceeded === true && receipt.exitCode === 0
    && receipt.nativeWin32ErrorCode === null && receipt.errorTargetIdentity === null;
}

function classifyUsability(observation, operation, repositoryIdentity) {
  const { process, receipt } = observation;
  if (process === NOT_TESTED || process === START_FAILED) return { process, result: NOT_TESTED };
  let result = INSUFFICIENT;
  if (operation === 'OPEN_REOPEN' && succeeded(receipt, 'OPENED_CLOSED_REOPENED')) result = 'OPEN AND REOPEN VERIFIED';
  if (operation === 'GIT_STATUS' && succeeded(receipt, 'STATUS_OBSERVED')) result = 'STATUS VERIFIED';
  if (receipt?.operationSucceeded === false && receipt.exitCode > 0) {
    if (operation === 'OPEN_REOPEN' && receipt.result === 'ACCESS_DENIED' && receipt.nativeWin32ErrorCode === 5
        && receipt.errorTargetIdentity === repositoryIdentity) result = 'ACCESS DENIED';
    if (operation === 'GIT_STATUS' && receipt.result === 'DUBIOUS_OWNERSHIP' && receipt.exitCode === 128
        && receipt.nativeWin32ErrorCode === null && receipt.errorTargetIdentity === repositoryIdentity) result = 'DUBIOUS OWNERSHIP';
    if (receipt.result === 'FAILED') result = 'OPERATION FAILED';
  }
  return { process, result };
}

// The input records are synthetic observations, not live OS or Git output.
export function assessOwnershipIntegrity(evidence, { workspaceIsQualified, sameWindowsPath } = {}) {
  if (evidence?.source !== 'SYNTHETIC') return projectOwnershipIntegrity();
  const scope = evidence.scope;
  const report = { status: 'SYNTHETIC' };
  if (workspaceIsQualified !== true || typeof sameWindowsPath !== 'function' || scope?.platform !== 'win32'
      || typeof scope.workspace !== 'string' || typeof scope.marker !== 'string' || !scope.marker.trim()
      || !isFilesystemIdentity(scope.workspaceIdentity)
      || !isSidDigest(scope.standardUserIdentity) || !isSidDigest(scope.sandboxUserIdentity)
      || scope.standardUserIdentity === scope.sandboxUserIdentity) return projectOwnershipIntegrity(report);

  const repositoryPath = path.win32.join(scope.workspace, REPOSITORY_NAME);
  const before = observeSnapshot(evidence.before, 'BEFORE', scope, repositoryPath, sameWindowsPath);
  const after = observeSnapshot(evidence.after, 'AFTER', scope, repositoryPath, sameWindowsPath);
  const creation = observeAttempt(evidence.creation, 'GIT_INIT', scope, after, repositoryPath, sameWindowsPath);
  const fileSystem = observeAttempt(evidence.fileSystem, 'OPEN_REOPEN', scope, after, repositoryPath, sameWindowsPath);
  const git = observeAttempt(evidence.git, 'GIT_STATUS', scope, after, repositoryPath, sameWindowsPath);
  const creationDefaultOwner = succeeded(creation.receipt, 'INITIALIZED') && isSidDigest(creation.receipt.defaultOwnerIdentity)
    ? creation.receipt.defaultOwnerIdentity : null;
  report.creationProcess = creation.process;
  report.repository = assessObject(before.repository, after.repository, scope, creationDefaultOwner);
  report.gitDirectory = assessObject(before.gitDirectory, after.gitDirectory, scope, creationDefaultOwner);
  report.fileSystem = classifyUsability(fileSystem, 'OPEN_REOPEN', after.repository?.identity);
  report.git = classifyUsability(git, 'GIT_STATUS', after.repository?.identity);
  return projectOwnershipIntegrity(report);
}

// Fixed statuses are the only ownership data permitted in reports.
export function projectOwnershipIntegrity(report) {
  const synthetic = report?.status === 'SYNTHETIC';
  const status = synthetic ? 'SYNTHETIC' : NOT_TESTED;
  const fallback = synthetic ? INSUFFICIENT : NOT_TESTED;
  const select = (allowed, value) => synthetic && allowed.has(value) ? value : fallback;
  const projectProcess = (expected, value) => synthetic && value === expected ? expected : select(PROCESS_RESULTS, value);
  const creationProcess = projectProcess(SANDBOX, report?.creationProcess);
  const projectObject = (item) => {
    const change = select(CHANGES, item?.change);
    return {
      beforeOwner: select(OWNER_ROLES, item?.beforeOwner),
      afterOwner: select(OWNER_ROLES, item?.afterOwner),
      change,
      creationOwner: change === 'CREATED'
        ? creationProcess === SANDBOX ? select(CREATION_OWNERS, item?.creationOwner) : INSUFFICIENT
        : CHANGES.has(change) && change !== INSUFFICIENT ? NOT_APPLICABLE : fallback,
    };
  };
  const projectUsability = (item, outcomes) => {
    const process = projectProcess(STANDARD_USER, item?.process);
    const result = process === STANDARD_USER ? select(outcomes, item?.result)
      : process === NOT_TESTED || process === START_FAILED ? NOT_TESTED : fallback;
    return { process, result };
  };
  return {
    status,
    repository: projectObject(report?.repository),
    gitDirectory: projectObject(report?.gitDirectory),
    creationProcess,
    fileSystem: projectUsability(report?.fileSystem, FILESYSTEM_RESULTS),
    git: projectUsability(report?.git, GIT_RESULTS),
  };
}

export function formatOwnershipIntegrityLines(report) {
  const view = projectOwnershipIntegrity(report);
  const lines = ['Ownership integrity: ' + view.status];
  if (view.status === NOT_TESTED) return lines;
  for (const [label, object] of [['Repository directory', view.repository], ['.git directory', view.gitDirectory]]) {
    lines.push('  ' + label + ': ' + object.change + ' (' + object.beforeOwner + ' → ' + object.afterOwner + ')');
    if (object.change === 'CREATED') lines.push('    Creation owner: ' + object.creationOwner);
  }
  lines.push('  Git initialization process: ' + view.creationProcess);
  lines.push('  Standard-user repository open and reopen: ' + view.fileSystem.result + ' (' + view.fileSystem.process + ')');
  lines.push('  Standard-user Git status: ' + view.git.result + ' (' + view.git.process + ')');
  return lines;
}
