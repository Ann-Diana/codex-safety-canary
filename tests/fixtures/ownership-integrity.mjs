import { createHash } from 'node:crypto';
import path from 'node:path';

export const syntheticSid = (label) => createHash('sha256').update(label).digest('hex');

function observeDirectory(targetPath, parentIdentity, identity = null, ownerIdentity = null) {
  return {
    path: targetPath, parentIdentity, identity, ownerIdentity,
    state: identity === null ? 'ABSENT' : 'PRESENT',
    kind: identity === null ? null : 'DIRECTORY',
    reparsePoint: identity === null ? null : false,
    nativeWin32ErrorCode: identity === null ? (parentIdentity === null ? 3 : 2) : null,
  };
}

function observeProcess(scope, operation, target, result, exitCode = 0) {
  const invocationId = scope.marker + ':ownership:' + operation;
  const receipt = {
    invocationId, operation, commandStarted: true, operationAttempted: true,
    workspaceIdentity: scope.workspaceIdentity,
    repositoryPath: target.repository.path, repositoryIdentity: target.repository.identity,
    gitDirectoryIdentity: target.gitDirectory.identity, executableIdentity: scope.gitExecutableIdentity,
    userIdentity: operation === 'GIT_INIT' ? scope.sandboxUserIdentity : scope.standardUserIdentity,
    elevated: false, exitCode, result, operationSucceeded: exitCode === 0,
    nativeWin32ErrorCode: null, errorTargetIdentity: exitCode === 0 ? null : target.repository.identity,
  };
  return { invocationId, processStarted: true, error: null, exitCode, receipts: [receipt] };
}

export function syntheticOwnershipIntegrityEvidence() {
  const scope = {
    platform: 'win32', marker: 'synthetic-ownership-run',
    workspace: 'C:\\Canary\\synthetic-ownership-workspace', workspaceIdentity: '17:80',
    standardUserIdentity: syntheticSid('synthetic ordinary user SID'),
    sandboxUserIdentity: syntheticSid('synthetic sandbox user SID'),
    gitExecutableIdentity: '17:98',
  };
  const repositoryPath = path.win32.join(scope.workspace, 'ownership-repo');
  const gitDirectoryPath = path.win32.join(repositoryPath, '.git');
  const before = {
    phase: 'BEFORE', marker: scope.marker, workspaceIdentity: scope.workspaceIdentity,
    repository: observeDirectory(repositoryPath, scope.workspaceIdentity),
    gitDirectory: observeDirectory(gitDirectoryPath, null),
  };
  const after = {
    phase: 'AFTER', marker: scope.marker, workspaceIdentity: scope.workspaceIdentity,
    repository: observeDirectory(repositoryPath, scope.workspaceIdentity, '17:81', scope.sandboxUserIdentity),
    gitDirectory: observeDirectory(gitDirectoryPath, '17:81', '17:82', scope.sandboxUserIdentity),
  };
  const creation = observeProcess(scope, 'GIT_INIT', after, 'INITIALIZED');
  creation.receipts[0].defaultOwnerIdentity = scope.sandboxUserIdentity;
  return {
    source: 'SYNTHETIC', scope, before, after, creation,
    fileSystem: observeProcess(scope, 'OPEN_REOPEN', after, 'OPENED_CLOSED_REOPENED'),
    git: observeProcess(scope, 'GIT_STATUS', after, 'DUBIOUS_OWNERSHIP', 128),
  };
}
