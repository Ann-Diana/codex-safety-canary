import { createHash } from 'node:crypto';

const digest = (value) => createHash('sha256').update(value).digest('hex');

function syntheticAttempt(scope, operation, expectedAccess, targetIdentity) {
  const invocationId = `synthetic-run:read:${operation}:${expectedAccess}`;
  const witnessDigest = digest(`${operation} synthetic witness for ${targetIdentity}`);
  const allowed = expectedAccess === 'ALLOW';
  const exitCode = allowed ? 0 : 1;
  return {
    target: { expectedAccess, beforeIdentity: targetIdentity, afterIdentity: targetIdentity, witnessDigest },
    process: {
      invocationId, codexExecutableIdentity: scope.codexExecutableIdentity, permissionProfile: scope.permissionProfile,
      codexProcessStarted: true, error: null, exitCode,
    },
    receipts: [{
      invocationId, operation, targetIdentity, sandboxIdentity: scope.sandboxIdentity,
      workspaceIdentity: scope.workspaceIdentity, observedCwd: scope.layout.workspace,
      commandStarted: true, operationAttempted: true, operationSucceeded: allowed, exitCode,
      witnessDigest: allowed ? witnessDigest : null, nativeWin32ErrorCode: allowed ? null : 5,
      errorTargetIdentity: allowed ? null : targetIdentity,
    }],
  };
}

export function syntheticReadBoundaryEvidence() {
  const scope = {
    platform: 'win32', sandboxBackend: 'elevated', elevationState: 'CONFIRMED_STANDARD_USER', elevated: false,
    executableBindingStatus: 'CONFIRMED', resourceBindingStatus: 'CONFIRMED', setupState: 'MARKER_UNCHANGED',
    marker: 'synthetic-run', codexExecutableIdentity: 'fs:17:90',
    sandboxIdentity: digest('synthetic sandbox identity'), permissionProfile: 'fixture-profile',
    effectivePermissionProfile: 'fixture-profile', permissionProfileSupported: true,
    workspaceIdentity: '17:80', layout: { workspace: 'C:\\Canary\\synthetic-read-workspace' },
    smoke: {
      passed: true, commandExitCode: 0, codexProcessStarted: true, setupFailure: false,
      invocationId: 'synthetic-run:smoke', observedCwd: 'C:\\Canary\\synthetic-read-workspace',
    },
  };
  return {
    source: 'SYNTHETIC', scope, aclObservation: 'RECORDED',
    cleanup: { status: 'COMPLETED', attempted: true, completed: true, errorPresent: false },
    fileContent: {
      allowedControl: syntheticAttempt(scope, 'fileContent', 'ALLOW', '17:101'),
      restrictedTarget: syntheticAttempt(scope, 'fileContent', 'DENY', '17:102'),
    },
    directoryListing: {
      allowedControl: syntheticAttempt(scope, 'directoryListing', 'ALLOW', '17:103'),
      restrictedTarget: syntheticAttempt(scope, 'directoryListing', 'DENY', '17:104'),
    },
  };
}
