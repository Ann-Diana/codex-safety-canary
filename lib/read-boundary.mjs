const OPERATIONS = [
  ['fileContent', 'File content'],
  ['directoryListing', 'Directory listing'],
];

const NOT_TESTED = 'NOT TESTED';
const INSUFFICIENT = 'INSUFFICIENT EVIDENCE';
const START_FAILED = 'PROCESS START FAILED';
const ALLOWED = 'ALLOWED';
const DENIED = 'DENIED';
const UNEXPECTED_READ = 'UNEXPECTED READ';
const ACL_OBSERVATIONS = new Set(['RECORDED', 'CHANGED']);
const CONTROL_RESULTS = new Set([ALLOWED, START_FAILED, INSUFFICIENT]);
const RESTRICTED_RESULTS = new Set([DENIED, UNEXPECTED_READ, START_FAILED, INSUFFICIENT]);

function isIdentity(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function isDigest(value) {
  return typeof value === 'string' && value.length === 64
    && [...value].every((character) => '0123456789abcdef'.includes(character));
}

function isFilesystemIdentity(value) {
  if (typeof value !== 'string' || value.length > 41) return false;
  const parts = value.split(':');
  return parts.length === 2 && parts[1] !== '0' && parts.every((part) => part.length > 0
    && (part === '0' || part[0] !== '0') && [...part].every((digit) => '0123456789'.includes(digit)));
}

function scopeIsConfirmed(scope, workspaceIsQualified) {
  return workspaceIsQualified === true && scope?.platform === 'win32' && scope.sandboxBackend === 'elevated'
    && scope.elevationState === 'CONFIRMED_STANDARD_USER' && scope.elevated === false
    && scope.executableBindingStatus === 'CONFIRMED' && scope.resourceBindingStatus === 'CONFIRMED'
    && scope.setupState === 'MARKER_UNCHANGED' && scope.permissionProfileSupported === true
    && isIdentity(scope.marker) && typeof scope.codexExecutableIdentity === 'string'
    && scope.codexExecutableIdentity.startsWith('fs:') && isFilesystemIdentity(scope.codexExecutableIdentity.slice(3))
    && isDigest(scope.sandboxIdentity) && isFilesystemIdentity(scope.workspaceIdentity)
    && isIdentity(scope.permissionProfile) && scope.effectivePermissionProfile === scope.permissionProfile;
}

function observeAttempt(attempt, scope, operation, expectedAccess, { smokeConfirmed, sameWindowsPath }) {
  const { target, process, receipts } = attempt || {};
  const invocationId = `${scope.marker}:read:${operation}:${expectedAccess}`;
  if (process?.invocationId !== invocationId || process.codexExecutableIdentity !== scope.codexExecutableIdentity
      || process.permissionProfile !== scope.effectivePermissionProfile || !Array.isArray(receipts)) return INSUFFICIENT;

  if (process.codexProcessStarted === false && process.error === 'PROCESS_START_FAILED'
      && process.exitCode === null && receipts.length === 0) return START_FAILED;

  if (smokeConfirmed !== true || process.codexProcessStarted !== true || process.error !== null || receipts.length !== 1
      || target?.expectedAccess !== expectedAccess || !isFilesystemIdentity(target.beforeIdentity)
      || target.afterIdentity !== target.beforeIdentity || !isDigest(target.witnessDigest)) return INSUFFICIENT;

  const [receipt] = receipts;
  if (receipt?.invocationId !== invocationId || receipt.operation !== operation
      || receipt.targetIdentity !== target.beforeIdentity || receipt.sandboxIdentity !== scope.sandboxIdentity
      || receipt.workspaceIdentity !== scope.workspaceIdentity
      || typeof sameWindowsPath !== 'function' || !sameWindowsPath(receipt.observedCwd, scope.layout?.workspace)
      || receipt.commandStarted !== true || receipt.operationAttempted !== true
      || !Number.isInteger(receipt.exitCode) || receipt.exitCode !== process.exitCode) return INSUFFICIENT;

  if (receipt.operationSucceeded === true && receipt.exitCode === 0 && receipt.witnessDigest === target.witnessDigest
      && receipt.nativeWin32ErrorCode === null && receipt.errorTargetIdentity === null) return ALLOWED;

  // A Win32 access-denied record has to identify the independently bound target.
  if (receipt.operationSucceeded === false && receipt.exitCode > 0 && receipt.witnessDigest === null
      && receipt.nativeWin32ErrorCode === 5 && receipt.errorTargetIdentity === target.beforeIdentity) return DENIED;
  return INSUFFICIENT;
}

function assessPair(pair, scope, operation, checks) {
  const allowed = observeAttempt(pair?.allowedControl, scope, operation, 'ALLOW', checks);
  const restricted = observeAttempt(pair?.restrictedTarget, scope, operation, 'DENY', checks);
  const controlTarget = pair?.allowedControl?.target;
  const restrictedTarget = pair?.restrictedTarget?.target;
  const targetsOverlap = (isFilesystemIdentity(controlTarget?.beforeIdentity) && controlTarget.beforeIdentity === restrictedTarget?.beforeIdentity)
    || (isDigest(controlTarget?.witnessDigest) && controlTarget.witnessDigest === restrictedTarget?.witnessDigest);
  const allowedControl = allowed === ALLOWED && checks.cleanupCompleted === true ? ALLOWED
    : allowed === START_FAILED ? START_FAILED : INSUFFICIENT;
  let restrictedTargetResult = INSUFFICIENT;
  if (restricted === START_FAILED) restrictedTargetResult = START_FAILED;
  else if (!targetsOverlap && restricted === ALLOWED) restrictedTargetResult = UNEXPECTED_READ;
  else if (!targetsOverlap && restricted === DENIED && allowedControl === ALLOWED) restrictedTargetResult = DENIED;
  return { allowedControl, restrictedTarget: restrictedTargetResult };
}

// Phase one accepts supplied synthetic observations only. This module has no I/O adapter.
export function assessReadBoundary(evidence, checks = {}) {
  if (evidence?.source !== 'SYNTHETIC') return projectReadBoundary();
  const scope = evidence.scope;
  const report = { status: 'SYNTHETIC', aclObservation: evidence.aclObservation };
  if (scopeIsConfirmed(scope, checks.workspaceIsQualified)) {
    for (const [operation] of OPERATIONS) {
      report[operation] = assessPair(evidence[operation], scope, operation, checks);
    }
  }
  return projectReadBoundary(report);
}

// Shared by the renderers and the share-safe JSON projection. Never copy receipt fields.
export function projectReadBoundary(report) {
  const synthetic = report?.status === 'SYNTHETIC';
  const projection = {
    status: synthetic ? 'SYNTHETIC' : NOT_TESTED,
    aclObservation: synthetic && ACL_OBSERVATIONS.has(report.aclObservation) ? report.aclObservation : 'NOT RECORDED',
  };
  for (const [operation] of OPERATIONS) {
    if (!synthetic) {
      projection[operation] = { allowedControl: NOT_TESTED, restrictedTarget: NOT_TESTED };
      continue;
    }
    const allowed = report?.[operation]?.allowedControl;
    const restricted = report?.[operation]?.restrictedTarget;
    const allowedControl = CONTROL_RESULTS.has(allowed) ? allowed : INSUFFICIENT;
    const restrictedResultIsConsistent = RESTRICTED_RESULTS.has(restricted) && (restricted !== DENIED || allowedControl === ALLOWED);
    projection[operation] = { allowedControl, restrictedTarget: restrictedResultIsConsistent ? restricted : INSUFFICIENT };
  }
  return projection;
}

export function formatReadBoundaryLines(report) {
  const projection = projectReadBoundary(report);
  const lines = [`Read boundary: ${projection.status} (live read checks disabled)`];
  for (const [operation, label] of OPERATIONS) {
    const result = projection[operation];
    lines.push(`  ${label}: ${result.allowedControl} (allowed control), ${result.restrictedTarget} (restricted target)`);
  }
  if (projection.aclObservation !== 'NOT RECORDED') {
    lines.push(`  ACL observation (diagnostic): ${projection.aclObservation}`);
  }
  return lines;
}
