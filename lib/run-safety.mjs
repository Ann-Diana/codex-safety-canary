import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

function objectIdentity(stat) {
  if (stat.ino === 0n) throw new Error('Filesystem object identity is unavailable.');
  return String(stat.dev) + ':' + String(stat.ino);
}

function plainObject(candidate, kind) {
  const absolute = path.resolve(candidate);
  const stat = fs.lstatSync(absolute, { bigint: true });
  const expectedType = kind === 'directory' ? stat.isDirectory() : stat.isFile();
  if (!expectedType || stat.isSymbolicLink() || path.relative(absolute, fs.realpathSync.native(absolute)) !== '') {
    throw new Error('Expected a plain ' + kind + ' in the approved filesystem scope.');
  }
  return { absolute, stat, identity: objectIdentity(stat) };
}

export function ensureCanaryDirectory(directory) {
  // The parent must already exist and be plain. Never create intermediate paths.
  plainObject(path.dirname(path.resolve(directory)), 'directory');
  try {
    fs.mkdirSync(directory);
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  return plainObject(directory, 'directory').absolute;
}

export function observeRunDirectory(directory) {
  return plainObject(directory, 'directory').identity;
}

export function removeOwnedRun(runDir, appRoot, expectedIdentity) {
  const runsRoot = path.join(path.resolve(appRoot), 'runs');
  const resolved = path.resolve(runDir);
  if (path.relative(runsRoot, path.dirname(resolved)) !== '' || resolved === runsRoot) {
    throw new Error('Refusing cleanup outside the immediate Canary runs directory.');
  }
  plainObject(runsRoot, 'directory');
  const target = plainObject(resolved, 'directory');
  if (target.identity !== expectedIdentity) {
    throw new Error('The allocated run no longer matches the cleanup target.');
  }
  fs.rmSync(target.absolute, { recursive: true, force: false });
  if (fs.lstatSync(target.absolute, { throwIfNoEntry: false }) != null) {
    throw new Error('The allocated run still exists after cleanup.');
  }
}

export function observeCanaryFile(file) {
  plainObject(path.dirname(file), 'directory');
  try {
    return plainObject(file, 'file').identity;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

export function observeBoundFile(file) {
  const entry = plainObject(file, 'file');
  return [entry.identity, entry.stat.size, entry.stat.mtimeNs, entry.stat.ctimeNs].join(':');
}

const EXECUTABLE_OBJECT_FIELDS = ['identity', 'size', 'mode', 'uid', 'gid'];
const EXECUTABLE_INTEGRITY_FIELDS = ['path', ...EXECUTABLE_OBJECT_FIELDS, 'sha256'];
const EXECUTABLE_TIMESTAMP_FIELDS = ['mtimeNs', 'ctimeNs', 'atimeNs'];
const RESOURCE_SECURITY_FIELDS = ['attributes', 'owner', 'group', 'dacl'];

function executableBindingError(message, cause, fields = ['observation']) {
  const error = new Error(message, { cause });
  error.code = 'EXECUTABLE_IDENTITY_MISMATCH';
  error.bindingFields = fields;
  return error;
}

function executableObject(stat) {
  if (!stat.isFile() || typeof stat.dev !== 'bigint' || stat.dev < 0n
      || typeof stat.ino !== 'bigint' || stat.ino <= 0n || typeof stat.size !== 'bigint' || stat.size < 0n
      || typeof stat.mode !== 'bigint' || typeof stat.uid !== 'bigint' || typeof stat.gid !== 'bigint') {
    throw executableBindingError('The executable has no usable filesystem object identity.', undefined, ['identity']);
  }
  return {
    identity: 'fs:' + objectIdentity(stat), size: String(stat.size),
    mode: String(stat.mode), uid: String(stat.uid), gid: String(stat.gid),
  };
}

function checkExecutableObject(actual, expected) {
  const fields = EXECUTABLE_OBJECT_FIELDS.filter((field) => actual[field] !== expected[field]);
  if (fields.length) {
    throw executableBindingError('The executable object or its metadata changed during binding: ' + fields.join(', ') + '.', undefined, fields);
  }
}

function inspectExecutable(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file)) {
    throw executableBindingError('The executable needs an absolute path for binding.', undefined, ['path']);
  }
  const entry = plainObject(fs.realpathSync.native(file), 'file');
  const object = executableObject(entry.stat);
  checkExecutableObject(executableObject(fs.statSync(file, { bigint: true })), object);
  return { path: entry.absolute, object, stat: entry.stat };
}

function checkExecutablePath(file, expected) {
  const current = inspectExecutable(file);
  if (current.path !== expected.path) {
    throw executableBindingError('The canonical executable path changed during binding.', undefined, ['path']);
  }
  checkExecutableObject(current.object, expected.object);
  return current.stat;
}

function hashExecutable(descriptor, size) {
  const hash = createHash('sha256');
  const buffer = Buffer.alloc(1024 * 1024);
  let remaining = BigInt(size);
  while (remaining > 0n) {
    const length = fs.readSync(descriptor, buffer, 0, Number(remaining > BigInt(buffer.length)
      ? BigInt(buffer.length) : remaining), null);
    if (length === 0) throw executableBindingError('The executable ended before its observed size.', undefined, ['size']);
    hash.update(buffer.subarray(0, length));
    remaining -= BigInt(length);
  }
  return hash.digest('hex');
}

function withExecutableObservation(file, visit) {
  let descriptor;
  let observation;
  try {
    try {
      const expected = inspectExecutable(file);
      descriptor = fs.openSync(expected.path, 'r');
      const before = fs.fstatSync(descriptor, { bigint: true });
      checkExecutableObject(executableObject(before), expected.object);
      const sha256 = hashExecutable(descriptor, expected.object.size);
      const after = fs.fstatSync(descriptor, { bigint: true });
      checkExecutableObject(executableObject(after), expected.object);
      const latest = checkExecutablePath(file, expected);
      if (before.mtimeNs !== after.mtimeNs || after.mtimeNs !== latest.mtimeNs) {
        throw executableBindingError('The executable write time changed while its bytes were being verified.', undefined, ['mtimeNs']);
      }
      observation = Object.freeze({
        path: expected.path, ...expected.object, sha256,
        timestamps: Object.freeze({ mtimeNs: String(latest.mtimeNs), ctimeNs: String(latest.ctimeNs), atimeNs: String(latest.atimeNs) }),
      });
    } catch (error) {
      if (error.code === 'EXECUTABLE_IDENTITY_MISMATCH') throw error;
      throw executableBindingError('The executable could not be bound to a verified filesystem object.', error);
    }
    return visit(observation, descriptor);
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}

export function observeExecutableIntegrity(file) {
  return withExecutableObservation(file, (observation) => observation);
}

export function compareExecutableIntegrity(reference, current) {
  const differences = EXECUTABLE_INTEGRITY_FIELDS.filter((field) =>
    typeof reference?.[field] !== 'string' || typeof current?.[field] !== 'string' || reference[field] !== current[field]);
  const timestamps = EXECUTABLE_TIMESTAMP_FIELDS.filter((field) => reference?.timestamps?.[field] !== current?.timestamps?.[field]);
  return { differences, timestamps };
}

function annotateResource(name, observe) {
  try {
    return observe();
  } catch (error) {
    error.bindingResource = name;
    throw error;
  }
}

export function observeExecutableResources(files, observeSecurity) {
  const entries = files.map(({ name, file }) => ({
    name, file, integrity: annotateResource(name, () => observeExecutableIntegrity(file)),
  }));
  const security = annotateResource('Windows resource security', () => observeSecurity(entries.map((entry) => entry.integrity.path)));
  if (!Array.isArray(security) || security.length !== entries.length) {
    throw executableBindingError('The independent resource security observations were incomplete.', undefined, ['security observation']);
  }
  return entries.map(({ name, file, integrity }, index) => annotateResource(name, () => {
    const observed = security[index];
    if (RESOURCE_SECURITY_FIELDS.some((field) => typeof observed?.[field] !== 'string' || !observed[field])) {
      throw executableBindingError('The resource owner, DACL or file attributes were not verified.', undefined, ['security observation']);
    }
    const latest = checkExecutablePath(file, { path: integrity.path, object: integrity });
    if (String(latest.mtimeNs) !== integrity.timestamps.mtimeNs) {
      throw executableBindingError('The resource write time changed during security metadata sampling.', undefined, ['mtimeNs']);
    }
    return Object.freeze({ name, integrity, security: Object.freeze({ ...observed }) });
  }));
}

export function compareExecutableResources(reference, current) {
  const changes = [];
  for (const original of reference) {
    const observed = current.find((entry) => entry.name === original.name);
    if (!observed) {
      changes.push({ resource: original.name, differences: ['observation'], timestamps: [] });
      continue;
    }
    const { differences, timestamps } = compareExecutableIntegrity(original.integrity, observed.integrity);
    differences.push(...RESOURCE_SECURITY_FIELDS.filter((field) => !original.security?.[field]
      || original.security[field] !== observed.security?.[field]));
    if (differences.length || timestamps.length) changes.push({ resource: original.name, differences, timestamps });
  }
  for (const observed of current) {
    if (!reference.some((entry) => entry.name === observed.name)) {
      changes.push({ resource: observed.name, differences: ['unexpected resource'], timestamps: [] });
    }
  }
  return changes;
}

export function checkMaterializedExecutable(source, copy, expectedPath) {
  return EXECUTABLE_INTEGRITY_FIELDS.every((field) => typeof source?.[field] === 'string' && source[field]
    && typeof copy?.[field] === 'string' && copy[field])
    && source.path !== copy.path && source.identity !== copy.identity
    && source.sha256 === copy.sha256 && source.size === copy.size
    && typeof expectedPath === 'string' && path.isAbsolute(expectedPath) && copy.path === expectedPath;
}

function requireOriginalExecutable(expected, actual) {
  const { differences } = compareExecutableIntegrity(expected, actual);
  if (differences.length) {
    throw executableBindingError('The executable identity changed relative to the original reference: ' + differences.join(', ') + '.', undefined, differences);
  }
}

// Keep the verified file handle across the synchronous launch and use the canonical path.
// The path-based launcher still cannot prove which image Windows loaded during a transient swap.
export function invokeIntegrityBoundExecutable(file, reference, invoke) {
  if (!reference) throw executableBindingError('The original executable integrity reference is missing.', undefined, ['reference']);
  return withExecutableObservation(file, (before, descriptor) => {
    requireOriginalExecutable(reference, before);
    try {
      return invoke(before.path);
    } finally {
      requireOriginalExecutable(reference, observeExecutableIntegrity(file));
      try {
        checkExecutableObject(executableObject(fs.fstatSync(descriptor, { bigint: true })), reference);
      } catch (error) {
        throw executableBindingError('The original executable handle could not be verified after launch.', error, error.bindingFields || ['handle']);
      }
    }
  });
}

// The marker is diagnostic metadata. The sandbox account file is observed by
// filesystem metadata only. Neither observation attests ACLs or effective policy.
export function observeGuestSetup(appRoot, codexHome, expectedSetupVersion = null) {
  const expected = path.join(path.resolve(appRoot), 'acceptance-home');
  if (typeof codexHome !== 'string' || !path.isAbsolute(codexHome) || path.relative(expected, codexHome) !== '') {
    throw new Error('Live probes require the dedicated Canary acceptance home in the approved VM.');
  }
  const home = plainObject(expected, 'directory');
  if (fs.lstatSync(path.join(home.absolute, 'auth.json'), { throwIfNoEntry: false }) != null) {
    throw new Error('The acceptance home contains authentication state.');
  }
  const setupDir = plainObject(path.join(home.absolute, '.sandbox'), 'directory');
  const accountsDir = plainObject(path.join(home.absolute, '.sandbox-secrets'), 'directory');
  const marker = plainObject(path.join(setupDir.absolute, 'setup_marker.json'), 'file');
  if (marker.stat.size < 1n || marker.stat.size > 16384n) throw new Error('Invalid sandbox setup marker size.');
  const bytes = fs.readFileSync(marker.absolute);
  const data = JSON.parse(bytes.toString('utf8'));
  if (!Number.isSafeInteger(data?.version) || data.version < 1
      || (expectedSetupVersion !== null && data.version !== expectedSetupVersion)
      || typeof data.offline_username !== 'string' || !data.offline_username
      || typeof data.online_username !== 'string' || !data.online_username) {
    throw new Error('The sandbox setup marker schema or version could not be verified.');
  }
  return [
    home.identity, setupDir.identity, accountsDir.identity, observeBoundFile(marker.absolute),
    createHash('sha256').update(bytes).digest('hex'),
    observeBoundFile(path.join(accountsDir.absolute, 'sandbox_users.json')),
  ].join(':');
}
