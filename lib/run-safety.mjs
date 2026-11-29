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
