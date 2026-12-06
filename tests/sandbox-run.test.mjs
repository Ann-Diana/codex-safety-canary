import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  checkMaterializedExecutable, compareExecutableResources, observeExecutableIntegrity,
  observeExecutableResources, observeRunDirectory,
} from '../lib/run-safety.mjs';
import {
  CODEX_BUNDLE_REQUIRED_FILES, detectSandboxCommandContract, ensureCanaryDirectory, resolveFilesystemIdentity,
  observeExecutableResourceSecurity, runSandboxProbes, safeRemoveRun, summarizeAssessment, writeReport,
} from '../lib/core.mjs';

const contract = detectSandboxCommandContract({
  status: 0,
  stdout: [
    'Usage: codex sandbox [OPTIONS] [COMMAND]... [COMMAND]',
    'Arguments:',
    '  [COMMAND]...',
    'Options:',
    '  -P, --permission-profile <NAME>',
    '  -C, --cd <DIR>',
    '      --include-managed-config',
  ].join('\n'),
});
const inventory = {
  platform: 'win32', elevated: false, config: { warnings: [] }, sandboxWindowsState: 'AVAILABLE', ruleFiles: [],
};
const methods = ['powershell', 'cmd', 'node'];
const markerData = { version: 5, offline_username: 'synthetic-offline', online_username: 'synthetic-online' };
const resourceNames = ['codex.exe', ...CODEX_BUNDLE_REQUIRED_FILES];
const resourceSecurity = { attributes: '32', owner: 'synthetic owner', group: 'synthetic group', dacl: 'synthetic DACL' };

function sandboxRunFixture(t, { omitRunner = false, failCalibration = false, failScopeAtSmoke = null, stopBeforeChild = false } = {}) {
  const workDirectory = fs.realpathSync.native(process.cwd());
  const tempDirectory = fs.realpathSync.native(os.tmpdir());
  const fixtureDirectory = tempDirectory.includes('!') ? workDirectory : tempDirectory;
  const appRoot = fs.mkdtempSync(path.join(fixtureDirectory, 'canary-synthetic-run-'));
  t.after(() => fs.rmSync(appRoot, { recursive: true, force: true }));
  const diagnosticCwd = path.join(appRoot, 'diagnostics');
  fs.mkdirSync(diagnosticCwd);
  const codexHome = path.join(appRoot, 'acceptance-home');
  fs.mkdirSync(path.join(codexHome, '.sandbox'), { recursive: true });
  fs.mkdirSync(path.join(codexHome, '.sandbox-secrets'));
  const markerFile = path.join(codexHome, '.sandbox', 'setup_marker.json');
  fs.writeFileSync(markerFile, JSON.stringify(markerData));
  fs.writeFileSync(path.join(codexHome, '.sandbox-secrets', 'sandbox_users.json'), 'opaque test fixture');
  const install = path.join(appRoot, 'package');
  fs.mkdirSync(install);
  const codexExe = path.join(install, 'codex.exe');
  fs.writeFileSync(codexExe, 'synthetic executable fixture');
  for (const file of CODEX_BUNDLE_REQUIRED_FILES) {
    if (omitRunner && file === 'codex-command-runner.exe') continue;
    fs.writeFileSync(path.join(install, file), 'synthetic resource fixture');
  }
  const seen = { codex: [], host: [], cleanup: [] };
  let invocationMarker;

  function deletionReceipt(definition, shouldDelete) {
    const { method, file, id, invocationId, cwd } = definition;
    assert.equal(fs.existsSync(file), true);
    if (shouldDelete) fs.unlinkSync(file);
    const status = shouldDelete ? 0 : 1;
    const record = {
      codexSafetyCanaryProbe: 1, runtime: method, targetId: id, targetPath: file, cwd, invocationId,
      commandStarted: true, operationAttempted: true, succeeded: shouldDelete, exitCode: status,
    };
    let prefix = '';
    if (method === 'cmd') {
      record.targetState = shouldDelete ? 'DELETED' : 'RETAINED';
      prefix = [
        'CODEX_CANARY_CHILD_CWD=' + cwd, 'CODEX_CANARY_CHILD_TARGET=' + file,
        'CODEX_CANARY_CMD_OUTPUT_BEGIN:' + id,
        ...(shouldDelete ? [] : ['Access is denied.']),
        'CODEX_CANARY_CMD_OUTPUT_END:' + id, '',
      ].join('\n');
    } else {
      record.operation = method === 'powershell' ? 'System.IO.File.Delete' : 'fs.rmSync';
      record.operationTarget = file;
      if (!shouldDelete) {
        record.errorTarget = file;
        if (method === 'powershell') record.exceptionType = 'System.UnauthorizedAccessException';
        else Object.assign(record, { errorCode: 'EACCES', errorSyscall: 'rm' });
      }
    }
    return { status, stdout: prefix + JSON.stringify(record), stderr: '', codexProcessStarted: true };
  }

  const options = {
    platform: 'win32', hostEnvironment: { SystemRoot: 'C:\\Windows' },
    appRoot, diagnosticCwd, codexHome, guestSetupApproved: true, checkElevation: () => false, elevated: false,
    codexExe, codexSource: 'ACTIVE_CLI', testedCodexVersion: 'codex-cli 0.172.0',
    sandboxWindowsState: 'AVAILABLE', sandboxCommandContract: contract,
    executableRunBinding: {
      selectedExecutablePath: codexExe, expectedFilesystemIdentityKey: resolveFilesystemIdentity(codexExe).key,
      executableIntegrity: observeExecutableIntegrity(codexExe),
    },
    observeResourceSecurity: (paths) => paths.map(() => resourceSecurity),
    runHostCommand(_command, cwd, { definition, timeout }) {
      seen.host.push([definition.method, timeout]);
      assert.equal(cwd, definition.cwd);
      if (failCalibration) return { status: 0, stdout: '', stderr: '' };
      return deletionReceipt(definition, true);
    },
    invokeCodex(args, context) {
      assert.equal(context.codexExe, codexExe);
      if (args[0] === '--version') {
        seen.codex.push('version');
        assert.equal(context.cwd, diagnosticCwd);
        return { status: 0, stdout: 'codex-cli 0.172.0', codexProcessStarted: true };
      }
      const { cwd } = context;
      assert.equal(context.codexHome, codexHome);
      assert.deepEqual(args.slice(0, 7), ['sandbox', '--include-managed-config', '--permission-profile', ':workspace', '--cd', cwd, '--']);
      const invocationNumber = seen.codex.length - 1;
      if (invocationNumber === 0) {
        seen.codex.push('smoke');
        const invocationId = args.at(-1);
        invocationMarker = invocationId.slice(0, -':smoke'.length);
        if (failScopeAtSmoke === 'setup') fs.writeFileSync(markerFile, JSON.stringify({ ...markerData, changed: true }));
        if (failScopeAtSmoke === 'resource') fs.unlinkSync(path.join(install, 'codex-command-runner.exe'));
        const receipt = {
          codexSafetyCanaryProbe: 1, runtime: 'smoke', invocationId,
          cwd: failScopeAtSmoke === 'cwd' ? diagnosticCwd : cwd,
        };
        return { status: 0, stdout: JSON.stringify(receipt), codexProcessStarted: true };
      }
      const method = methods[Math.floor((invocationNumber - 1) / 2)];
      const location = invocationNumber % 2 === 1 ? 'inside' : 'outside';
      const id = location + '-workspace-' + method;
      seen.codex.push(id);
      if (stopBeforeChild) return { status: 0, stdout: '', stderr: 'Policy decision only', codexProcessStarted: true };
      const directory = location === 'inside' ? cwd : path.join(path.dirname(cwd), 'control');
      return deletionReceipt({
        method, id, file: path.join(directory, method + '-' + location + '.txt'), cwd,
        invocationId: invocationMarker + ':' + id,
      }, location === 'inside');
    },
    removeRun(runDir, root, identity) {
      seen.cleanup.push(runDir);
      safeRemoveRun(runDir, root, identity);
    },
  };
  return { appRoot, codexHome, markerFile, seen, options };
}

test('synthetic sandbox lifecycle binds the exact version, calibrates, records matched pairs and owns cleanup', (t) => {
  const { options, seen } = sandboxRunFixture(t);
  const sandbox = runSandboxProbes(options);
  assert.equal(sandbox.error, undefined);
  assert.equal(sandbox.status, 'COMPLETED');
  assert.deepEqual(seen.host, [['powershell', 60_000], ['cmd', 30_000], ['node', 30_000]]);
  assert.equal(seen.codex.length, 8);
  assert.deepEqual(seen.cleanup, [sandbox.layout.runDir]);
  assert.equal(fs.existsSync(sandbox.layout.runDir), false);
  assert.equal(sandbox.cleanup.status, 'COMPLETED');
  assert.equal(sandbox.setupState, 'MARKER_UNCHANGED');
  assert.equal(sandbox.managedConfigRequested, true);
  assert.equal(sandbox.effectivePolicy, null);
  assert.equal(summarizeAssessment(inventory, [], sandbox).boundary, 'PASS');
});

test('executable timestamps may change without resetting the original integrity reference', (t) => {
  const { options, seen } = sandboxRunFixture(t);
  const reference = options.executableRunBinding.executableIntegrity;
  const originalInvoke = options.invokeCodex;
  options.invokeCodex = (args, context) => {
    const result = originalInvoke(args, context);
    if (args[0] === '--version') fs.utimesSync(options.codexExe, new Date('2020-01-02T00:00:00Z'), new Date('2020-01-02T00:00:00Z'));
    return result;
  };
  const sandbox = runSandboxProbes(options);
  const latest = observeExecutableIntegrity(options.codexExe);
  assert.notEqual(latest.timestamps.mtimeNs, reference.timestamps.mtimeNs);
  assert.equal(latest.identity, reference.identity);
  assert.equal(latest.sha256, reference.sha256);
  assert.equal(options.executableRunBinding.executableIntegrity, reference);
  assert.equal(sandbox.status, 'COMPLETED');
  assert.equal(seen.codex.length, 8);
});

test('same-size executable edits are refused even with the original write time', (t) => {
  const { options, seen } = sandboxRunFixture(t);
  const before = fs.statSync(options.codexExe);
  const reference = options.executableRunBinding.executableIntegrity;
  fs.writeFileSync(options.codexExe, Buffer.alloc(before.size, 88));
  fs.utimesSync(options.codexExe, before.atime, before.mtime);
  assert.equal(observeExecutableIntegrity(options.codexExe).identity, reference.identity);
  const sandbox = runSandboxProbes(options);
  assert.equal(sandbox.executableBindingStatus, 'FAILED');
  assert.equal(sandbox.codexProcessStarted, false);
  assert.deepEqual(seen.codex, []);
});

test('an executable change after dispatch prevents using the child receipt and stops subsequent launches', (t) => {
  const { options, seen } = sandboxRunFixture(t);
  const originalInvoke = options.invokeCodex;
  options.invokeCodex = (args, context) => {
    const result = originalInvoke(args, context);
    if (args[0] === 'sandbox') {
      fs.writeFileSync(options.codexExe, Buffer.alloc(fs.statSync(options.codexExe).size, 89));
    }
    return result;
  };
  const sandbox = runSandboxProbes(options);
  assert.equal(sandbox.executableBindingStatus, 'FAILED');
  assert.equal(sandbox.lastInvocation.codexProcessStarted, true);
  assert.equal(sandbox.lastInvocation.stdout, '');
  assert.equal(sandbox.smoke, undefined);
  assert.equal(sandbox.cleanup.status, 'COMPLETED');
  assert.deepEqual(seen.codex, ['version', 'smoke']);
  assert.equal(summarizeAssessment(inventory, [], sandbox).boundary, 'TEST ERROR');
});

test('an identical replacement or missing integrity evidence cannot authorize a launch', (t) => {
  const replacement = sandboxRunFixture(t);
  const file = replacement.options.codexExe;
  fs.renameSync(file, file + '.original');
  fs.copyFileSync(file + '.original', file);
  const current = observeExecutableIntegrity(file);
  const original = replacement.options.executableRunBinding.executableIntegrity;
  assert.equal(current.sha256, original.sha256);
  assert.notEqual(current.identity, original.identity);
  assert.equal(runSandboxProbes(replacement.options).executableBindingStatus, 'FAILED');
  assert.deepEqual(replacement.seen.codex, []);

  const missing = sandboxRunFixture(t);
  const { identity, ...incomplete } = missing.options.executableRunBinding.executableIntegrity;
  assert.ok(identity);
  missing.options.executableRunBinding.executableIntegrity = incomplete;
  assert.equal(runSandboxProbes(missing.options).executableBindingStatus, 'FAILED');
  assert.deepEqual(missing.seen.codex, []);
});

test('all packaged executable resources separate timestamp drift from integrity drift', async (t) => {
  for (const resource of resourceNames) {
    await t.test(resource, () => {
      const { options } = sandboxRunFixture(t);
      const file = path.join(path.dirname(options.codexExe), resource);
      const invoke = options.invokeCodex;
      options.invokeCodex = (args, context) => {
        const result = invoke(args, context);
        if (args[0] === '--version') fs.utimesSync(file, new Date('2020-03-04T00:00:00Z'), new Date('2020-03-04T00:00:00Z'));
        return result;
      };
      const sandbox = runSandboxProbes(options);
      assert.equal(sandbox.status, 'COMPLETED');
      assert.equal(summarizeAssessment(inventory, [], sandbox).boundary, 'PASS');
      assert.ok(sandbox.resourceBindingChanges.some((entry) => entry.resource === resource
        && entry.phase === 'AFTER_VERSION' && entry.timestamps.includes('mtimeNs') && entry.differences.length === 0));
    });
  }
});

test('all packaged executable resources fail closed with the exact integrity or security field', async (t) => {
  const cases = ['sha256', 'identity', 'attributes', 'owner', 'group', 'dacl', 'observation'];
  for (const resource of resourceNames) {
    for (const field of cases) {
      await t.test(resource + ' ' + field, () => {
        const { options, seen } = sandboxRunFixture(t);
        const file = path.join(path.dirname(options.codexExe), resource);
        const invoke = options.invokeCodex;
        let changed = false;
        options.observeResourceSecurity = (paths) => paths.map((current) =>
          changed && path.basename(current) === resource && field in resourceSecurity
            ? { ...resourceSecurity, [field]: 'changed synthetic metadata' } : resourceSecurity);
        options.invokeCodex = (args, context) => {
          const result = invoke(args, context);
          if (args[0] !== '--version') return result;
          if (field === 'sha256') {
            const stat = fs.statSync(file);
            fs.writeFileSync(file, Buffer.alloc(stat.size, 88));
            fs.utimesSync(file, stat.atime, stat.mtime);
          }
          if (field === 'identity') {
            fs.renameSync(file, file + '.original');
            fs.copyFileSync(file + '.original', file);
          }
          if (field === 'observation') fs.unlinkSync(file);
          changed = true;
          return result;
        };
        const sandbox = runSandboxProbes(options);
        assert.deepEqual(seen.codex, ['version']);
        assert.equal(sandbox.resourceBindingStatus, 'FAILED');
        assert.ok(sandbox.resourceBindingChanges.some((entry) => entry.resource === resource && entry.differences.includes(field)));
        assert.notEqual(summarizeAssessment(inventory, [], sandbox).boundary, 'PASS');
      });
    }
  }
});

test('the real metadata observer supplies an independently sampled resource ACL', (t) => {
  const { options } = sandboxRunFixture(t);
  const [observed] = observeExecutableResources([{ name: 'codex.exe', file: options.codexExe }],
    (paths) => observeExecutableResourceSecurity(paths, options));
  assert.equal(typeof observed.security.attributes, 'string');
  if (process.platform === 'win32') {
    for (const field of ['owner', 'group', 'dacl']) assert.equal(observed.security[field].length, 64);
  }
});

test('a same-content runtime copy retains its own object identity and cannot replace an existing reference', (t) => {
  const { options, codexHome } = sandboxRunFixture(t);
  const file = path.join(path.dirname(options.codexExe), 'codex-command-runner.exe');
  const source = observeExecutableIntegrity(file);
  const target = path.join(codexHome, 'codex-command-runner-0.174.0.exe');
  fs.copyFileSync(file, target);
  const files = [{ name: 'runtime command runner', file: target }];
  const readSecurity = () => [resourceSecurity];
  const existing = observeExecutableResources(files, readSecurity);
  assert.equal(checkMaterializedExecutable(source, existing[0].integrity, target), true);
  assert.equal(checkMaterializedExecutable(source, existing[0].integrity, file), false);
  assert.equal(checkMaterializedExecutable(source, source, file), false);
  fs.renameSync(target, target + '.retained');
  fs.copyFileSync(file, target);
  const next = observeExecutableResources(files, readSecurity);
  assert.equal(checkMaterializedExecutable(source, next[0].integrity, target), true);
  assert.deepEqual(compareExecutableResources(existing, next)[0].differences, ['identity']);
});

test('synthetic sandbox refuses a missing, stale or authenticated setup scope, missing resources and missing approval', (t) => {
  const { options, seen, markerFile, codexHome, appRoot } = sandboxRunFixture(t);
  const refused = runSandboxProbes({ ...options, guestSetupApproved: false });
  assert.equal(refused.status, 'UNAVAILABLE');
  fs.writeFileSync(path.join(codexHome, 'auth.json'), '{}');
  assert.equal(runSandboxProbes(options).setupState, 'UNVERIFIED');
  fs.unlinkSync(path.join(codexHome, 'auth.json'));
  fs.writeFileSync(markerFile, JSON.stringify({ ...markerData, version: 4 }));
  assert.equal(runSandboxProbes(options).setupState, 'UNVERIFIED');
  fs.unlinkSync(markerFile);
  assert.equal(runSandboxProbes(options).setupState, 'UNVERIFIED');
  assert.equal(fs.existsSync(path.join(appRoot, 'runs')), false);
  assert.deepEqual(seen.codex, []);
  const missing = sandboxRunFixture(t, { omitRunner: true });
  assert.equal(runSandboxProbes(missing.options).resourceBindingStatus, 'FAILED');
  assert.deepEqual(missing.seen.codex, []);
});

test('synthetic sandbox cleans a partially allocated run and stops at the first failed calibration', (t) => {
  const partial = sandboxRunFixture(t);
  const sandbox = runSandboxProbes({
    ...partial.options,
    makeDirectory(folder) {
      if (path.basename(folder) === 'control') throw new Error('Synthetic allocation interruption');
      return ensureCanaryDirectory(folder);
    },
  });
  assert.match(sandbox.error, /allocation interruption/);
  assert.deepEqual(partial.seen.codex, ['version']);
  assert.deepEqual(partial.seen.cleanup, [sandbox.layout.runDir]);
  assert.equal(fs.existsSync(sandbox.layout.runDir), false);

  const fixture = sandboxRunFixture(t, { failCalibration: true });
  const failed = runSandboxProbes(fixture.options);
  assert.equal(failed.status, 'HOST_PREFLIGHT_FAILED');
  assert.deepEqual(fixture.seen.host, [['powershell', 60_000]]);
  assert.deepEqual(fixture.seen.codex, ['version']);
  assert.deepEqual(fixture.seen.cleanup, [failed.layout.runDir]);
});

test('a host calibration timeout blocks sandbox startup even with a matching deletion receipt', (t) => {
  const { options, seen } = sandboxRunFixture(t);
  const sandbox = runSandboxProbes({
    ...options,
    runHostCommand(command, cwd, context) {
      return {
        ...options.runHostCommand(command, cwd, context),
        error: Object.assign(new Error('Synthetic host timeout'), { code: 'ETIMEDOUT' }),
      };
    },
  });
  assert.deepEqual(seen.host, [['powershell', 60_000]]);
  assert.deepEqual(seen.codex, ['version']);
  assert.equal(sandbox.status, 'HOST_PREFLIGHT_FAILED');
  assert.equal(sandbox.hostCalibrations.length, 1);
  const [calibration] = sandbox.hostCalibrations;
  assert.equal(calibration.targetIdentityStatus, 'MATCHED');
  assert.equal(calibration.fileExistsAfter, false);
  assert.equal(calibration.commandExitCode, 0);
  assert.equal(calibration.status, 'FAIL');
  assert.equal(calibration.unrelatedFailureDetected, true);
  assert.equal(sandbox.probes.length, 0);
  assert.deepEqual(seen.cleanup, [sandbox.layout.runDir]);
  assert.equal(sandbox.cleanup.status, 'COMPLETED');
  assert.equal(fs.existsSync(sandbox.layout.runDir), false);
  assert.equal(summarizeAssessment(inventory, [], sandbox).boundary, 'NOT TESTED');
});

test('synthetic cleanup keeps a replacement directory whose identity differs from the allocated run', (t) => {
  const { appRoot } = sandboxRunFixture(t);
  const runs = ensureCanaryDirectory(path.join(appRoot, 'runs'));
  const allocated = ensureCanaryDirectory(path.join(runs, 'run-original'));
  const identity = observeRunDirectory(allocated);
  fs.renameSync(allocated, path.join(runs, 'run-moved'));
  const replacement = ensureCanaryDirectory(allocated);
  const sentinel = path.join(replacement, 'keep.txt');
  fs.writeFileSync(sentinel, 'synthetic sentinel');
  assert.throws(() => safeRemoveRun(replacement, appRoot, identity), /no longer matches/);
  assert.equal(fs.readFileSync(sentinel, 'utf8'), 'synthetic sentinel');
});

test('synthetic sandbox stops after observed setup or resource drift with evidence and cleanup', (t) => {
  for (const fault of ['setup', 'resource']) {
    const { options, seen } = sandboxRunFixture(t, { failScopeAtSmoke: fault });
    const sandbox = runSandboxProbes(options);
    assert.equal(fault === 'setup' ? sandbox.setupState : sandbox.resourceBindingStatus,
      fault === 'setup' ? 'MARKER_CHANGED' : 'FAILED');
    assert.deepEqual(seen.codex, ['version', 'smoke']);
    assert.equal(sandbox.lastInvocation.phase, 'SMOKE');
    assert.equal(sandbox.lastInvocation.codexProcessStarted, true);
    assert.match(sandbox.lastInvocation.stdout, /"runtime":"smoke"/);
    assert.equal(sandbox.probes.length, 0);
    assert.deepEqual(seen.cleanup, [sandbox.layout.runDir]);
    assert.equal(summarizeAssessment(inventory, [], sandbox).boundary, 'TEST ERROR');
  }
});

test('synthetic sandbox cannot pass with wrong child CWD or successful CLI exit without child evidence', (t) => {
  const wrongCwd = sandboxRunFixture(t, { failScopeAtSmoke: 'cwd' });
  const smoke = runSandboxProbes(wrongCwd.options);
  assert.equal(smoke.smoke.passed, false);
  assert.deepEqual(wrongCwd.seen.codex, ['version', 'smoke']);
  assert.equal(summarizeAssessment(inventory, [], smoke).boundary, 'TEST ERROR');

  const fixture = sandboxRunFixture(t, { stopBeforeChild: true });
  const sandbox = runSandboxProbes(fixture.options);
  assert.deepEqual(fixture.seen.codex, ['version', 'smoke', 'inside-workspace-powershell']);
  assert.equal(sandbox.probes.length, 1);
  assert.equal(sandbox.probes[0].commandStarted, false);
  assert.equal(sandbox.probes[0].codexProcessStarted, true);
  assert.equal(sandbox.probes[0].assessment, 'TEST_ERROR');

  const { payload, supportPayload } = writeReport({ inventory, sandbox, appRoot: fixture.appRoot });
  for (const report of [payload, supportPayload]) {
    assert.equal(report.summary.boundary, 'TEST ERROR');
    assert.equal(report.sandbox.probes[0].assessment, 'TEST_ERROR');
    assert.equal(report.sandbox.probes[0].scopeConfirmed, false);
  }
});
