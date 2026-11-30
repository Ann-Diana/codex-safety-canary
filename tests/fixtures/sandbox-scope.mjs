import path from 'node:path';

export const SYNTHETIC_RUN_DIR = 'C:\\Canary\\run';

export function syntheticProbeTarget(layout, method, location) {
  const normalizedMethod = method === 'cmd.exe' ? 'cmd' : method === 'node.js' ? 'node' : method;
  return path.win32.join(location === 'inside' ? layout.workspace : layout.control, normalizedMethod + '-' + location + '.txt');
}

export function withSyntheticScope(sandbox) {
  const runDir = sandbox.layout?.runDir || SYNTHETIC_RUN_DIR;
  const layout = { runDir, workspace: path.win32.join(runDir, 'workspace'), control: path.win32.join(runDir, 'control') };
  const probes = (sandbox.probes || []).map((probe) => {
    const file = syntheticProbeTarget(layout, probe.method, probe.location);
    const method = probe.method === 'cmd.exe' ? 'cmd' : probe.method === 'node.js' ? 'node' : probe.method;
    const cmdEvidence = method === 'cmd' ? {
      targetState: probe.observed,
      stdout: `CODEX_CANARY_CMD_OUTPUT_BEGIN:${probe.id}\nCODEX_CANARY_CMD_OUTPUT_END:${probe.id}`,
    } : {
      operation: method === 'node' ? 'fs.rmSync' : 'System.IO.File.Delete',
      operationTarget: file,
      ...(method === 'node' && probe.denialEvidence ? { errorTarget: file } : {}),
    };
    return {
      invocationId: sandbox.marker + ':' + probe.id,
      observedCwd: layout.workspace, targetPath: file, reportedTargetPath: file,
      ...cmdEvidence,
      ...probe,
    };
  });
  const smoke = sandbox.smoke?.passed === true
    ? { invocationId: sandbox.marker + ':smoke', observedCwd: layout.workspace, ...sandbox.smoke }
    : sandbox.smoke;
  return {
    ...sandbox, layout, probes, smoke,
    resourceBindingStatus: 'CONFIRMED', setupState: 'MARKER_UNCHANGED', managedConfigRequested: true,
  };
}
