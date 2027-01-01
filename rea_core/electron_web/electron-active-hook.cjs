'use strict';

// Loaded by Node's -r option before the application's entry point. Retain only
// event names, identifiers, paths explicitly exposed by Electron, and value
// shapes; IPC payload values are never copied into the capture.
const crypto = require('node:crypto');
const ipcKinds = new Set([
  'main-handler-invocation', 'main-event-invocation',
  'utility-process-fork', 'utility-process-message',
  'ipc-main-to-renderer', 'ipc-utility-to-main',
  'ipc-renderer-send', 'ipc-renderer-invoke', 'ipc-renderer-post-message',
]);
const events = [];
const retentionBudgetBytes = 16 * 1024 * 1024;
let estimatedRetainedBytes = 0;
let serializedBytes = 0;
let observed = 0;
let observedIpc = 0;
let observedRuntime = 0;
let dropped = 0;
let droppedIpc = 0;
let droppedRuntime = 0;
let sequence = 0;
let singleInstanceLockRefused = false;
let announceSingleInstanceLockRefusal = () => undefined;
globalThis.__reaElectronSingleInstanceLockRefusal = new Promise(resolve => {
  announceSingleInstanceLockRefusal = () => resolve(true);
});
const singleInstanceLockRefusal = new Error("Another instance holds this application's single-instance lock");
let singleInstanceRefusalHandlerInstalled = false;
const droppedFamilies = new Map();
const droppedRoles = new Map();
const processType = typeof process.type === 'string' && process.type ? process.type : 'main';
const shape = value => {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  switch (typeof value) {
    case 'string': return 'string';
    case 'number': return 'number';
    case 'boolean': return 'boolean';
    case 'undefined': return 'undefined';
    case 'function': return 'function';
    case 'object': return 'object';
    default: return 'unknown';
  }
};
const eventFamily = (kind, role) => {
  if (kind === 'preload' && (role === 'main' || role === 'browser')) return 'preload-configuration';
  if (kind.startsWith('ipc-renderer')) return role === 'renderer' ? 'renderer-ipc' : 'ipc';
  return ipcKinds.has(kind) ? 'ipc' : kind;
};
const identity = (value, prefix) => {
  if (value === null || value === undefined) return null;
  if (typeof value.id === 'string' || typeof value.id === 'number') return `${prefix}:${String(value.id)}`;
  if (typeof value.pid === 'number') return `${prefix}:pid:${value.pid}`;
  return null;
};
const noteDrop = (kind, role, ipc) => {
  dropped++;
  if (ipc) droppedIpc++; else droppedRuntime++;
  const family = eventFamily(kind, role);
  droppedFamilies.set(family, (droppedFamilies.get(family) || 0) + 1);
  if (typeof role === 'string') droppedRoles.set(role, (droppedRoles.get(role) || 0) + 1);
};
const record = (kind, event, phase, details = {}) => {
  const ipc = ipcKinds.has(kind);
  observed++;
  if (ipc) observedIpc++; else observedRuntime++;
  const role = details.process_type || processType;
  const row = {
    sequence: ++sequence,
    correlation_id: `capture:${process.pid}:${sequence}`,
    kind,
    event: typeof event === 'string' ? event : null,
    phase,
    channel: typeof details.channel === 'string' ? details.channel : null,
    direction: details.direction || null,
    sender: details.sender || null,
    receiver: details.receiver || null,
    frame: details.frame || null,
    target: details.target || null,
    argument_shapes: Array.isArray(details.argument_shapes) ? details.argument_shapes.map(shape) : [],
    result_shape: details.result_shape || null,
    process_type: role,
    source: 'electron-active-hook',
    capture_method: details.capture_method || 'api-wrapper',
    artifact_path: details.artifact_path || null,
    artifact_sha256: details.artifact_sha256 || null,
    error: details.error === true,
  };
  const bytes = Buffer.byteLength(JSON.stringify(row), 'utf8');
  if (events.length >= 10000 || serializedBytes + estimatedRetainedBytes + bytes > retentionBudgetBytes) {
    noteDrop(kind, role, ipc);
    return null;
  }
  events.push(row);
  serializedBytes += bytes;
  estimatedRetainedBytes += bytes + 160;
  return row;
};
const runtime = (kind, event, phase, args = [], details = {}) =>
  record(kind, event, phase, { ...details, argument_shapes: args });
const ipc = (kind, channel, args = [], details = {}) =>
  record(kind, null, details.phase || 'observed', { ...details, channel: typeof channel === 'string' ? channel : null, argument_shapes: args });
const setHookError = (target, error) => {
  globalThis.__reaElectronActiveHookError = true;
  runtime('error', error && typeof error.message === 'string' ? error.message : 'active-hook-installation', 'failed', [], { target, error: true });
};
globalThis.__reaElectronActiveHookError = false;
globalThis.__reaElectronActiveSnapshot = () => ({
  events: events.map(row => ({ ...row, argument_shapes: row.argument_shapes.slice() })),
  retention_budget_bytes: retentionBudgetBytes,
  estimated_retained_bytes: estimatedRetainedBytes,
  event_serialized_byte_upper_bound: serializedBytes,
  retained: events.length,
  dropped,
  dropped_ipc: droppedIpc,
  dropped_runtime: droppedRuntime,
  dropped_event_families: Array.from(droppedFamilies, ([family, count]) => ({ family, count })),
  dropped_event_roles: Array.from(droppedRoles, ([role, count]) => ({ role, count })),
  observed,
  observed_ipc: observedIpc,
  observed_runtime: observedRuntime,
  hook_error: globalThis.__reaElectronActiveHookError === true,
  single_instance_lock_refused: singleInstanceLockRefused,
});

const patch = (object, method, factory, boundary) => {
  try {
    if (!object || typeof object[method] !== 'function') return false;
    const original = object[method];
    const wrapped = factory(original);
    Object.defineProperty(wrapped, '__reaElectronActiveHook', { value: true });
    object[method] = wrapped;
    if (object[method] !== wrapped) throw new Error('method replacement was rejected');
    return true;
  } catch (error) {
    setHookError(boundary || method, error);
    return false;
  }
};
const patchEmitter = (emitter, observeEvent, boundary) => {
  try {
    if (!emitter || typeof emitter.emit !== 'function' || emitter.__reaElectronActiveEmitPatched === true) return;
    const original = emitter.emit;
    Object.defineProperty(emitter, '__reaElectronActiveEmitPatched', { value: true });
    emitter.emit = function observedEmitterEvent(event, ...args) {
      if (typeof event === 'string') observeEvent.call(this, event, args);
      return original.call(this, event, ...args);
    };
    if (emitter.emit === original) throw new Error('emitter replacement was rejected');
  } catch (error) { setHookError(boundary || 'emitter.emit', error); }
};
const safeExternalUrl = value => {
  if (typeof value !== 'string') return true;
  try {
    const parsed = new URL(value);
    return ['file:', 'data:', 'about:'].includes(parsed.protocol) ||
      (['http:', 'https:'].includes(parsed.protocol) && ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(parsed.hostname));
  } catch { return false; }
};
const restoreArgv = () => {
  const raw = process.env.REA_ELECTRON_CAPTURE_ARGV;
  if (raw === undefined) return;
  delete process.env.REA_ELECTRON_CAPTURE_ARGV;
  try {
    const plan = JSON.parse(raw);
    const prefixCount = Number(plan.prefix_count);
    const tailIndex = 1 + prefixCount;
    const tail = process.argv.slice(tailIndex);
    if (!Number.isSafeInteger(prefixCount) || prefixCount < 1 ||
        tail.length !== plan.tail_length || tail[0] !== '-r' || tail[1] !== __filename ||
        crypto.createHash('sha256').update(JSON.stringify(tail)).digest('hex') !== plan.tail_sha256) {
      throw new Error('Observed argv does not match the capture launch plan');
    }
    process.argv.splice(1, process.argv.length - 1, ...tail.slice(2));
    runtime('process-lifecycle', 'capture-argv-restored', 'completed');
  } catch (error) {
    setHookError('active-hook-arguments', error);
  }
};
restoreArgv();
runtime('process-lifecycle', 'active-hook-installed', 'completed');

try {
  const electron = require('electron');
  const app = electron.app;
  if (app) {
    patch(app, 'emit', original => function observedAppEvent(event, ...args) {
      const protocol = event === 'open-url' || event === 'second-instance';
      runtime(protocol ? 'protocol' : 'app-lifecycle', String(event), 'observed', args, { target: 'app', process_type: 'main', capture_method: 'event-emitter' });
      return original.call(this, event, ...args);
    }, 'app.emit');
    patch(app, 'requestSingleInstanceLock', original => function capturedLock(...args) {
      const held = original.apply(this, args);
      singleInstanceLockRefused = held === false;
      if (held === false) {
        runtime('app-lifecycle', 'requestSingleInstanceLock', 'blocked', args, { target: 'app', process_type: 'main', error: true });
        if (!singleInstanceRefusalHandlerInstalled) {
          singleInstanceRefusalHandlerInstalled = true;
          process.on('uncaughtException', () => undefined);
          announceSingleInstanceLockRefusal();
        }
        throw singleInstanceLockRefusal;
      }
      runtime('app-lifecycle', 'requestSingleInstanceLock', 'completed', args, { target: 'app', process_type: 'main' });
      return held;
    }, 'app.requestSingleInstanceLock');
    for (const method of ['relaunch', 'moveToApplicationsFolder', 'setAsDefaultProtocolClient', 'setLoginItemSettings']) {
      patch(app, method, () => function blockedApplicationEffect(...args) {
        runtime(method === 'relaunch' ? 'updater' : method === 'moveToApplicationsFolder' ? 'app-lifecycle' : 'protocol', method, 'blocked', args, { target: 'app', process_type: 'main', error: true });
        return method === 'moveToApplicationsFolder' || method === 'setAsDefaultProtocolClient' ? false : undefined;
      }, `app.${method}`);
    }
    const patchWindow = window => {
      if (!window || window.__reaActiveHookWindow) return;
      try { Object.defineProperty(window, '__reaActiveHookWindow', { value: true }); } catch (_) {}
      const windowId = identity(window, 'window');
      runtime('window-lifecycle', 'created', 'completed', [], { target: windowId, capture_method: 'event-emitter' });
      try {
        const preferences = window.webContents && window.webContents.getLastWebPreferences && window.webContents.getLastWebPreferences();
        const preload = preferences && typeof preferences.preload === 'string' ? preferences.preload : null;
        if (preload) record('preload', 'configured', 'completed', { target: windowId, process_type: 'main', artifact_path: preload });
      } catch (error) { setHookError('preload-metadata', error); }
      const contents = window.webContents;
      if (!contents) return;
      const contentsId = identity(contents, 'webContents');
      for (const method of ['send', 'postMessage']) {
        patch(contents, method, original => function observedMainToRenderer(channel, ...args) {
          const row = ipc('ipc-main-to-renderer', channel, args, { phase: 'attempted', direction: 'main-to-renderer', sender: 'main', receiver: contentsId, target: contentsId, process_type: 'main' });
          try { const result = original.call(this, channel, ...args); if (row) { row.phase = 'completed'; row.result_shape = shape(result); } return result; }
          catch (error) { if (row) { row.error = true; row.phase = 'failed'; } throw error; }
        }, `webContents.${method}`);
      }
      for (const method of ['loadURL', 'loadFile', 'loadDataURL']) {
        patch(contents, method, original => function observedNavigation(...args) {
          const allowed = method !== 'loadURL' || safeExternalUrl(args[0]);
          runtime('navigation', method, allowed ? 'attempted' : 'blocked', args, { target: contentsId, error: !allowed });
          if (!allowed) return Promise.reject(new Error('External navigation is blocked'));
          try {
            const result = original.apply(this, args);
            if (result && typeof result.then === 'function') return result.then(value => { runtime('navigation', method, 'completed', [], { target: contentsId }); return value; }, error => { runtime('navigation', method, 'failed', [], { target: contentsId, error: true }); throw error; });
            runtime('navigation', method, 'completed', [], { target: contentsId });
            return result;
          } catch (error) { runtime('navigation', method, 'failed', [], { target: contentsId, error: true }); throw error; }
        }, `webContents.${method}`);
      }
      patch(contents, 'setWindowOpenHandler', original => function blockedPopup(handler) {
        try { original.call(this, details => { try { if (typeof handler === 'function') handler(details); } catch (_) {} runtime('popup-attempt', 'window-open-handler', 'blocked', [details], { target: contentsId, error: true }); return { action: 'deny' }; }); }
        catch (error) { runtime('popup-attempt', 'window-open-handler-install', 'failed', [], { target: contentsId, error: true }); throw error; }
      }, 'webContents.setWindowOpenHandler');
      try { contents.setWindowOpenHandler(() => ({ action: 'deny' })); }
      catch (error) { setHookError('webContents.setWindowOpenHandler', error); }
      patch(contents, 'downloadURL', () => function blockedDownloadURL(...args) { runtime('download', 'webContents.downloadURL', 'blocked', args, { target: contentsId, error: true }); return undefined; }, 'webContents.downloadURL');
      for (const event of ['will-navigate', 'will-redirect']) {
        try { contents.on(event, (evt, url) => { const allowed = safeExternalUrl(url); runtime('navigation', event, allowed ? 'observed' : 'blocked', [url], { target: contentsId, sender: windowId, error: !allowed, capture_method: 'event-emitter' }); if (!allowed && evt && typeof evt.preventDefault === 'function') evt.preventDefault(); }); }
        catch (error) { setHookError(`webContents.${event}`, error); }
      }
      for (const event of ['did-start-loading', 'did-stop-loading', 'did-finish-load', 'did-fail-load', 'render-process-gone', 'crashed', 'unresponsive', 'responsive', 'did-create-window']) {
        try { contents.on(event, (...args) => { const kind = ['did-start-loading', 'did-stop-loading', 'did-finish-load', 'did-fail-load'].includes(event) ? 'navigation' : event === 'did-create-window' ? 'popup-attempt' : event === 'render-process-gone' || event === 'crashed' ? 'error' : 'web-contents-lifecycle'; runtime(kind, event, 'observed', args, { target: contentsId, sender: windowId, capture_method: 'event-emitter', error: kind === 'error' }); if (event === 'did-create-window' && args[0]) patchWindow(args[0]); }); }
        catch (error) { setHookError(`webContents.${event}`, error); }
      }
    };
    try { app.on('browser-window-created', (_event, window) => patchWindow(window)); }
    catch (error) { setHookError('app.browser-window-created', error); }

    const ipcMain = electron.ipcMain;
    if (ipcMain) {
      const listenerWrappers = new WeakMap();
      for (const method of ['on', 'addListener', 'once', 'prependListener', 'prependOnceListener']) {
        patch(ipcMain, method, original => function observedIpcRegistration(channel, listener, ...rest) {
          if (typeof listener !== 'function') return original.call(this, channel, listener, ...rest);
          let byChannel = listenerWrappers.get(listener);
          if (!byChannel) { byChannel = new Map(); listenerWrappers.set(listener, byChannel); }
          let wrapped = byChannel.get(channel);
          if (!wrapped) {
            wrapped = function observedIpcInvocation(event, ...args) {
              const row = ipc('main-event-invocation', channel, args, { phase: 'attempted', direction: 'renderer-to-main', sender: identity(event && event.sender, 'webContents'), receiver: 'main', target: 'main', frame: identity(event && event.senderFrame, 'frame'), process_type: 'main' });
              try { const result = listener.call(this, event, ...args); if (row) { row.phase = 'completed'; row.result_shape = shape(result); } return result; }
              catch (error) { if (row) { row.phase = 'failed'; row.error = true; } throw error; }
            };
            byChannel.set(channel, wrapped);
          }
          return original.call(this, channel, wrapped, ...rest);
        }, `ipcMain.${method}`);
      }
      for (const method of ['off', 'removeListener']) {
        patch(ipcMain, method, original => function removeObservedListener(channel, listener, ...rest) { const byChannel = typeof listener === 'function' ? listenerWrappers.get(listener) : null; return original.call(this, channel, byChannel && byChannel.get(channel) || listener, ...rest); }, `ipcMain.${method}`);
      }
      patch(ipcMain, 'handle', original => function observedIpcHandler(channel, handler) {
        if (typeof handler !== 'function') return original.call(this, channel, handler);
        return original.call(this, channel, async function observedInvocation(event, ...args) {
          const row = ipc('main-handler-invocation', channel, args, { phase: 'attempted', direction: 'renderer-to-main', sender: identity(event && event.sender, 'webContents'), receiver: 'main', target: 'main', frame: identity(event && event.senderFrame, 'frame'), process_type: 'main' });
          try { const result = await handler.call(this, event, ...args); if (row) { row.phase = 'completed'; row.result_shape = shape(result); } return result; }
          catch (error) { if (row) { row.phase = 'failed'; row.error = true; } throw error; }
        });
      }, 'ipcMain.handle');
    }

    const patchSession = session => {
      if (!session || session.__reaActiveHookSession) return;
      try { Object.defineProperty(session, '__reaActiveHookSession', { value: true }); } catch (_) {}
      const nativeOn = session.on;
      if (typeof nativeOn === 'function') {
        try { nativeOn.call(session, 'will-download', (event, item, contents) => { try { if (item && typeof item.cancel === 'function') item.cancel(); } catch (_) {} runtime('download', 'will-download', 'blocked', [item], { target: identity(contents, 'webContents'), error: true, capture_method: 'event-emitter' }); }); }
        catch (error) { setHookError('session.will-download', error); }
      }
      patch(session, 'on', original => function observedSessionListener(event, listener, ...rest) {
        if (event !== 'will-download' || typeof listener !== 'function') return original.call(this, event, listener, ...rest);
        return original.call(this, event, function observedDownloadListener(...args) { return listener.apply(this, args); }, ...rest);
      }, 'session.on');
      for (const [method, callbackResult] of [['setPermissionRequestHandler', 'callback'], ['setPermissionCheckHandler', false]]) {
        patch(session, method, original => function deniedPermissionHandler(...args) {
          runtime('permission', method, 'blocked', args, { target: identity(args[0], 'webContents'), error: true });
          const handler = callbackResult === 'callback' ? (_contents, permission, callback) => { runtime('permission', 'permission-request', 'blocked', [permission], { error: true }); if (typeof callback === 'function') callback(false); } : (_contents, permission) => { runtime('permission', 'permission-check', 'blocked', [permission], { error: true }); return false; };
          return original.call(this, handler);
        }, `session.${method}`);
      }
      patch(session, 'setCertificateVerifyProc', original => function deniedCertificate(callback) { return original.call(this, (request, done) => { runtime('permission', 'certificate-error', 'blocked', [request], { error: true }); if (typeof done === 'function') done(-2); }); }, 'session.setCertificateVerifyProc');
      try {
        if (typeof session.setPermissionRequestHandler === 'function') session.setPermissionRequestHandler(null);
        if (typeof session.setPermissionCheckHandler === 'function') session.setPermissionCheckHandler(null);
        if (typeof session.setCertificateVerifyProc === 'function') session.setCertificateVerifyProc(null);
      } catch (error) { setHookError('session.permission-boundaries', error); }
    };
    const installSessions = () => {
      try { patchSession(electron.session && electron.session.defaultSession); }
      catch (error) { setHookError('session.defaultSession', error); }
      for (const method of ['fromPartition', 'fromPath']) patch(electron.session, method, original => function observedSessionFactory(...args) { const session = original.apply(this, args); patchSession(session); return session; }, `session.${method}`);
    };
    if (app && typeof app.isReady === 'function' && app.isReady()) installSessions();
    else if (app && typeof app.once === 'function') app.once('ready', installSessions);

    for (const method of ['openExternal', 'openPath', 'trashItem', 'showItemInFolder', 'writeShortcutLink']) {
      patch(electron.shell, method, () => function blockedShellEffect(...args) {
        runtime('shell-attempt', method, 'blocked', args, { error: true });
        if (method === 'openExternal' || method === 'openPath' || method === 'trashItem') return Promise.reject(new Error('External shell effects are blocked'));
        return method === 'writeShortcutLink' ? false : undefined;
      }, `shell.${method}`);
    }
    for (const method of ['checkForUpdates', 'downloadUpdate', 'quitAndInstall']) {
      patch(electron.autoUpdater, method, () => function blockedUpdate(...args) { runtime('updater', method, 'blocked', args, { error: true }); return undefined; }, `autoUpdater.${method}`);
    }
    for (const method of ['exposeInMainWorld', 'exposeInIsolatedWorld']) {
      patch(electron.contextBridge, method, original => function observedBridge(...args) { runtime('preload', 'context-bridge-exposure', 'attempted', args, { process_type: processType }); try { const result = original.apply(this, args); runtime('preload', 'context-bridge-exposure', 'completed', [], { target: typeof args[0] === 'string' ? args[0] : null, process_type: processType }); return result; } catch (error) { runtime('preload', 'context-bridge-exposure', 'failed', [], { error: true }); throw error; } }, `contextBridge.${method}`);
    }
    for (const method of ['fork', 'spawn', 'exec', 'execFile']) {
      patch(require('node:child_process'), method, original => function observedChildProcess(...args) {
        runtime('process-lifecycle', `child.${method}`, 'attempted', args);
        try {
          const child = original.apply(this, args);
          const childId = identity(child, 'child');
          runtime('process-lifecycle', `child.${method}`, 'completed', [], { target: childId });
          patchEmitter(child, (event, eventArgs) => runtime('process-lifecycle', `child.${event}`, 'observed', eventArgs, { target: childId }), `child_process.${method}.emit`);
          return child;
        } catch (error) {
          runtime('process-lifecycle', `child.${method}`, 'failed', [], { error: true });
          throw error;
        }
      }, `child_process.${method}`);
    }
    patch(electron.utilityProcess, 'fork', original => function observedUtilityFork(...args) {
      runtime('process-lifecycle', 'utility-process-fork', 'attempted', args, { process_type: 'main' });
      try {
        const child = original.apply(this, args);
        const childId = identity(child, 'utility');
        runtime('process-lifecycle', 'utility-process-fork', 'completed', [], { target: childId, process_type: 'main' });
        patchEmitter(child, (event, eventArgs) => {
          if (event === 'message') {
            ipc('ipc-utility-to-main', null, eventArgs, { direction: 'utility-to-main', sender: childId, receiver: 'main', target: childId, process_type: 'main' });
            return;
          }
          runtime('process-lifecycle', `utility.${event}`, 'observed', eventArgs, { target: childId, process_type: 'utility' });
        }, 'utilityProcess.fork.emit');
        if (child && typeof child.postMessage === 'function') {
          const postMessage = child.postMessage.bind(child);
          child.postMessage = function observedUtilityMessage(...messageArgs) {
            const row = ipc('utility-process-message', null, messageArgs, { direction: 'main-to-utility', sender: 'main', receiver: childId, target: childId, process_type: 'main' });
            try {
              const result = postMessage(...messageArgs);
              if (row) row.result_shape = shape(result);
              return result;
            } catch (error) {
              if (row) { row.error = true; row.phase = 'failed'; }
              throw error;
            }
          };
        }
        return child;
      } catch (error) {
        runtime('process-lifecycle', 'utility-process-fork', 'failed', [], { process_type: 'main', error: true });
        throw error;
      }
    }, 'utilityProcess.fork');
    patch(process, 'dlopen', original => function observedNativeAddon(module, filename, ...args) { let digest = null; try { const fs = require('node:fs'); const stat = fs.statSync(filename); if (stat.isFile() && stat.size <= 16 * 1024 * 1024) digest = crypto.createHash('sha256').update(fs.readFileSync(filename)).digest('hex'); } catch (_) {} runtime('native-addon', 'dlopen', 'attempted', [module, filename, ...args], { artifact_path: typeof filename === 'string' ? filename : null, artifact_sha256: digest }); try { const result = original.call(this, module, filename, ...args); runtime('native-addon', 'dlopen', 'completed', [], { artifact_path: typeof filename === 'string' ? filename : null, artifact_sha256: digest }); return result; } catch (error) { runtime('native-addon', 'dlopen', 'failed', [], { artifact_path: typeof filename === 'string' ? filename : null, artifact_sha256: digest, error: true }); throw error; } }, 'process.dlopen');
    }
  } catch (error) {
    setHookError('active-hook-installation', error);
  }

