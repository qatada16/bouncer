'use strict';
/* Fake engine for previewing the UI in a normal browser. Inert inside the app, where WebView2 provides the real one.
   Add ?clear to the URL to start with no alerts. */
(() => {
  if (window.chrome && window.chrome.webview) return;
  const listeners = [];
  const emit = m => setTimeout(() => listeners.forEach(f => f({ data: JSON.parse(JSON.stringify(m)) })), 40);
  const min = n => new Date(Date.now() - n * 60000).toISOString();
  const clear = location.search.includes('clear');

  const settings = { watchedFolders: ['D:\\Games\\Repacks', 'D:\\Games\\PCSX2'], trusted: ['D:\\Games\\PCSX2\\pcsx2-qt.exe'], autoStop: false, closeToTray: true, notifications: true, startWithWindows: true, idleMinutes: 2, disabledStartup: [], firstRunDone: true };
  let findings = clear ? [] : [
    { id: 'a1', severity: 'danger', kind: 'masquerade', source: 'live', status: 'open', time: min(3), pid: 9120, process: 'svchost.exe',
      path: 'C:\\Users\\Ali\\AppData\\Roaming\\Microsoft\\Network\\svchost.exe', title: 'Fake "svchost.exe" is running',
      why: 'The real svchost.exe only lives in the Windows folder. This one runs from C:\\Users\\Ali\\AppData\\Roaming\\Microsoft\\Network, which is a classic way for miners and bots to hide in Task Manager.',
      advice: 'Stop it and quarantine the file.', actions: ['stop', 'quarantine', 'open', 'trust'] },
    { id: 'a2', severity: 'warning', kind: 'idle-hog', source: 'live', status: 'open', time: min(18), pid: 4404, process: 'GameBarHelper.exe',
      path: 'C:\\ProgramData\\GameBar\\GameBarHelper.exe', title: '"GameBarHelper.exe" works hard while you\'re away',
      why: 'While you weren\'t using the PC it used about 71% of your graphics card for over 30 seconds, with no window and no publisher signature. Hidden miners wait until you\'re idle.',
      advice: 'If you don\'t recognise it, stop it and quarantine it.', actions: ['stop', 'quarantine', 'open', 'trust'] },
    { id: 'a3', severity: 'danger', kind: 'malware', source: 'watch', status: 'removed-by-av', time: min(55), path: 'D:\\Games\\Repacks\\setup-crack\\steam_api64.dll',
      title: 'Defender blocked "steam_api64.dll"', why: 'Microsoft Defender recognised this file as malware and blocked it.', advice: '', actions: ['dismiss'] },
  ];
  let quarantine = clear ? [] : [{ id: 'q1', originalPath: 'D:\\Games\\Repacks\\Ghost Rider\\redist\\updater.exe', sha256: 'AB12', size: 2481152, when: min(60 * 26), reason: '"updater.exe" looks like crypto-mining software' }];
  const procs = [
    ['GameBarHelper.exe', 'C:\\ProgramData\\GameBar\\GameBarHelper.exe', 3.1, 71, false, true],
    ['pcsx2-qt.exe', 'D:\\Games\\PCSX2\\pcsx2-qt.exe', 22.4, 38, false, false],
    ['svchost.exe', 'C:\\Users\\Ali\\AppData\\Roaming\\Microsoft\\Network\\svchost.exe', 18.2, 0, false, true],
    ['chrome.exe', 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', 6.3, 2.1, true, false],
    ['steam.exe', 'C:\\Program Files (x86)\\Steam\\steam.exe', 1.2, 0.4, true, false],
    ['Discord.exe', 'C:\\Users\\Ali\\AppData\\Local\\Discord\\app-1.0.9200\\Discord.exe', 0.9, 0.6, true, false],
    ['explorer.exe', 'C:\\Windows\\explorer.exe', 0.6, 0.2, true, false],
    ['MsMpEng.exe', null, 0.5, 0, true, false],
  ];
  const jitter = v => Math.max(0, v + (Math.random() - .5) * v * .4);
  const stats = () => ({ cpu: jitter(34), gpu: jitter(62), idle: 25, watching: 214, folders: settings.watchedFolders.length });

  let scanTimer = null;
  function scan(scope) {
    const total = scope === 'full' ? 48210 : 1840;
    let found = 0, checked = 0, threats = 0;
    const t0 = Date.now();
    const names = ['steam_api64.dll', 'setup.exe', 'unins000.exe', 'pcsx2-qt.exe', 'd3dx9_43.dll', 'vcredist_x64.exe', 'launcher.exe', 'bink2w64.dll', 'dxsetup.exe', 'openal32.dll', 'game.exe', 'crashpad_handler.exe'];
    const file = i => `D:\\Games\\Repacks\\${['Burnout 3', 'GTA San Andreas', 'Ghost Rider'][i % 3]}\\bin\\${names[i % names.length]}`;
    scanTimer = setInterval(() => {
      const el = (Date.now() - t0) / 1000;
      if (found < total) {
        found = Math.min(total, found + 240);
        emit({ event: 'scanProgress', data: { phase: 'finding', found, checked: 0, total: 0, current: file(found), threats: 0, elapsed: el, eta: null } });
        return;
      }
      checked = Math.min(total, checked + 23);
      if (!clear && threats === 0 && checked > total * .6) {
        threats = 1;
        const f = { id: 'a4', severity: 'danger', kind: 'suspicious-file', source: 'scan', status: 'open', time: new Date().toISOString(), path: 'D:\\Games\\Repacks\\GTA San Andreas\\Readme.pdf.exe',
          title: '"Readme.pdf.exe" is a program pretending to be a document', why: 'Its name ends in a fake file type followed by a real program type. That trick makes a program look like a picture or PDF.',
          advice: 'Quarantine it. Real documents never need to run.', actions: ['quarantine', 'open', 'trust'] };
        findings.unshift(f);
        emit({ event: 'finding', data: f });
      }
      emit({ event: 'scanProgress', data: { phase: 'checking', found, checked, total, current: file(checked), threats, elapsed: el, eta: checked > 20 ? el / checked * (total - checked) : null } });
      if (checked >= total) done(false, checked, threats, el);
    }, 120);
    function done(cancelled, c, t, el) {
      clearInterval(scanTimer); scanTimer = null;
      emit({ event: 'scanDone', data: { scope, checked: c, skipped: 3, threats: t, seconds: Math.round(el * 10) / 10, cancelled, findingIds: [] } });
    }
    scan.cancel = () => done(true, checked, threats, (Date.now() - t0) / 1000);
  }

  let actSeq = 0;
  setInterval(() => {
    const names = ['setup.exe', 'data.bin.exe', 'unarc.dll', 'isdone.dll', 'game.exe', 'launcher.exe'];
    const path = `D:\\Games\\Repacks\\Burnout 3\\${names[actSeq++ % names.length]}`;
    emit({ event: 'watchActivity', data: { path, name: path.split('\\').pop(), state: 'checking', time: new Date().toISOString() } });
    setTimeout(() => emit({ event: 'watchActivity', data: { path, name: path.split('\\').pop(), state: 'clean', time: new Date().toISOString() } }), 900);
  }, 7000);

  const startup = [
    { id: 'run|HKCU|x|WinNetHelper', where: 'Registry (HKCU Run)', name: 'WinNetHelper', command: '"C:\\Users\\Ali\\AppData\\Roaming\\Microsoft\\Network\\svchost.exe" --background', path: 'C:\\Users\\Ali\\AppData\\Roaming\\Microsoft\\Network\\svchost.exe', signed: false, risk: 'danger', reason: 'Starts with Windows from a user folder and has no publisher signature. This is how miners survive a reboot.', canDisable: true },
    { id: 'task|\\GameBar Update', where: 'Scheduled task', name: '\\GameBar Update', command: '"C:\\ProgramData\\GameBar\\GameBarHelper.exe" /silent', path: 'C:\\ProgramData\\GameBar\\GameBarHelper.exe', signed: false, risk: 'danger', reason: 'Starts with Windows from a user folder and has no publisher signature. This is how miners survive a reboot.', canDisable: true },
    { id: 'run|HKCU|x|OldTool', where: 'Registry (HKCU Run)', name: 'OldTool', command: 'C:\\Tools\\old\\tool.exe', path: 'C:\\Tools\\old\\tool.exe', signed: false, risk: 'missing', reason: 'The program it points to no longer exists. Leftover from an uninstall.', canDisable: true },
    { id: 'run|HKCU|x|Steam', where: 'Registry (HKCU Run)', name: 'Steam', command: '"C:\\Program Files (x86)\\Steam\\steam.exe" -silent', path: 'C:\\Program Files (x86)\\Steam\\steam.exe', signed: true, risk: 'ok', reason: 'Signed by its publisher.', canDisable: true },
    { id: 'run|HKCU|x|Discord', where: 'Registry (HKCU Run)', name: 'Discord', command: 'C:\\Users\\Ali\\AppData\\Local\\Discord\\Update.exe --processStart Discord.exe', path: 'C:\\Users\\Ali\\AppData\\Local\\Discord\\Update.exe', signed: true, risk: 'ok', reason: 'Signed by its publisher.', canDisable: true },
  ];

  const H = {
    state: () => ({ version: '1.0.0', admin: false, amsi: true, settings, open: 2, scanning: false, lastScan: clear ? { scope: 'quick', checked: 2318, skipped: 2, threats: 0, seconds: 96, cancelled: false } : null, stats: stats() }),
    findings: () => findings,
    findingAction: ({ id, action }) => {
      const f = findings.find(x => x.id === id);
      const name = (f.path || '').split('\\').pop();
      const msg = { stop: `Stopped ${f.process}. Quarantine the file so it can't start again.`, quarantine: `${name} is in quarantine. You can restore it from the Quarantine page.`, trust: 'Got it. Bouncer won\'t warn you about this file again.', dismiss: 'Dismissed.', open: '' }[action];
      let undo = null;
      if (action === 'stop') f.status = 'stopped';
      if (action === 'quarantine') { f.status = 'quarantined'; undo = 'q' + Date.now(); quarantine.unshift({ id: undo, originalPath: f.path, sha256: '', size: 912384, when: new Date().toISOString(), reason: f.title }); }
      if (action === 'trust') { f.status = 'trusted'; settings.trusted.push(f.path); }
      if (action === 'dismiss') f.status = 'dismissed';
      return { finding: f, message: msg, undo };
    },
    clearHandled: () => { findings = findings.filter(f => f.status === 'open' || f.status === 'stopped'); return true; },
    processes: () => procs.map(([name, path, cpu, gpu, signed, risky], i) => ({ pid: 1000 + i * 4, name, path, cpu: jitter(cpu), gpu: jitter(gpu), signed, hasWindow: !risky, risky, remote: null })),
    stopProcess: () => true,
    drives: () => [{ name: 'C:\\', label: 'Windows', freeGb: 212, totalGb: 476 }, { name: 'D:\\', label: 'Games', freeGb: 618, totalGb: 931 }],
    pickFolder: () => 'D:\\Games\\New Repack',
    scanStart: ({ scope }) => { if (scanTimer) throw new Error('A scan is already running.'); scan(scope); return { roots: [] }; },
    scanCancel: () => { scan.cancel?.(); return true; },
    watchAdd: ({ path }) => { if (!settings.watchedFolders.includes(path)) settings.watchedFolders.push(path); return settings.watchedFolders; },
    watchRemove: ({ path }) => { settings.watchedFolders = settings.watchedFolders.filter(p => p !== path); return settings.watchedFolders; },
    audit: () => new Promise(r => setTimeout(() => r({ startup, defender: { available: true, realTime: true, signatureAge: '0', exclusions: clear ? [] : ['Folder or file|C:\\Users\\Ali\\AppData\\Roaming\\Microsoft\\Network'], exclusionsNote: null }, disabled: settings.disabledStartup }), 700)),
    startupDisable: ({ id }) => { const i = startup.findIndex(s => s.id === id); const [s] = startup.splice(i, 1); settings.disabledStartup.push({ hive: 'HKCU', key: 'x', name: s.name, value: s.command }); return true; },
    startupRestore: ({ index }) => { settings.disabledStartup.splice(index, 1); return true; },
    removeExclusion: () => ({ ok: true, message: 'Removed. Defender checks that location again.' }),
    quarantine: () => quarantine,
    quarantineRestore: ({ id }) => { const q = quarantine.find(x => x.id === id); quarantine = quarantine.filter(x => x.id !== id); return { path: q.originalPath }; },
    quarantineDelete: ({ id }) => { quarantine = quarantine.filter(x => x.id !== id); return true; },
    sandbox: () => ({ available: false }),
    sandboxOpen: () => true,
    sandboxEnable: () => ({ ok: true, message: 'Windows Sandbox is installed. Restart your PC to finish.' }),
    trustRemove: ({ path }) => { settings.trusted = settings.trusted.filter(p => p !== path); return true; },
    setting: ({ key, value }) => { settings[key] = value; return settings; },
    openLocation: () => true, openWindowsSecurity: () => true,
    restartAsAdmin: () => { throw new Error('You cancelled the administrator prompt, so nothing changed.'); },
  };

  window.chrome = window.chrome || {};
  window.chrome.webview = {
    addEventListener: (type, f) => type === 'message' && listeners.push(f),
    postMessage: msg => {
      const h = H[msg.cmd];
      if (!h) return emit({ id: msg.id, ok: false, error: `Unknown command ${msg.cmd}` });
      Promise.resolve().then(() => h(msg.args || {})).then(data => emit({ id: msg.id, ok: true, data }), e => emit({ id: msg.id, ok: false, error: e.message }));
    },
  };
  setInterval(() => emit({ event: 'stats', data: stats() }), 3000);
})();
