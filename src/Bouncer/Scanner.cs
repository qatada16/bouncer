using System.Diagnostics;

namespace Bouncer;

public record ScanProgress(string Phase, int Found, int Checked, int Total, string Current, int Threats, double Elapsed, double? Eta);
public record ScanSummary(string Scope, int Checked, int Skipped, int Threats, double Seconds, bool Cancelled, List<string> FindingIds);

/// <summary>One scan at a time: list the files first (so progress is honest), then check each one.</summary>
public sealed class Scanner
{
    readonly Amsi _amsi;
    CancellationTokenSource? _cts;
    public bool Running => _cts != null;
    public event Action<ScanProgress>? Progress;
    public event Action<ScanSummary>? Done;
    public event Action<Finding>? Found;

    public Scanner(Amsi amsi) => _amsi = amsi;

    public static List<string> QuickRoots()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var roots = new List<string>(Store.Settings.WatchedFolders)
        {
            Path.Combine(home, "Downloads"),
            Path.GetTempPath(),
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        };
        return roots.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public bool Start(string scope, IReadOnlyList<string> roots, bool includeRunning)
    {
        if (_cts != null) return false;
        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        Task.Run(() =>
        {
            try { Run(scope, roots, includeRunning, token); }
            finally { _cts = null; }
        });
        return true;
    }

    public void Cancel() => _cts?.Cancel();

    void Run(string scope, IReadOnlyList<string> roots, bool includeRunning, CancellationToken token)
    {
        var sw = Stopwatch.StartNew();
        var files = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var lastPush = Stopwatch.StartNew();
        void Push(ScanProgress p, bool force = false)
        {
            if (!force && lastPush.ElapsedMilliseconds < 120) return; // ~8 updates/second is plenty for the eye
            lastPush.Restart(); Progress?.Invoke(p);
        }

        if (includeRunning)
            foreach (var p in Process.GetProcesses())
                using (p) if (Native.ProcessPath(p.Id) is string path && seen.Add(path)) files.Add(path);

        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var winSxs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "WinSxS");
        foreach (var root in roots)
        {
            try
            {
                foreach (var f in Directory.EnumerateFiles(root, "*", opts))
                {
                    if (token.IsCancellationRequested) break;
                    var ext = Path.GetExtension(f);
                    if (!Detection.RiskyExtensions.Contains(ext) && !Detection.ArchiveExtensions.Contains(ext)) continue;
                    if (f.StartsWith(winSxs, StringComparison.OrdinalIgnoreCase)) continue; // component store: huge, protected, signed
                    if (seen.Add(f)) files.Add(f);
                    Push(new ScanProgress("finding", files.Count, 0, 0, f, 0, sw.Elapsed.TotalSeconds, null));
                }
            }
            catch { /* root vanished or denied */ }
        }

        int done = 0, skipped = 0, threats = 0;
        var ids = new List<string>();
        foreach (var f in files)
        {
            if (token.IsCancellationRequested) break;
            if (!Store.IsTrusted(f))
            {
                Finding? hit = null;
                var verdict = Detection.AvCheck(_amsi, f);
                if (verdict == Detection.Verdict.Skipped) skipped++;
                if (verdict is Detection.Verdict.Malicious or Detection.Verdict.RemovedByAv)
                    hit = Detection.MalwareFinding(f, "scan", verdict == Detection.Verdict.RemovedByAv);
                else if (verdict != Detection.Verdict.RemovedByAv)
                    hit = Detection.CheckFileTraits(f, "scan");
                if (hit != null && Store.Add(hit) is Finding added)
                {
                    threats++; ids.Add(added.Id); Found?.Invoke(added);
                }
            }
            done++;
            double el = sw.Elapsed.TotalSeconds;
            double? eta = done > 20 ? el / done * (files.Count - done) : null;
            Push(new ScanProgress("checking", files.Count, done, files.Count, f, threats, el, eta), done == files.Count);
        }
        Done?.Invoke(new ScanSummary(scope, done, skipped, threats, Math.Round(sw.Elapsed.TotalSeconds, 1), token.IsCancellationRequested, ids));
    }
}

/// <summary>Watches the user's game folders and checks every new program or script the moment it lands (e.g. while unzipping).</summary>
public sealed class FolderWatch : IDisposable
{
    readonly Amsi _amsi;
    readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTime> _pending = new(StringComparer.OrdinalIgnoreCase);
    readonly System.Threading.Timer _timer;
    public event Action<string, string>? Activity; // (path, state: checking | clean | flagged)
    public event Action<Finding>? Found;

    public FolderWatch(Amsi amsi)
    {
        _amsi = amsi;
        _timer = new System.Threading.Timer(_ => Drain(), null, 1000, 1000);
        foreach (var f in Store.Settings.WatchedFolders) Add(f);
    }

    public bool Add(string folder)
    {
        if (!Directory.Exists(folder) || _watchers.ContainsKey(folder)) return false;
        var w = new FileSystemWatcher(folder) { IncludeSubdirectories = true, InternalBufferSize = 64 * 1024, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size };
        w.Created += (_, e) => Queue(e.FullPath);
        w.Changed += (_, e) => Queue(e.FullPath);
        w.Renamed += (_, e) => Queue(e.FullPath);
        w.EnableRaisingEvents = true;
        _watchers[folder] = w;
        return true;
    }

    public void Remove(string folder)
    {
        if (_watchers.Remove(folder, out var w)) w.Dispose();
    }

    void Queue(string path)
    {
        var ext = Path.GetExtension(path);
        if (Detection.RiskyExtensions.Contains(ext) || Detection.ArchiveExtensions.Contains(ext)) _pending[path] = DateTime.UtcNow;
    }

    // Wait until a file has been quiet for 2 s (an unzip is still writing it before that), then check it.
    int _draining;
    void Drain()
    {
        if (Interlocked.Exchange(ref _draining, 1) == 1) return; // a slow archive scan must not overlap the next tick
        try { DrainOnce(); } finally { _draining = 0; }
    }

    void DrainOnce()
    {
        foreach (var (path, stamp) in _pending.ToArray())
        {
            if (DateTime.UtcNow - stamp < TimeSpan.FromSeconds(2)) continue;
            _pending.TryRemove(path, out _);
            if (!File.Exists(path) || Store.IsTrusted(path)) continue;
            Activity?.Invoke(path, "checking");
            var verdict = Detection.AvCheck(_amsi, path);
            var hit = verdict is Detection.Verdict.Malicious or Detection.Verdict.RemovedByAv
                ? Detection.MalwareFinding(path, "watch", verdict == Detection.Verdict.RemovedByAv)
                : Detection.CheckFileTraits(path, "watch");
            Activity?.Invoke(path, hit == null ? "clean" : "flagged");
            if (hit != null && Store.Add(hit) is Finding added) Found?.Invoke(added);
        }
    }

    public void Dispose()
    {
        _timer.Dispose();
        foreach (var w in _watchers.Values) w.Dispose();
    }
}
