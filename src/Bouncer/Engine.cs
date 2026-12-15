namespace Bouncer;

/// <summary>Owns the monitors and turns user actions into engine calls. Pushes events to the UI through <see cref="Post"/>.</summary>
public sealed class Engine : IDisposable
{
    public Amsi Amsi { get; } = new();
    public ProcessMonitor Monitor { get; }
    public Scanner Scanner { get; }
    public FolderWatch Watch { get; }
    public Action<string, object?> Post { get; set; } = (_, _) => { };
    public Action<Finding> Notify { get; set; } = _ => { };
    public Action RequestExit { get; set; } = () => { };
    ScanSummary? _lastScan;

    public Engine()
    {
        Monitor = new ProcessMonitor();
        Scanner = new Scanner(Amsi);
        Watch = new FolderWatch(Amsi);

        Monitor.Found += OnFound;
        Watch.Found += OnFound;
        Scanner.Found += f => Post("finding", f);
        Monitor.Sampled += () => Post("stats", Stats());
        Watch.Activity += (path, state) => Post("watchActivity", new { path, name = Path.GetFileName(path), state, time = DateTime.Now });
        Scanner.Progress += p => Post("scanProgress", p);
        Scanner.Done += s =>
        {
            _lastScan = s;
            Post("scanDone", s);
            if (s.Threats > 0) Notify(new Finding { Severity = "danger", Title = $"Scan found {s.Threats} problem{(s.Threats == 1 ? "" : "s")}", Why = "Open Bouncer to see what to do." });
        };
    }

    void OnFound(Finding f)
    {
        Post("finding", f);
        if (f.Severity is "danger" or "warning") Notify(f);
    }

    object Stats() => new
    {
        cpu = Monitor.TotalCpu, gpu = Monitor.TotalGpu, idle = Native.IdleSeconds(),
        watching = Monitor.Latest.Count, folders = Store.Settings.WatchedFolders.Count
    };

    public object State() => new
    {
        version = typeof(Engine).Assembly.GetName().Version?.ToString(3),
        admin = Native.IsAdmin(),
        amsi = Amsi.Available,
        settings = Store.Settings,
        open = Store.Findings.Values.Count(f => f.Status == "open"),
        scanning = Scanner.Running,
        lastScan = _lastScan,
        stats = Stats()
    };

    public object StartScan(string scope, string? path)
    {
        var roots = scope switch
        {
            "quick" => Scanner.QuickRoots(),
            "folder" or "drive" => new List<string> { path ?? throw new ArgumentException("Choose a folder or drive first.") },
            "full" => DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed).Select(d => d.Name).ToList(),
            _ => throw new ArgumentException("Unknown scan type")
        };
        if (!Scanner.Start(scope, roots, includeRunning: scope is "quick" or "full"))
            throw new InvalidOperationException("A scan is already running.");
        return new { roots };
    }

    public object FindingAction(string id, string action)
    {
        var f = Store.Findings.GetValueOrDefault(id) ?? throw new ArgumentException("That item no longer exists.");
        string message;
        string? undo = null; // quarantine id, so the UI can offer "Undo"
        switch (action)
        {
            case "stop":
                if (f.Pid is not int pid) throw new ArgumentException("Nothing to stop.");
                if (!Actions.Stop(pid)) throw new UnauthorizedAccessException();
                f.Status = "stopped"; message = $"Stopped {f.Process}. Quarantine the file so it can't start again.";
                break;
            case "quarantine":
                if (f.Path == null) throw new ArgumentException("No file to quarantine.");
                try { undo = Actions.Quarantine(f.Path, f.Title).Id; f.Status = "quarantined"; message = $"{Path.GetFileName(f.Path)} is in quarantine. You can restore it from the Quarantine page."; }
                catch (FileNotFoundException) { f.Status = "removed-by-av"; message = "The file is already gone. Your antivirus probably removed it."; }
                catch (IOException e) when ((e.HResult & 0xFFFF) is 225 or 226) { f.Status = "removed-by-av"; message = "Defender blocked the file before Bouncer could move it. It can't run."; }
                break;
            case "trust":
                if (f.Path != null && !Store.IsTrusted(f.Path)) Store.Settings.Trusted.Add(f.Path);
                f.Status = "trusted"; message = "Got it. Bouncer won't warn you about this file again.";
                break;
            case "dismiss":
                f.Status = "dismissed"; message = "Dismissed.";
                break;
            case "open":
                Actions.OpenLocation(f.Path ?? ""); return new { finding = f, message = "" };
            default: throw new ArgumentException("Unknown action");
        }
        Store.Save();
        return new { finding = f, message, undo };
    }

    public object ClearHandled()
    {
        foreach (var f in Store.Findings.Values.Where(f => f.Status != "open").ToList()) Store.Findings.TryRemove(f.Id, out _);
        Store.Save();
        return true;
    }

    public object QuarantinePath(string path)
    {
        var item = Actions.Quarantine(path, "Quarantined by you");
        return new { item, message = $"{Path.GetFileName(path)} is in quarantine." };
    }

    public object AddWatch(string path)
    {
        if (!Directory.Exists(path)) throw new ArgumentException("That folder doesn't exist.");
        if (!Store.Settings.WatchedFolders.Contains(path, StringComparer.OrdinalIgnoreCase)) Store.Settings.WatchedFolders.Add(path);
        Watch.Add(path); Store.Save();
        return Store.Settings.WatchedFolders;
    }

    public object RemoveWatch(string path)
    {
        Store.Settings.WatchedFolders.RemoveAll(p => p.Equals(path, StringComparison.OrdinalIgnoreCase));
        Watch.Remove(path); Store.Save();
        return Store.Settings.WatchedFolders;
    }

    public void Dispose() { Monitor.Dispose(); Watch.Dispose(); Amsi.Dispose(); }
}
