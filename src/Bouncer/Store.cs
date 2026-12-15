using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Bouncer;

/// <summary>Something Bouncer wants the user to look at. Severity: danger | warning | info.</summary>
public class Finding
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string Severity { get; set; } = "warning";
    public string Kind { get; set; } = "";        // miner | masquerade | idle-hog | malware | suspicious-file | unsigned-location
    public string Title { get; set; } = "";       // one plain sentence: what we saw
    public string Why { get; set; } = "";         // why it matters / how we know
    public string Advice { get; set; } = "";      // what we recommend
    public string? Path { get; set; }
    public int? Pid { get; set; }
    public string? Process { get; set; }
    public string Source { get; set; } = "live";  // live | watch | scan
    public DateTime Time { get; set; } = DateTime.Now;
    public string Status { get; set; } = "open";  // open | stopped | quarantined | trusted | dismissed | removed-by-av
    public string[] Actions { get; set; } = [];   // stop | quarantine | trust | open | dismiss
    [JsonIgnore] public string Key => $"{Kind}|{Path ?? Process}";
}

public class Settings
{
    public List<string> WatchedFolders { get; set; } = [];
    public List<string> Trusted { get; set; } = [];       // exact file paths the user vouched for
    public bool AutoStop { get; set; }                    // stop high-confidence miners/impostors automatically
    public bool CloseToTray { get; set; } = true;
    public bool Notifications { get; set; } = true;
    public bool StartWithWindows { get; set; }
    public int IdleMinutes { get; set; } = 2;
    public List<DisabledStartup> DisabledStartup { get; set; } = [];
    public bool FirstRunDone { get; set; }
}

public record DisabledStartup(string Hive, string Key, string Name, string Value);

/// <summary>Settings and findings, persisted as JSON under %LocalAppData%\Bouncer.</summary>
public static class Store
{
    public static readonly string Dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bouncer");
    static readonly string SettingsFile = System.IO.Path.Combine(Dir, "settings.json");
    static readonly string FindingsFile = System.IO.Path.Combine(Dir, "findings.json");
    public static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };
    static readonly object Gate = new();

    public static Settings Settings { get; private set; } = new();
    public static ConcurrentDictionary<string, Finding> Findings { get; } = new();

    public static void Load()
    {
        Directory.CreateDirectory(Dir);
        try { if (File.Exists(SettingsFile)) Settings = JsonSerializer.Deserialize<Settings>(File.ReadAllText(SettingsFile), Json) ?? new(); } catch { Settings = new(); }
        try
        {
            if (File.Exists(FindingsFile))
                foreach (var f in JsonSerializer.Deserialize<List<Finding>>(File.ReadAllText(FindingsFile), Json) ?? [])
                    Findings[f.Id] = f;
        }
        catch { /* a corrupt history is not worth crashing over */ }
    }

    public static void Save()
    {
        lock (Gate)
        {
            Directory.CreateDirectory(Dir);
            WriteAtomic(SettingsFile, JsonSerializer.Serialize(Settings, Json));
            var keep = Findings.Values.OrderByDescending(f => f.Time).Take(500).ToList();
            WriteAtomic(FindingsFile, JsonSerializer.Serialize(keep, Json));
        }
    }

    static void WriteAtomic(string path, string text)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, text);
        File.Move(tmp, path, true);
    }

    public static bool IsTrusted(string? path) =>
        path != null && (string.Equals(path, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) // never flag ourselves
                         || Settings.Trusted.Any(t => string.Equals(t, path, StringComparison.OrdinalIgnoreCase)));

    /// <summary>Adds a finding unless an open/handled one with the same key exists. Returns the stored finding when new.</summary>
    public static Finding? Add(Finding f)
    {
        if (IsTrusted(f.Path)) return null;
        if (Findings.Values.Any(x => x.Key == f.Key && x.Status is "open" or "trusted" or "dismissed")) return null;
        Findings[f.Id] = f;
        Save();
        return f;
    }
}
