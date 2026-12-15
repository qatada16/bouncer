using System.Diagnostics;
using System.Text.RegularExpressions;

namespace Bouncer;

/// <summary>The rules. Each one is a known trick used by miners and bots bundled with cracked installers.</summary>
public static partial class Detection
{
    public static readonly HashSet<string> RiskyExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".com", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".hta", ".msi", ".jar", ".pif", ".cpl", ".lnk"
    };
    public static readonly HashSet<string> ArchiveExtensions = new(StringComparer.OrdinalIgnoreCase) { ".zip", ".rar", ".7z", ".iso", ".cab" };

    // Windows processes that malware likes to impersonate. Real ones only ever live under C:\Windows.
    public static readonly HashSet<string> SystemNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe", "dwm.exe",
        "explorer.exe", "conhost.exe", "taskhostw.exe", "runtimebroker.exe", "spoolsv.exe", "sihost.exe", "ctfmon.exe",
        "dllhost.exe", "rundll32.exe", "audiodg.exe", "fontdrvhost.exe", "searchindexer.exe", "wmiprvse.exe"
    };

    // Common stratum mining-pool ports. Legit software almost never talks to these.
    public static readonly HashSet<int> PoolPorts = [3333, 4444, 5555, 6666, 7777, 8888, 9999, 14433, 14444, 20535, 45560, 45700];

    [GeneratedRegex(@"stratum\+(tcp|ssl)|xmrig|nicehash|nbminer|t-rex|lolminer|phoenixminer|gminer|ethminer|cpuminer|minerd|--donate-level|cryptonight|randomx|monero", RegexOptions.IgnoreCase)]
    public static partial Regex MinerWords();

    [GeneratedRegex(@"\.(pdf|jpe?g|png|txt|docx?|mp4|mp3|zip|rar)\.(exe|scr|com|bat|cmd|vbs|js|pif)$", RegexOptions.IgnoreCase)]
    private static partial Regex DoubleExtension();

    static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    static readonly string[] UserWritable =
    [
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        System.IO.Path.GetTempPath(),
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
        Environment.GetEnvironmentVariable("PUBLIC") ?? "",
    ];

    // C:\Windows\Temp is writable by everyone, so it does not count as "part of Windows"
    public static bool UnderWindows(string path) => path.StartsWith(WinDir + "\\", StringComparison.OrdinalIgnoreCase)
        && !path.StartsWith(WinDir + "\\Temp\\", StringComparison.OrdinalIgnoreCase);

    public static bool InUserWritable(string path) =>
        UserWritable.Any(d => d.Length > 0 && path.StartsWith(d.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));

    public static string Friendly(string path) => System.IO.Path.GetFileName(path);

    /// <summary>Cheap name/attribute checks that do not need the antivirus. Null when nothing stands out.</summary>
    public static Finding? CheckFileTraits(string path, string source)
    {
        var name = System.IO.Path.GetFileName(path);
        if (DoubleExtension().IsMatch(name))
            return new Finding
            {
                Severity = "danger", Kind = "suspicious-file", Path = path, Source = source,
                Title = $"\"{name}\" is a program pretending to be a document",
                Why = "Its name ends in a fake file type followed by a real program type. That trick makes a program look like a picture or PDF.",
                Advice = "Quarantine it. Real documents never need to run.",
                Actions = ["quarantine", "open", "trust"]
            };
        if (MinerWords().IsMatch(name) && RiskyExtensions.Contains(System.IO.Path.GetExtension(path)))
            return new Finding
            {
                Severity = "warning", Kind = "suspicious-file", Path = path, Source = source,
                Title = $"\"{name}\" looks like crypto-mining software",
                Why = "Its name matches well-known mining programs. Game installers have no reason to include one.",
                Advice = "Quarantine it unless you installed a miner on purpose.",
                Actions = ["quarantine", "open", "trust"]
            };
        try
        {
            var attr = File.GetAttributes(path);
            if (attr.HasFlag(FileAttributes.Hidden) && attr.HasFlag(FileAttributes.System) && !UnderWindows(path)
                && System.IO.Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase))
                return new Finding
                {
                    Severity = "warning", Kind = "suspicious-file", Path = path, Source = source,
                    Title = $"\"{name}\" is a hidden program outside Windows",
                    Why = "It is marked hidden and \"system\" so it does not show up in File Explorer, but it is not part of Windows.",
                    Advice = "Quarantine it unless you know what it is.",
                    Actions = ["quarantine", "open", "trust"]
                };
        }
        catch { }
        return null;
    }

    public static Finding MalwareFinding(string path, string source, bool removedByAv) => new()
    {
        Severity = "danger", Kind = "malware", Path = path, Source = source,
        Status = removedByAv ? "removed-by-av" : "open",
        Title = removedByAv ? $"Defender blocked \"{Friendly(path)}\"" : $"\"{Friendly(path)}\" is known malware",
        Why = removedByAv
            ? "Microsoft Defender recognised this file as malware and blocked or removed it while Bouncer was checking it."
            : "Microsoft Defender's engine recognised this file as malware.",
        Advice = removedByAv ? "Nothing to do. Open Windows Security to see Defender's history." : "Quarantine it now.",
        Actions = removedByAv ? ["dismiss"] : ["quarantine", "open"]
    };

    // ---------- antivirus check of one file ----------
    const long AmsiMax = 48L * 1024 * 1024;
    static readonly string MpCmdRun = System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");

    public enum Verdict { Clean, Malicious, RemovedByAv, Skipped }

    /// <summary>Asks the antivirus about one file: AMSI for normal files, MpCmdRun for archives and big files.</summary>
    public static Verdict AvCheck(Amsi amsi, string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return Verdict.RemovedByAv;
            bool archive = ArchiveExtensions.Contains(info.Extension);
            if (archive || info.Length > AmsiMax) return MpScan(path);
            var bytes = File.ReadAllBytes(path);
            return amsi.IsMalicious(bytes, path) ? Verdict.Malicious : Verdict.Clean;
        }
        catch (IOException e) when ((e.HResult & 0xFFFF) is 225 or 226) { return Verdict.RemovedByAv; } // ERROR_VIRUS_INFECTED / _DELETED
        catch (FileNotFoundException) { return Verdict.RemovedByAv; }
        catch { return Verdict.Skipped; }
    }

    static Verdict MpScan(string path)
    {
        if (!File.Exists(MpCmdRun)) return Verdict.Skipped;
        var psi = new ProcessStartInfo(MpCmdRun, $"-Scan -ScanType 3 -File \"{path}\" -DisableRemediation")
        { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true };
        using var p = Process.Start(psi)!;
        p.StandardOutput.ReadToEnd();
        if (!p.WaitForExit(10 * 60_000)) { try { p.Kill(); } catch { } return Verdict.Skipped; }
        return p.ExitCode switch { 0 => Verdict.Clean, 2 => Verdict.Malicious, _ => Verdict.Skipped };
    }
}
