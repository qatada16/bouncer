using System.Diagnostics;
using System.Management;

namespace Bouncer;

public record ProcInfo(int Pid, string Name, string? Path, double Cpu, double Gpu, bool Signed, bool HasWindow, bool Risky, string? Remote);

/// <summary>Samples every running process every few seconds and applies the live rules.</summary>
public sealed class ProcessMonitor : IDisposable
{
    const int IntervalMs = 3000;
    const int HogSamples = 10;             // ~30 s of sustained load before we call it a hog
    const double HogThreshold = 25;        // % of the whole CPU, or % of one GPU engine

    readonly System.Threading.Timer _timer;
    readonly Dictionary<int, TimeSpan> _lastCpu = new();
    readonly Dictionary<int, int> _hogStreak = new();
    readonly Dictionary<string, CounterSample> _lastGpu = new();
    Dictionary<int, string> _cmdLines = new();
    DateTime _lastSample = DateTime.UtcNow, _lastCmdRefresh = DateTime.MinValue;
    readonly int _self = Environment.ProcessId;
    int _busy;

    public List<ProcInfo> Latest { get; private set; } = [];
    public double TotalCpu { get; private set; }
    public double TotalGpu { get; private set; }
    public event Action<Finding>? Found;
    public event Action? Sampled;

    public ProcessMonitor() => _timer = new System.Threading.Timer(_ => Tick(), null, 500, IntervalMs);

    void Tick()
    {
        if (Interlocked.Exchange(ref _busy, 1) == 1) return;
        try { Sample(); } catch (Exception e) { Debug.WriteLine(e); } finally { _busy = 0; }
    }

    void Sample()
    {
        var now = DateTime.UtcNow;
        double elapsedMs = Math.Max(1, (now - _lastSample).TotalMilliseconds) * Environment.ProcessorCount;
        _lastSample = now;
        int idle = Native.IdleSeconds();
        bool away = idle >= Store.Settings.IdleMinutes * 60;

        if (now - _lastCmdRefresh > TimeSpan.FromSeconds(15)) { _cmdLines = CommandLines(); _lastCmdRefresh = now; }
        var gpu = GpuByPid();
        var remote = Native.TcpConnections().Where(c => c.State == 5 && Detection.PoolPorts.Contains(c.RemotePort))
            .GroupBy(c => c.Pid).ToDictionary(g => g.Key, g => $"{g.First().Remote}:{g.First().RemotePort}");

        var list = new List<ProcInfo>();
        var seen = new HashSet<int>();
        double total = 0;
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                int pid = p.Id;
                if (pid is 0 or 4 || pid == _self) continue;
                seen.Add(pid);
                double cpu = 0;
                try
                {
                    var t = p.TotalProcessorTime;
                    if (_lastCpu.TryGetValue(pid, out var prev)) cpu = Math.Clamp((t - prev).TotalMilliseconds / elapsedMs * 100, 0, 100);
                    _lastCpu[pid] = t;
                }
                catch { /* protected process: no CPU figure */ }
                total += cpu;
                string? path = Native.ProcessPath(pid);
                bool signed = path != null && Native.IsSigned(path);
                bool hasWindow = false;
                try { hasWindow = p.MainWindowHandle != IntPtr.Zero; } catch { }
                string name = path != null ? System.IO.Path.GetFileName(path) : p.ProcessName + ".exe";
                bool risky = path != null && !signed && Detection.InUserWritable(path);
                remote.TryGetValue(pid, out var rem);
                var info = new ProcInfo(pid, name, path, Math.Round(cpu, 1), Math.Round(gpu.GetValueOrDefault(pid), 1), signed, hasWindow, risky, rem);
                list.Add(info);
                Judge(info, away);
            }
        }
        foreach (var gone in _lastCpu.Keys.Except(seen).ToList()) { _lastCpu.Remove(gone); _hogStreak.Remove(gone); }
        Latest = list.OrderByDescending(x => x.Cpu + x.Gpu).ToList();
        TotalCpu = Math.Round(Math.Min(100, total), 1);
        TotalGpu = Math.Round(gpu.Count > 0 ? Math.Min(100, gpu.Values.Max()) : 0, 1);
        Sampled?.Invoke();
    }

    void Judge(ProcInfo p, bool away)
    {
        if (Store.IsTrusted(p.Path)) return;
        _cmdLines.TryGetValue(p.Pid, out var cmd);

        // 1. Impostor: a Windows process name running from outside C:\Windows.
        if (p.Path != null && Detection.SystemNames.Contains(p.Name) && !Detection.UnderWindows(p.Path))
            Raise(new Finding
            {
                Severity = "danger", Kind = "masquerade", Pid = p.Pid, Process = p.Name, Path = p.Path,
                Title = $"Fake \"{p.Name}\" is running",
                Why = $"The real {p.Name} only lives in the Windows folder. This one runs from {System.IO.Path.GetDirectoryName(p.Path)}, which is a classic way for miners and bots to hide in Task Manager.",
                Advice = "Stop it and quarantine the file.",
                Actions = ["stop", "quarantine", "open", "trust"]
            }, autoStop: true);

        // 2. Miner: mining words in its command line, or a live connection to a mining-pool port.
        // signed apps (e.g. an editor with "xmrig.txt" open) only count when a pool address is in the command
        bool words = cmd != null && Detection.MinerWords().IsMatch(cmd)
                     && (!p.Signed || cmd.Contains("stratum", StringComparison.OrdinalIgnoreCase));
        if (words || (p.Remote != null && !p.Signed))
            Raise(new Finding
            {
                Severity = "danger", Kind = "miner", Pid = p.Pid, Process = p.Name, Path = p.Path,
                Title = $"\"{p.Name}\" is mining cryptocurrency",
                Why = words
                    ? "Its start-up command contains crypto-mining settings (pool address or miner options)."
                    : $"It is connected to {p.Remote}, a port used by crypto-mining pools, and it has no publisher signature.",
                Advice = "Stop it and quarantine the file. Then check Startup and hiding spots so it can't come back.",
                Actions = ["stop", "quarantine", "open", "trust"]
            }, autoStop: true);

        // 3. Busy while you're away, with no window, and no publisher signature (or running from a user folder).
        bool heavy = p.Cpu >= HogThreshold || p.Gpu >= HogThreshold;
        bool suspect = !p.HasWindow && (!p.Signed || p.Risky);
        int streak = away && heavy && suspect ? _hogStreak.GetValueOrDefault(p.Pid) + 1 : 0;
        _hogStreak[p.Pid] = streak;
        if (streak == HogSamples)
            Raise(new Finding
            {
                Severity = "warning", Kind = "idle-hog", Pid = p.Pid, Process = p.Name, Path = p.Path,
                Title = $"\"{p.Name}\" works hard while you're away",
                Why = $"While you weren't using the PC it used about {Math.Max(p.Cpu, p.Gpu):0}% of your {(p.Gpu > p.Cpu ? "graphics card" : "processor")} for over 30 seconds, with no window and no publisher signature. Hidden miners wait until you're idle.",
                Advice = "If you don't recognise it, stop it and quarantine it.",
                Actions = ["stop", "quarantine", "open", "trust"]
            }, autoStop: false);
    }

    void Raise(Finding f, bool autoStop)
    {
        var added = Store.Add(f);
        if (added == null) return;
        if (autoStop && Store.Settings.AutoStop && added.Pid is int pid)
        {
            Actions.Stop(pid);
            added.Status = "stopped";
            added.Advice = "Bouncer stopped it automatically. Quarantine the file so it can't start again.";
            Store.Save();
        }
        Found?.Invoke(added);
    }

    static Dictionary<int, string> CommandLines()
    {
        var map = new Dictionary<int, string>();
        try
        {
            using var s = new ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process");
            foreach (ManagementObject o in s.Get())
                using (o)
                    if (o["CommandLine"] is string c) map[Convert.ToInt32(o["ProcessId"])] = c;
        }
        catch { }
        return map;
    }

    /// <summary>Per-process GPU use from the "GPU Engine" counters (busiest engine, like Task Manager).</summary>
    Dictionary<int, double> GpuByPid()
    {
        var result = new Dictionary<int, double>();
        try
        {
            var cat = new PerformanceCounterCategory("GPU Engine");
            var data = cat.ReadCategory()["Utilization Percentage"];
            if (data == null) return result;
            var current = new Dictionary<string, CounterSample>();
            foreach (InstanceData inst in data.Values)
            {
                var name = inst.InstanceName; // pid_1234_luid_..._engtype_3D
                current[name] = inst.Sample;
                if (!name.StartsWith("pid_") || !_lastGpu.TryGetValue(name, out var prev)) continue;
                int us = name.IndexOf('_', 4);
                if (us < 0 || !int.TryParse(name.AsSpan(4, us - 4), out int pid)) continue;
                double v = CounterSample.Calculate(prev, inst.Sample);
                if (v > result.GetValueOrDefault(pid)) result[pid] = v;
            }
            _lastGpu.Clear();
            foreach (var kv in current) _lastGpu[kv.Key] = kv.Value;
        }
        catch { /* no GPU counters on this machine */ }
        return result;
    }

    public void Dispose() => _timer.Dispose();
}
