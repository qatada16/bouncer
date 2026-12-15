using System.Diagnostics;
using System.Management;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Bouncer;

/// <summary>One place a program can make itself start automatically. Risk: ok | look | danger | missing.</summary>
public record StartupEntry(string Id, string Where, string Name, string Command, string? Path, bool Signed, string Risk, string Reason, bool CanDisable);

public record DefenderState(bool Available, bool RealTime, string? SignatureAge, List<string>? Exclusions, string? ExclusionsNote);

/// <summary>Looks at the places miners use to survive a reboot or hide from the antivirus.</summary>
public static partial class Audit
{
    static readonly (RegistryKey hive, string hiveName, string key)[] RunKeys =
    [
        (Registry.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (Registry.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (Registry.LocalMachine, "HKLM", @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (Registry.LocalMachine, "HKLM", @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (Registry.LocalMachine, "HKLM", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ];

    public static List<StartupEntry> Startup()
    {
        var list = new List<StartupEntry>();
        foreach (var (hive, hiveName, key) in RunKeys)
        {
            using var k = hive.OpenSubKey(key);
            if (k == null) continue;
            foreach (var name in k.GetValueNames())
            {
                var cmd = k.GetValue(name)?.ToString() ?? "";
                list.Add(Entry($"run|{hiveName}|{key}|{name}", $"Registry ({hiveName} Run)", name, cmd, canDisable: hiveName == "HKCU" || Native.IsAdmin()));
            }
        }
        foreach (var folder in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
        {
            if (!Directory.Exists(folder)) continue;
            foreach (var f in Directory.GetFiles(folder))
            {
                if (Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                var target = f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ? ShortcutTarget(f) ?? f : f;
                list.Add(Entry($"file|{f}", "Startup folder", Path.GetFileNameWithoutExtension(f), target, canDisable: true));
            }
        }
        list.AddRange(Tasks());
        list.AddRange(Services());
        return list.OrderBy(e => e.Risk switch { "danger" => 0, "look" => 1, "missing" => 2, _ => 3 }).ThenBy(e => e.Name).ToList();
    }

    static StartupEntry Entry(string id, string where, string name, string command, bool canDisable)
    {
        var path = ExeFromCommand(command);
        bool exists = path != null && File.Exists(path);
        bool signed = exists && Native.IsSigned(path!);
        string risk, reason;
        if (!exists) { risk = "missing"; reason = "The program it points to no longer exists. Leftover from an uninstall."; }
        else if (Store.IsTrusted(path)) { risk = "ok"; reason = "You marked this as trusted."; }
        else if (!signed && Detection.InUserWritable(path!)) { risk = "danger"; reason = "Starts with Windows from a user folder and has no publisher signature. This is how miners survive a reboot."; }
        else if (!signed) { risk = "look"; reason = "Has no publisher signature. Fine if you recognise it."; }
        else { risk = "ok"; reason = "Signed by its publisher."; }
        return new StartupEntry(id, where, name, command, path, signed, risk, reason, canDisable);
    }

    [GeneratedRegex("^\\s*\"([^\"]+)\"|^\\s*(\\S+\\.(exe|com|bat|cmd|vbs|ps1|scr))", RegexOptions.IgnoreCase)]
    private static partial Regex ExeRegex();

    /// <summary>Pulls the program path out of a command line like "C:\x\y.exe" -flag or C:\x\y.exe /s.</summary>
    public static string? ExeFromCommand(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var c = Environment.ExpandEnvironmentVariables(command.Trim());
        var m = ExeRegex().Match(c);
        var p = m.Success ? (m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value) : c.Split(' ')[0];
        if (File.Exists(p)) return p;
        // rundll32 / unquoted paths with spaces: try growing the path word by word
        var words = c.Split(' ');
        for (int i = 1; i <= words.Length; i++)
        {
            var guess = string.Join(' ', words.Take(i)).Trim('"');
            if (File.Exists(guess)) return guess;
        }
        return p.Trim('"');
    }

    static string? ShortcutTarget(string lnk)
    {
        try
        {
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
            dynamic sc = shell.CreateShortcut(lnk);
            string target = sc.TargetPath; string args = sc.Arguments;
            return string.IsNullOrEmpty(target) ? null : $"\"{target}\" {args}".Trim();
        }
        catch { return null; }
    }

    static IEnumerable<StartupEntry> Tasks()
    {
        var list = new List<StartupEntry>();
        try
        {
            dynamic svc = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;
            svc.Connect();
            void Walk(dynamic folder)
            {
                foreach (dynamic t in folder.GetTasks(1)) // 1 = include hidden tasks
                {
                    try
                    {
                        if (!(bool)t.Enabled) continue;
                        foreach (dynamic a in t.Definition.Actions)
                        {
                            if ((int)a.Type != 0) continue; // exec actions only
                            string cmd = $"\"{a.Path}\" {a.Arguments}".Trim();
                            var e = Entry($"task|{t.Path}", "Scheduled task", (string)t.Path, cmd, canDisable: Native.IsAdmin() || !((string)t.Path).StartsWith(@"\Microsoft\"));
                            // Windows' own tasks use catalog-signed files we can't verify cheaply: only list them when clearly dangerous
                            if (!((string)t.Path).StartsWith(@"\Microsoft\") || e.Risk == "danger") list.Add(e);
                        }
                    }
                    catch { }
                }
                foreach (dynamic sub in folder.GetFolders(0)) Walk(sub);
            }
            Walk(svc.GetFolder("\\"));
        }
        catch (Exception e) { Debug.WriteLine(e); }
        return list;
    }

    static IEnumerable<StartupEntry> Services()
    {
        var list = new List<StartupEntry>();
        try
        {
            using var s = new ManagementObjectSearcher("SELECT Name, DisplayName, PathName FROM Win32_Service WHERE StartMode='Auto'");
            foreach (ManagementObject o in s.Get())
                using (o)
                {
                    var cmd = o["PathName"]?.ToString() ?? "";
                    var e = Entry($"svc|{o["Name"]}", "Service", o["DisplayName"]?.ToString() ?? o["Name"]?.ToString() ?? "", cmd, canDisable: false);
                    if (e.Risk is "danger" or "look") list.Add(e); // hundreds of signed services: only show the odd ones
                }
        }
        catch { }
        return list;
    }

    /// <summary>Stops an entry from starting automatically. Registry values are backed up so they can be restored.</summary>
    public static void Disable(string id)
    {
        var parts = id.Split('|');
        switch (parts[0])
        {
            case "run":
                var hive = parts[1] == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
                using (var k = hive.OpenSubKey(parts[2], writable: true)!)
                {
                    var value = k.GetValue(parts[3])?.ToString() ?? "";
                    Store.Settings.DisabledStartup.Add(new DisabledStartup(parts[1], parts[2], parts[3], value));
                    k.DeleteValue(parts[3], false);
                }
                Store.Save();
                break;
            case "file":
                var f = parts[1];
                File.Move(f, f + ".disabled-by-bouncer", true);
                break;
            case "task":
                dynamic svc = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")!)!;
                svc.Connect();
                var path = parts[1];
                dynamic folder = svc.GetFolder(path[..Math.Max(1, path.LastIndexOf('\\'))]);
                dynamic task = folder.GetTask(path[(path.LastIndexOf('\\') + 1)..]);
                task.Enabled = false;
                break;
        }
    }

    public static void RestoreStartup(int index)
    {
        var d = Store.Settings.DisabledStartup[index];
        var hive = d.Hive == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
        using var k = hive.CreateSubKey(d.Key, writable: true);
        k.SetValue(d.Name, d.Value);
        Store.Settings.DisabledStartup.RemoveAt(index);
        Store.Save();
    }

    // ---------- Microsoft Defender ----------
    public static DefenderState Defender()
    {
        try
        {
            var scope = new ManagementScope(@"root\Microsoft\Windows\Defender");
            bool rt = false; string? age = null;
            using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT RealTimeProtectionEnabled, AntivirusSignatureAge FROM MSFT_MpComputerStatus")))
                foreach (ManagementObject o in s.Get())
                    using (o) { rt = (bool)o["RealTimeProtectionEnabled"]; age = o["AntivirusSignatureAge"]?.ToString(); }

            List<string>? excl = [];
            string? note = null;
            using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT ExclusionPath, ExclusionProcess, ExclusionExtension FROM MSFT_MpPreference")))
                foreach (ManagementObject o in s.Get())
                    using (o)
                        foreach (var (prop, label) in new[] { ("ExclusionPath", "Folder or file"), ("ExclusionProcess", "Program"), ("ExclusionExtension", "File type") })
                            if (o[prop] is string[] arr)
                                foreach (var v in arr)
                                {
                                    if (v.StartsWith("N/A", StringComparison.OrdinalIgnoreCase)) { excl = null; note = "Windows only shows exclusions to administrators."; break; }
                                    excl?.Add($"{label}|{v}");
                                }
            return new DefenderState(true, rt, age, excl, note);
        }
        catch { return new DefenderState(false, false, null, null, "Microsoft Defender isn't available. Another antivirus may be in charge."); }
    }

    public static (bool ok, string msg) RemoveExclusion(string kind, string value)
    {
        var param = kind switch { "Program" => "ExclusionProcess", "File type" => "ExclusionExtension", _ => "ExclusionPath" };
        var (code, output) = Actions.PowerShell($"Remove-MpPreference -{param} '{value.Replace("'", "''")}'", elevate: !Native.IsAdmin());
        return (code == 0, code == 0 ? "Removed. Defender checks that location again." : output);
    }

    // ---------- Windows Sandbox ----------
    static readonly string SandboxExe = Path.Combine(Environment.SystemDirectory, "WindowsSandbox.exe");
    public static bool SandboxAvailable => File.Exists(SandboxExe);

    /// <summary>Opens a throwaway Windows Sandbox with the folder shared read-only and networking off.</summary>
    public static void OpenSandbox(string folder)
    {
        var wsb = Path.Combine(Path.GetTempPath(), "bouncer-sandbox.wsb");
        File.WriteAllText(wsb, $"""
            <Configuration>
              <Networking>Disable</Networking>
              <MappedFolders>
                <MappedFolder>
                  <HostFolder>{System.Security.SecurityElement.Escape(folder)}</HostFolder>
                  <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\To check</SandboxFolder>
                  <ReadOnly>true</ReadOnly>
                </MappedFolder>
              </MappedFolders>
            </Configuration>
            """);
        Process.Start(new ProcessStartInfo(wsb) { UseShellExecute = true });
    }

    public static (bool ok, string msg) EnableSandbox()
    {
        var (code, _) = Actions.PowerShell("Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All -NoRestart", elevate: true);
        return (code == 0, code == 0 ? "Windows Sandbox is installed. Restart your PC to finish." : "Windows couldn't turn it on. Virtualization may be off in the BIOS.");
    }
}
