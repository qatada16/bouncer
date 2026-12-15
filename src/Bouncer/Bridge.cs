using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace Bouncer;

/// <summary>Routes UI requests ({id, cmd, args}) to the engine and replies ({id, ok, data | error}).</summary>
public sealed class Bridge
{
    readonly Engine _e;
    readonly Func<string?> _pickFolder;
    public Bridge(Engine engine, Func<string?> pickFolder) { _e = engine; _pickFolder = pickFolder; }

    public string Handle(string json)
    {
        var msg = JsonNode.Parse(json)!;
        var id = msg["id"]?.GetValue<int>() ?? 0;
        var cmd = msg["cmd"]?.GetValue<string>() ?? "";
        var a = msg["args"] as JsonObject ?? new JsonObject();
        try
        {
            var data = Run(cmd, a);
            return JsonSerializer.Serialize(new { id, ok = true, data }, Store.Json);
        }
        catch (System.ComponentModel.Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            return JsonSerializer.Serialize(new { id, ok = false, error = "You cancelled the administrator prompt, so nothing changed." }, Store.Json);
        }
        catch (UnauthorizedAccessException)
        {
            return JsonSerializer.Serialize(new { id, ok = false, error = "Windows needs administrator rights for this. Use \"Restart as admin\" and try again." }, Store.Json);
        }
        catch (Exception e)
        {
            return JsonSerializer.Serialize(new { id, ok = false, error = e.Message }, Store.Json);
        }
    }

    static string S(JsonObject a, string k) => a[k]?.GetValue<string>() ?? throw new ArgumentException($"Missing {k}");

    object? Run(string cmd, JsonObject a) => cmd switch
    {
        "state" => _e.State(),
        "processes" => _e.Monitor.Latest.Take(80),
        "stopProcess" => Actions.Stop(a["pid"]!.GetValue<int>()) ? true : throw new UnauthorizedAccessException(),
        "findings" => Store.Findings.Values.OrderByDescending(f => f.Time),
        "findingAction" => _e.FindingAction(S(a, "id"), S(a, "action")),
        "clearHandled" => _e.ClearHandled(),

        "drives" => DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType is DriveType.Fixed or DriveType.Removable)
                     .Select(d => new { name = d.Name, label = d.VolumeLabel, freeGb = d.AvailableFreeSpace / 1_073_741_824, totalGb = d.TotalSize / 1_073_741_824 }),
        "pickFolder" => _pickFolder(),
        "scanStart" => _e.StartScan(S(a, "scope"), a["path"]?.GetValue<string>()),
        "scanCancel" => Do(_e.Scanner.Cancel),

        "watchAdd" => _e.AddWatch(S(a, "path")),
        "watchRemove" => _e.RemoveWatch(S(a, "path")),

        "audit" => new { startup = Audit.Startup(), defender = Audit.Defender(), disabled = Store.Settings.DisabledStartup },
        "startupDisable" => Do(() => Audit.Disable(S(a, "id"))),
        "startupRestore" => Do(() => Audit.RestoreStartup(a["index"]!.GetValue<int>())),
        "removeExclusion" => Audit.RemoveExclusion(S(a, "kind"), S(a, "value")) is var (ok, m) ? new { ok, message = m } : null,

        "quarantine" => Actions.List().OrderByDescending(q => q.When),
        "quarantineRestore" => new { path = Actions.Restore(S(a, "id")) },
        "quarantineDelete" => Do(() => Actions.Delete(S(a, "id"))),
        "quarantineFile" => _e.QuarantinePath(S(a, "path")),

        "sandbox" => new { available = Audit.SandboxAvailable },
        "sandboxOpen" => Do(() => Audit.OpenSandbox(S(a, "path"))),
        "sandboxEnable" => Audit.EnableSandbox() is var (ok2, m2) ? new { ok = ok2, message = m2 } : null,

        "trustRemove" => Do(() => { Store.Settings.Trusted.RemoveAll(t => t.Equals(S(a, "path"), StringComparison.OrdinalIgnoreCase)); Store.Save(); }),
        "setting" => SetSetting(S(a, "key"), a["value"]!),
        "openLocation" => Do(() => Actions.OpenLocation(S(a, "path"))),
        "openWindowsSecurity" => Do(() => System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("windowsdefender:") { UseShellExecute = true })),
        "restartAsAdmin" => Do(() => { Actions.RestartAsAdmin(); _e.RequestExit(); }),
        _ => throw new ArgumentException($"Unknown command {cmd}")
    };

    static object Do(Action act) { act(); return true; }

    object SetSetting(string key, JsonNode value)
    {
        var s = Store.Settings;
        switch (key)
        {
            case "autoStop": s.AutoStop = value.GetValue<bool>(); break;
            case "closeToTray": s.CloseToTray = value.GetValue<bool>(); break;
            case "notifications": s.Notifications = value.GetValue<bool>(); break;
            case "idleMinutes": s.IdleMinutes = Math.Clamp(value.GetValue<int>(), 1, 30); break;
            case "firstRunDone": s.FirstRunDone = value.GetValue<bool>(); break;
            case "startWithWindows":
                s.StartWithWindows = value.GetValue<bool>();
                using (var k = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                    if (s.StartWithWindows) k.SetValue("Bouncer", $"\"{Environment.ProcessPath}\" --tray");
                    else k.DeleteValue("Bouncer", false);
                break;
            default: throw new ArgumentException($"Unknown setting {key}");
        }
        Store.Save();
        return s;
    }
}
