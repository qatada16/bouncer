using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace Bouncer;

public record QuarantineItem(string Id, string OriginalPath, string Sha256, long Size, DateTime When, string Reason);

/// <summary>What the user can do about a finding. Quarantine is reversible; nothing here deletes without asking.</summary>
public static class Actions
{
    static readonly string QDir = Path.Combine(Store.Dir, "Quarantine");
    static readonly string QIndex = Path.Combine(QDir, "index.json");
    const byte Key = 0xA5; // scrambles stored files so they can't run and the antivirus doesn't keep re-flagging them

    public static bool Stop(int pid)
    {
        try { using var p = Process.GetProcessById(pid); p.Kill(entireProcessTree: true); p.WaitForExit(3000); return true; }
        catch (ArgumentException) { return true; } // already gone
        catch { return false; }                    // usually: needs admin
    }

    /// <summary>Stops every process running from <paramref name="path"/>, then moves the file into quarantine.</summary>
    public static QuarantineItem Quarantine(string path, string reason)
    {
        foreach (var p in Process.GetProcesses())
            using (p)
                if (string.Equals(Native.ProcessPath(p.Id), path, StringComparison.OrdinalIgnoreCase)) Stop(p.Id);

        Directory.CreateDirectory(QDir);
        var bytes = File.ReadAllBytes(path);
        var item = new QuarantineItem(Guid.NewGuid().ToString("N")[..12], path, Convert.ToHexString(SHA256.HashData(bytes)),
            bytes.Length, DateTime.Now, reason);
        for (int i = 0; i < bytes.Length; i++) bytes[i] ^= Key;
        File.WriteAllBytes(Path.Combine(QDir, item.Id + ".bin"), bytes);
        File.Delete(path); // only after the scrambled copy is safely written
        var list = List(); list.Add(item); SaveIndex(list);
        return item;
    }

    public static string Restore(string id)
    {
        var list = List();
        var item = list.First(q => q.Id == id);
        var bin = Path.Combine(QDir, id + ".bin");
        var bytes = File.ReadAllBytes(bin);
        for (int i = 0; i < bytes.Length; i++) bytes[i] ^= Key;
        var target = item.OriginalPath;
        if (File.Exists(target)) target = Path.Combine(Path.GetDirectoryName(target)!, Path.GetFileNameWithoutExtension(target) + " (restored)" + Path.GetExtension(target));
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        File.WriteAllBytes(target, bytes);
        File.Delete(bin);
        list.Remove(item); SaveIndex(list);
        if (!Store.Settings.Trusted.Contains(target, StringComparer.OrdinalIgnoreCase)) Store.Settings.Trusted.Add(target);
        Store.Save();
        return target;
    }

    public static void Delete(string id)
    {
        var list = List();
        var item = list.First(q => q.Id == id);
        File.Delete(Path.Combine(QDir, id + ".bin"));
        list.Remove(item); SaveIndex(list);
    }

    public static List<QuarantineItem> List()
    {
        try { return File.Exists(QIndex) ? JsonSerializer.Deserialize<List<QuarantineItem>>(File.ReadAllText(QIndex), Store.Json) ?? [] : []; }
        catch { return []; }
    }

    static void SaveIndex(List<QuarantineItem> list)
    {
        Directory.CreateDirectory(QDir);
        File.WriteAllText(QIndex + ".tmp", JsonSerializer.Serialize(list, Store.Json));
        File.Move(QIndex + ".tmp", QIndex, true);
    }

    public static void OpenLocation(string path)
    {
        if (File.Exists(path)) Process.Start("explorer.exe", $"/select,\"{path}\"");
        else if (Directory.Exists(path)) Process.Start("explorer.exe", $"\"{path}\"");
    }

    public static void RestartAsAdmin(string args = "")
    {
        Process.Start(new ProcessStartInfo(Environment.ProcessPath!, args) { UseShellExecute = true, Verb = "runas" });
    }

    /// <summary>Runs a PowerShell command and returns (exitCode, output). Used for Defender settings and Windows features.</summary>
    public static (int code, string output) PowerShell(string command, bool elevate = false)
    {
        var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(command)); // avoids all quoting pitfalls
        var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}")
        { CreateNoWindow = true, UseShellExecute = elevate, WindowStyle = ProcessWindowStyle.Hidden };
        if (elevate) psi.Verb = "runas";
        else { psi.RedirectStandardOutput = true; psi.RedirectStandardError = true; }
        using var p = Process.Start(psi)!;
        string output = elevate ? "" : p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit(120_000);
        return (p.ExitCode, output.Trim());
    }
}
