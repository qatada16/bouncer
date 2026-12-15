using System.Text;

namespace Bouncer;

/// <summary>`Bouncer.exe --selftest`: exercises every engine piece without the window. Exit code 0 = all good.</summary>
static class SelfTest
{
    static int _fail;

    // GitHub's build machines run without an active antivirus, so Defender-backed checks can only be skipped there
    static readonly bool OnCi = Environment.GetEnvironmentVariable("CI") == "true";

    static void Check(string name, bool ok, string detail = "", bool needsAv = false)
    {
        bool skip = !ok && needsAv && OnCi;
        Console.WriteLine($"{(ok ? "PASS" : skip ? "SKIP" : "FAIL")}  {name}{(detail.Length > 0 ? "  - " + detail : "")}");
        if (!ok && !skip) _fail++;
    }

    public static int Run()
    {
        AttachConsole(-1);
        Store.Load();

        // Rules
        Check("double extension is flagged", Detection.CheckFileTraits(@"C:\x\photo.jpg.exe", "test")?.Severity == "danger");
        Check("miner name is flagged", Detection.CheckFileTraits(@"C:\x\xmrig.exe", "test")?.Kind == "suspicious-file");
        Check("normal game exe is not flagged", Detection.CheckFileTraits(@"C:\Games\GTA\gta-sa.exe", "test") == null);
        Check("miner command line matches", Detection.MinerWords().IsMatch("svc.exe -o stratum+tcp://pool.example:3333 --donate-level 1"));
        Check("plain command line does not match", !Detection.MinerWords().IsMatch("\"C:\\Program Files\\Steam\\steam.exe\" -silent"));
        Check("exe parsed from quoted command", Audit.ExeFromCommand("\"C:\\Windows\\System32\\notepad.exe\" /a") == @"C:\Windows\System32\notepad.exe");
        Check("system impostor rule: real path under Windows", Detection.UnderWindows(@"C:\Windows\System32\svchost.exe"));
        Check("system impostor rule: fake path outside Windows", !Detection.UnderWindows(@"C:\Users\me\AppData\Roaming\svchost.exe"));
        Check("Windows Temp does not count as Windows", !Detection.UnderWindows(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp", "svchost.exe")));

        // Windows APIs
        Check("signature: dotnet host is signed", Native.IsSigned(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe")));
        var tmp = Path.Combine(Path.GetTempPath(), "bouncer-selftest.exe");
        File.WriteAllBytes(tmp, [0x4D, 0x5A, 0, 0]);
        Check("signature: random file is unsigned", !Native.IsSigned(tmp));
        Check("process path lookup", Native.ProcessPath(Environment.ProcessId)?.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) == true);
        Check("tcp table readable", Native.TcpConnections() is not null);
        Check("idle time readable", Native.IdleSeconds() >= 0);

        // Antivirus via AMSI. EICAR is the industry's harmless test string; it never touches the disk here.
        using var amsi = new Amsi();
        Check("AMSI available", amsi.Available, needsAv: true);
        if (amsi.Available)
        {
            // split so the source file and the built .exe never contain the test string in one piece
            var eicar = Encoding.ASCII.GetBytes(string.Concat("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"));
            Check("AMSI flags the EICAR test string", amsi.IsMalicious(eicar, "eicar-selftest"), needsAv: true);
            Check("AMSI passes clean text", !amsi.IsMalicious(Encoding.ASCII.GetBytes("hello from bouncer"), "clean-selftest"));
        }

        // Quarantine round trip on a harmless file
        var victim = Path.Combine(Path.GetTempPath(), "bouncer-quarantine-test.txt");
        File.WriteAllText(victim, "quarantine me");
        var item = Actions.Quarantine(victim, "self test");
        Check("quarantine removes the file", !File.Exists(victim));
        var restored = Actions.Restore(item.Id);
        Check("restore brings it back intact", File.ReadAllText(restored) == "quarantine me");
        File.Delete(restored);
        Store.Settings.Trusted.Remove(restored); Store.Save();
        File.Delete(tmp);

        // Audits (read-only)
        var startup = Audit.Startup();
        Check("startup audit runs", startup != null, $"{startup?.Count} entries");
        var def = Audit.Defender();
        Check("defender status readable", def.Available, def.Available ? $"real-time {(def.RealTime ? "on" : "off")}" : def.ExclusionsNote ?? "", needsAv: true);

        Console.WriteLine(_fail == 0 ? "ALL PASSED" : $"{_fail} FAILED");
        return _fail == 0 ? 0 : 1;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool AttachConsole(int pid);
}
