using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace Bouncer;

/// <summary>Thin wrappers over the Windows APIs Bouncer needs. Nothing here keeps state except small caches.</summary>
static class Native
{
    // ---------- idle time ----------
    [StructLayout(LayoutKind.Sequential)] struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
    [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

    public static int IdleSeconds()
    {
        var li = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
        return GetLastInputInfo(ref li) ? (int)((uint)Environment.TickCount - li.dwTime) / 1000 : 0;
    }

    // ---------- process image path (works for most elevated processes too) ----------
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);

    public static string? ProcessPath(int pid)
    {
        IntPtr h = OpenProcess(0x1000 /* QUERY_LIMITED_INFORMATION */, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024); int size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally { CloseHandle(h); }
    }

    // ---------- Authenticode signature (WinVerifyTrust) ----------
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WINTRUST_FILE_INFO { public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }
    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_DATA
    {
        public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice;
        public uint fdwRevocationChecks; public uint dwUnionChoice; public IntPtr pFile; public uint dwStateAction;
        public IntPtr hWVTStateData; public IntPtr pwszURLReference; public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
    }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref WINTRUST_DATA data);
    static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    static readonly ConcurrentDictionary<string, (DateTime stamp, bool ok)> SigCache = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>True when the file carries a valid embedded signature. Cached per path + write time.</summary>
    public static bool IsSigned(string path)
    {
        // shortcut: Windows' own files are catalog-signed (not embedded) and owned by TrustedInstaller, so count them as signed;
        // add CryptCATAdmin catalog lookup if catalog-signed apps outside C:\Windows cause false alarms
        if (Detection.UnderWindows(path)) return true;
        DateTime stamp;
        try { stamp = File.GetLastWriteTimeUtc(path); } catch { return false; }
        if (SigCache.TryGetValue(path, out var c) && c.stamp == stamp) return c.ok;
        bool ok = Verify(path);
        SigCache[path] = (stamp, ok);
        return ok;
    }

    static bool Verify(string path)
    {
        var fi = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fi, pFile, false);
            var wd = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(), dwUIChoice = 2 /* none */, fdwRevocationChecks = 0,
                dwUnionChoice = 1 /* file */, pFile = pFile, dwStateAction = 0, dwProvFlags = 0x1000 /* cache-only url retrieval */
            };
            return WinVerifyTrust(new IntPtr(-1), GenericVerifyV2, ref wd) == 0;
        }
        finally { Marshal.FreeHGlobal(pFile); }
    }

    // ---------- TCP connections with owning PID ----------
    [DllImport("iphlpapi.dll", SetLastError = true)]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int tableClass, uint reserved);

    public record TcpConn(int Pid, IPAddress Remote, int RemotePort, int State);

    /// <summary>IPv4 TCP connections (TCP_TABLE_OWNER_PID_ALL). State 5 = established.</summary>
    public static List<TcpConn> TcpConnections()
    {
        var list = new List<TcpConn>();
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0);
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, 2, 5, 0) != 0) return list;
            int n = Marshal.ReadInt32(buf);
            IntPtr row = buf + 4;
            for (int i = 0; i < n; i++, row += 24)
            {
                int state = Marshal.ReadInt32(row);
                uint remAddr = (uint)Marshal.ReadInt32(row + 12);
                int remPort = (Marshal.ReadByte(row + 16) << 8) | Marshal.ReadByte(row + 17);
                int pid = Marshal.ReadInt32(row + 20);
                list.Add(new TcpConn(pid, new IPAddress(remAddr), remPort, state));
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return list;
    }

    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
}

/// <summary>Antimalware Scan Interface: asks the installed antivirus (normally Microsoft Defender) to judge a buffer.</summary>
public sealed class Amsi : IDisposable
{
    [DllImport("amsi.dll", CharSet = CharSet.Unicode)] static extern int AmsiInitialize(string appName, out IntPtr ctx);
    [DllImport("amsi.dll")] static extern void AmsiUninitialize(IntPtr ctx);
    [DllImport("amsi.dll")] static extern int AmsiOpenSession(IntPtr ctx, out IntPtr session);
    [DllImport("amsi.dll")] static extern void AmsiCloseSession(IntPtr ctx, IntPtr session);
    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    static extern int AmsiScanBuffer(IntPtr ctx, byte[] buffer, uint length, string contentName, IntPtr session, out int result);

    readonly IntPtr _ctx;
    readonly object _lock = new();
    public bool Available { get; }

    public Amsi()
    {
        try { Available = AmsiInitialize("Bouncer", out _ctx) == 0; } catch { Available = false; }
    }

    /// <summary>Returns true when the antivirus flags the content as malicious (AMSI_RESULT_DETECTED = 32768).</summary>
    public bool IsMalicious(byte[] data, string name)
    {
        if (!Available) return false;
        lock (_lock) // shortcut: one scan at a time, fine because file reads dominate; parallelise if scans get slow
        {
            AmsiOpenSession(_ctx, out var session);
            try { return AmsiScanBuffer(_ctx, data, (uint)data.Length, name, session, out int r) == 0 && r >= 32768; }
            finally { AmsiCloseSession(_ctx, session); }
        }
    }

    public void Dispose() { if (Available) AmsiUninitialize(_ctx); }
}
