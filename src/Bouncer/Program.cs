namespace Bouncer;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Contains("--selftest")) return SelfTest.Run();

        // One Bouncer at a time: a second launch just brings the first window forward.
        using var mutex = new Mutex(true, @"Local\Bouncer.SingleInstance", out bool first);
        using var showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\Bouncer.Show");
        if (!first) { showSignal.Set(); return 0; }

        Store.Load();
        // the installer may have set the startup entry, so the switch shows what is really there
        using (var run = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
            Store.Settings.StartWithWindows = run?.GetValue("Bouncer") != null;
        ApplicationConfiguration.Initialize();
        using var engine = new Engine();
        using var form = new MainForm(engine, startHidden: args.Contains("--tray"));
        ThreadPool.RegisterWaitForSingleObject(showSignal, (_, _) => form.ShowFromTray(), null, -1, false);
        Application.Run(form);
        return 0;
    }
}
