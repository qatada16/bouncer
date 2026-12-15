using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Bouncer;

/// <summary>The window: a WebView2 showing ui/index.html, plus the tray icon that keeps Bouncer watching when closed.</summary>
public sealed class MainForm : Form
{
    readonly WebView2 _web = new() { Dock = DockStyle.Fill, DefaultBackgroundColor = Color.FromArgb(0x14, 0x11, 0x0F) };
    readonly NotifyIcon _tray;
    readonly Engine _engine;
    readonly Bridge _bridge;
    bool _reallyExit, _ready;

    public MainForm(Engine engine, bool startHidden)
    {
        _engine = engine;
        Text = "Bouncer";
        Icon = Icon.ExtractAssociatedIcon(Environment.ProcessPath!);
        MinimumSize = new Size(960, 640);
        Size = new Size(1180, 780);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(0x14, 0x11, 0x0F);
        Controls.Add(_web);

        _bridge = new Bridge(engine, PickFolder);
        _tray = new NotifyIcon { Icon = Icon, Text = "Bouncer is watching", Visible = true };
        _tray.ContextMenuStrip = new ContextMenuStrip();
        _tray.ContextMenuStrip.Items.Add("Open Bouncer", null, (_, _) => ShowFromTray());
        _tray.ContextMenuStrip.Items.Add("Quick scan", null, (_, _) => { ShowFromTray(); Post("command", "quickScan"); });
        _tray.ContextMenuStrip.Items.Add(new ToolStripSeparator());
        _tray.ContextMenuStrip.Items.Add("Quit Bouncer", null, (_, _) => { _reallyExit = true; Close(); });
        _tray.DoubleClick += (_, _) => ShowFromTray();
        _tray.BalloonTipClicked += (_, _) => { ShowFromTray(); Post("command", "showAlerts"); };

        engine.Post = Post;
        engine.Notify = f =>
        {
            if (!Store.Settings.Notifications) return;
            BeginInvoke(() => _tray.ShowBalloonTip(8000, f.Title, string.IsNullOrEmpty(f.Advice) ? f.Why : f.Advice,
                f.Severity == "danger" ? ToolTipIcon.Error : ToolTipIcon.Warning));
        };
        engine.RequestExit = () => BeginInvoke(() => { _reallyExit = true; Close(); });

        if (startHidden) { WindowState = FormWindowState.Minimized; ShowInTaskbar = false; }
        Load += async (_, _) => await InitWebAsync();
        if (startHidden) Shown += (_, _) => Hide();
    }

    async Task InitWebAsync()
    {
        try
        {
            var env = await CoreWebView2Environment.CreateAsync(null, Path.Combine(Store.Dir, "WebView2"));
            await _web.EnsureCoreWebView2Async(env);
        }
        catch (WebView2RuntimeNotFoundException)
        {
            if (MessageBox.Show("Bouncer needs the Microsoft Edge WebView2 Runtime, which is missing on this PC.\n\nOpen the free download page now?",
                    "Bouncer", MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("https://developer.microsoft.com/microsoft-edge/webview2/") { UseShellExecute = true });
            _reallyExit = true; Close();
            return;
        }
        var core = _web.CoreWebView2;
        core.Settings.AreDevToolsEnabled = System.Diagnostics.Debugger.IsAttached;
        core.Settings.AreDefaultContextMenusEnabled = false;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.IsZoomControlEnabled = true; // Ctrl +/- keeps working for people who need bigger text
        var ui = Path.Combine(AppContext.BaseDirectory, "ui");
        core.SetVirtualHostNameToFolderMapping("bouncer.local", ui, CoreWebView2HostResourceAccessKind.DenyCors);
        core.NewWindowRequested += (_, e) => { e.Handled = true; System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(e.Uri) { UseShellExecute = true }); };
        core.WebMessageReceived += async (_, e) =>
        {
            var json = e.WebMessageAsJson;
            var reply = await Task.Run(() => _bridge.Handle(json)); // engine work never blocks the window
            core.PostWebMessageAsJson(reply);
        };
        core.NavigationCompleted += (_, _) => _ready = true;
        core.Navigate("https://bouncer.local/index.html");
    }

    void Post(string evt, object? data)
    {
        if (!_ready || IsDisposed) return;
        var json = JsonSerializer.Serialize(new { @event = evt, data }, Store.Json);
        try { BeginInvoke(() => { if (_web.CoreWebView2 != null) _web.CoreWebView2.PostWebMessageAsJson(json); }); } catch (InvalidOperationException) { }
    }

    string? PickFolder()
    {
        string? result = null;
        Invoke(() =>
        {
            using var dlg = new FolderBrowserDialog { Description = "Choose a folder for Bouncer", UseDescriptionForTitle = true, ShowNewFolderButton = false };
            if (dlg.ShowDialog(this) == DialogResult.OK) result = dlg.SelectedPath;
        });
        return result;
    }

    public void ShowFromTray()
    {
        if (InvokeRequired) { BeginInvoke(ShowFromTray); return; }
        ShowInTaskbar = true;
        Show();
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        Activate();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_reallyExit && Store.Settings.CloseToTray && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            if (!Store.Settings.FirstRunDone || _tray.Tag == null)
            {
                _tray.Tag = "told";
                _tray.ShowBalloonTip(4000, "Bouncer is still watching", "It keeps an eye on things from the tray. Right-click the icon to quit.", ToolTipIcon.Info);
            }
            return;
        }
        _tray.Visible = false;
        _tray.Dispose();
        base.OnFormClosing(e);
    }
}
