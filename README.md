<p align="center"><img src="assets/logo-256.png" width="96" alt=""></p>

<h1 align="center">Bouncer</h1>

<p align="center"><b>Keeps hidden miners and bots out of your gaming PC.</b><br>
Watches what runs, checks every file your game installers unpack, and tells you in plain words what to do.</p>

<p align="center"><img src="docs/img/home.png" width="820" alt="Bouncer's home screen showing two warnings: a fake svchost.exe and a program using the graphics card while the user is away"></p>

## Why

Repacks and installers from unofficial sources sometimes carry a passenger: a crypto-miner that quietly burns your CPU or GPU when you step away, or a bot that hides under a Windows name. Your antivirus catches known files, but miners are often new builds, renamed, or added to the antivirus's exclusion list.

Bouncer watches for the **behaviour** of those tricks, and uses Microsoft Defender's engine for the files themselves.

## Download

**[⬇ Download Bouncer for Windows](https://github.com/qatada16/bouncer/releases/latest/download/Bouncer-Setup.exe)** (Windows 10 / 11, 64-bit, free)

Prefer no installer? Get **[Bouncer-Portable.zip](https://github.com/qatada16/bouncer/releases/latest/download/Bouncer-Portable.zip)**, unzip anywhere and run `Bouncer.exe`.

> **"Windows protected your PC"?** Bouncer isn't code-signed yet (certificates cost money), so SmartScreen warns about any new app. Click **More info → Run anyway**. You can compare the file with `SHA256SUMS.txt` on the [release page](https://github.com/qatada16/bouncer/releases/latest), or build it yourself from this source.

## How to use it

1. **Add your game folders.** Pick the folder you install or unzip games into. Every new program that lands there is checked straight away, even halfway through an install.
2. **Press "Check my PC".** A quick check covers your game folders, Downloads, Temp, startup items and every running program. You can also check one folder, one drive, or everything.
3. **Do what the card says.** Each warning tells you what the thing is, why it's suspicious and the one action to take. Quarantine can always be undone.

Bouncer keeps watching from the tray after you close the window.

## What it looks for

| Sign | Why it matters |
|---|---|
| A Windows process name (`svchost.exe`, `csrss.exe`, `explorer.exe`…) running from outside `C:\Windows` | The classic way to hide in Task Manager |
| Mining settings in a program's command line, or a connection to a mining-pool port | That's a miner, whatever its name |
| An unsigned, windowless program using your CPU or GPU hard **while you're away** | Hidden miners wait until you're idle |
| Programs posing as documents (`Readme.pdf.exe`) and hidden "system" programs outside Windows | Disguises meant to get a double-click |
| Files Microsoft Defender's engine recognises as malware | Checked one by one with real progress |
| Unsigned programs that start with Windows from a user folder | How miners survive a restart |
| **Defender exclusions** you didn't add | How miners stop your antivirus from looking |

<p align="center"><img src="docs/img/live.png" width="49%" alt="Live watch: every running program with CPU, GPU and publisher signature"> <img src="docs/img/spots.png" width="49%" alt="Startup and hiding spots: Defender status, exclusions and programs that start with Windows"></p>

## Try installers in a sandbox first

For an installer you don't fully trust, use **Try in Sandbox** on a game folder. It opens **Windows Sandbox** (built into Windows 10/11 Pro), a throwaway copy of Windows with the folder shared read-only and the internet off. If the game works there and Bouncer stays quiet, install it for real. Bouncer can switch Windows Sandbox on for you (needs admin and a restart).

## What it doesn't do

- **It doesn't replace your antivirus.** It works alongside Microsoft Defender and uses its engine. Keep real-time protection on, and switch it back on straight after an install if you had to turn it off.
- **It doesn't delete anything by itself.** "Stop obvious threats automatically" is off by default, and even then Bouncer only stops programs; files go to a reversible quarantine.
- **It doesn't upload anything.** Everything stays on your PC in `%LocalAppData%\Bouncer`.
- No tool catches everything. A clean result means "nothing known or suspicious", not a guarantee.

## Build from source

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```powershell
git clone https://github.com/qatada16/bouncer
cd bouncer
dotnet run --project src/Bouncer
```

`Bouncer.exe --selftest` runs the built-in checks. The UI is plain HTML/CSS/JS in `src/Bouncer/ui`: open `index.html` through any local web server to preview it with fake data.

Releases are built by GitHub Actions: pushing a `v*` tag publishes a self-contained build, the installer (Inno Setup) and the portable zip.

## License

[MIT](LICENSE). Fonts: Big Shoulders Display and Atkinson Hyperlegible, both under the SIL Open Font License.
