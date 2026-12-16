# Shadowback

Compact Windows security scanner with a Matrix-style terminal UI. One self-installing exe (~145 KB, .NET Framework 4.8, already on Windows 10/11).

## Run it

**Double-click `Shadowback.exe`** in this folder. It asks for admin, then offers to install itself (Program Files, Start menu, desktop shortcut, Apps uninstall entry).

`Shadowback.exe --scan` runs a read-only scan, prints it and exits (no changes).

Windows SmartScreen may say "unknown publisher" because the exe isn't code-signed: choose **More info → Run anyway**.

## What it checks

- Defender, firewall, UAC, RDP, SMBv1, WDigest
- User accounts and Windows updates
- Startup entries for every account, scheduled tasks, services, hidden WMI triggers
- Running programs with outside connections, open ports, hosts file and proxy
- Spyware / remote-tool / adware software and browser extensions
- Data-breach check for the PC's accounts (free XposedOrNot + Pwned Passwords range check)

Fixes are offered one at a time and run only on **Y**. A restore point is made before the first fix, risky items are quarantined (never deleted), and every change is logged and can be undone.

## Folder

| Path | What it is |
|---|---|
| `Shadowback.exe` | The app |
| `src\` | C# source |

## Build

```powershell
cd src
dotnet build -c Release      # real build, asks for admin when run
dotnet build -c Debug        # test build, runs without admin
copy bin\Release\Shadowback.exe ..\
```

## Data

`C:\ProgramData\Shadowback\` holds the undo log (`changes.log`), `Quarantine\`, `Backups\` and `Reports\`.

## License

MIT, © 2026 Tomoroga Cezar-Severus. See [LICENSE](LICENSE).
