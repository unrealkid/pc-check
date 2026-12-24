# PC Check

Is someone else controlling this computer? Is a hidden miner working on it? PC Check looks at a Windows computer and answers in plain words: what it found, what that means and what to do about it.

It only looks. It deletes nothing, changes no settings unless you ask, and sends nothing about your computer anywhere.

![PC Check after a full check](docs/report.png)

## What it looks at

37 checks, usually done in under a minute:

- **Remote control.** Who is connected right now, 40 known remote access programs (AnyDesk, TeamViewer, RustDesk, Remote Utilities and others), Remote Desktop and hidden viewing of the screen, open ways in, network sign-ins and password guessing, programs that can move the mouse.
- **Miners.** Known and renamed miners, connections to mining pools, load that appears only while you are away, drivers that miners bring with them.
- **Programs and startup.** Programs posing as Windows, hidden processes, code injected into other programs, startup apps, scheduled tasks, services, WMI subscriptions, replaced system files, commands pasted into the Run box.
- **Windows protection.** Antivirus, its exclusions and what it has caught, firewall, redirected websites, proxy, forced browser extensions, accounts.
- **Traces and logs.** Programs that have already closed, cleared logs, new services and users, camera and microphone, when the computer was turned on.
- **New since earlier checks.** What has been added to startup, services, programs and accounts since last time.
- **Watching.** What happened while you were not at the computer.

Every finding says how serious it is:

| Mark | Meaning |
| --- | --- |
| Danger | This is what viruses, miners and outside control look like |
| Check this | Ordinary programs do this too, what matters is whether you recognise it |
| Good to know | Nothing wrong, just useful |
| Clear | Looked, nothing suspicious |
| Not checked | Windows did not let it look, the line says why |

## Install

Windows 10 (version 1903 or newer) or Windows 11. Nothing else is needed.

1. Download `PcCheck-Setup-….exe` from [Releases](https://github.com/unrealkid/pc-check/releases/latest).
2. Windows may say that the publisher is unknown: the program has no paid digital signature. Choose "More info", then "Run anyway". How to make sure the file is genuine is described [below](#is-the-file-genuine).
3. Choose the language and press "Install".

The installer puts the program in `Program Files`, where only an administrator can replace it. That is the safer place for a full check, which runs with administrator rights.

To check someone else's computer without installing anything, take `PcCheck-….zip`: `PcCheck.exe` from it runs from any folder or a USB drive.

![Choosing the language in the installer](docs/setup.png)

## Use

1. Press "Start full check" and agree to the request for administrator rights. Without them some of the checks are skipped, and the report says which.
2. Start with the red lines, then the yellow ones.
3. If a yellow line is about a program you know and trust, press "I know this" and it will not distract you next time. The warning comes back by itself if the file, the launch command or the list of exclusions changes. Dangerous findings, remote access, protection that is off and suspicious commands cannot be hidden.
4. Check again in a few days: "What has changed" at the top shows what was added since.

### Watching

A check sees only what is happening now. A miner that turns on when you leave and an outside connection that lasts a minute are caught by watching. Turn it on with the "Watching" button or in the installer: an icon appears near the clock, and the program tells you only about strange things, not about every program that opens.

The log is kept for 14 days and only on this computer. Passwords and keys in recorded commands are replaced with asterisks when the program recognises them, but show the log only to people you trust.

### What happened on the computer

A history of the last days gathered from the Windows logs, traces of launches and the watch log: when the computer was turned on, who signed in, what was installed, when protection was turned off, what started while nobody was there.

![What happened on the computer](docs/history.png)

## Updates

When a new version is out, a line with an "Update" button appears in the program. It downloads the archive from this repository, compares its SHA-256 with the one GitHub publishes, checks the product and version of the program inside and only then replaces itself. If anything does not match, the old version stays.

These checks protect against a damaged or swapped download. They do not protect against someone taking over this GitHub account: by updating you trust it, as with any program that updates itself.

## What goes over the network

When it opens, the program asks GitHub for the number of the latest version, and downloads an update only when you press the button. The request says nothing about your computer, and it can be turned off in the settings. The button "Check on VirusTotal" opens a website in your browser and passes on the fingerprint of the file, not the file.

## What it cannot do

- It does not scan every file on the disks, that is the job of an antivirus. It looks at what is running, hiding or starting by itself, traces of recently closed programs, remote access, protection settings and Windows logs.
- A well-hidden virus can deceive any program that runs inside Windows. If you have serious suspicions, press "Offline scan": Microsoft Defender will check the computer before Windows starts.
- Watching looks every two seconds and works without administrator rights, so it may miss something that lived for less and cannot see the commands of system services.
- A clean result is not a guarantee.

## What it keeps

| Folder | Contents |
| --- | --- |
| `%LOCALAPPDATA%\PcCheck` | Settings, the watch log, the list for comparison and the "I know this" marks of the ordinary check |
| `%ProgramData%\PcCheck` | The list for comparison and the marks of the full check. Only an administrator can change them, so that a virus cannot add itself |

Uninstall it in Windows settings, "Installed apps". The uninstaller asks whether to remove these records too.

## Languages

All 24 official languages of the European Union, Russian, Ukrainian and Kazakh. Each translation was checked a second time against the original, but not yet by native speakers. Names of Windows pages follow Windows itself where that could be confirmed, so in some languages a name may differ a little from what you see on the screen. If something sounds wrong, open an issue or correct the file in [`src/Lang`](src/Lang): these are ordinary `.po` files.

## Is the file genuine

Release files are built by GitHub Actions from the source in this repository, and GitHub signs a record of that. With the [GitHub CLI](https://cli.github.com):

```powershell
gh attestation verify PcCheck-Setup-2.0.0.exe --repo unrealkid/pc-check
```

## Build it yourself

You need the .NET SDK. The program is built for .NET Framework 4.8, which is part of Windows, and uses no third-party packages.

```powershell
dotnet build src/PcCheck.csproj -c Release
dotnet test tests/PcCheck.Tests.csproj -c Release
```

The result is `src/bin/Release/net48/PcCheck.exe`.

| Argument | What it does |
| --- | --- |
| `--report "C:\report.txt"` | Checks without a window and writes a report. Exit codes: 0 written, 2 no path given, 3 could not write, 4 written, but the list for the next comparison was not saved |
| `--language de` | Language for this run |
| `--watch` | Watching without the main window |
| `--setup`, `--uninstall`, `--update` | Installer windows |

`src/Collect` reads Windows, `src/Checks` judges what was read, `src/Watch` watches, `src/Setup` installs and updates, `src/Ui` shows. Rules and lists of programs are in `src/Checks`, and the tests try them on invented computers.

## License

[MIT](LICENSE)
