# Tetherwire

Tetherwire is a small Windows tray app for using an iPhone's Personal Hotspot over USB.
It reads network frames through libusbK and passes IPv4 packets to Windows through a
Wintun adapter named Tetherwire. It can help when the Apple USB Ethernet driver limits throughput.
Actual speed depends on the phone, cellular network and USB connection.

> **Before you run it**
>
> A successful connection makes the iPhone the preferred Internet route, even
> with Ethernet or Wi-Fi connected. Installing the bundled driver replaces
> Apple's USB networking driver on the matching interface and adds a driver
> certificate to two machine-wide Windows trust stores. See [Windows changes](#windows-changes).

## Requirements

- Windows 10 or 11, x64, with .NET Framework 4.8 and administrator access.
- One unlocked iPhone, a USB data cable and a mobile plan with Personal Hotspot.
  A USB 2 cable, like the one in the iPhone's box, limits the speed to about
  300 Mbit/s. iPhones with a USB 3 port (Pro models since the iPhone 15 Pro)
  go faster with a USB 3 cable.
- The bundled driver targets `USB\VID_05AC&PID_12A8&MI_02`. Pairing goes through
  Apple Mobile Device Service when it runs, otherwise WinUSB on interface 1.
  Other USB hardware IDs are unsupported.

## Quick start

1. Extract the Windows package or [build from source](#build-from-source).
2. On the iPhone, turn on **Settings → Personal Hotspot → Allow Others to Join**.
   Connect the phone by USB and keep it unlocked.
3. Run `Tetherwire.exe` and approve the Windows administrator prompt. Look for
   the icon in the system tray, including the hidden icons menu.
4. If prompted, review the driver changes before accepting. Tap **Trust** on
   the iPhone and enter its passcode if requested. Reconnect the cable if the
   tray asks you to.
5. A green icon and **Connected** indicate that the tunnel is active. Open the
   tray menu to see the current transfer rates.

Choose **Disable** to stop tethering or **Enable** to reconnect. **Exit** closes
the app. Both **Disable** and **Exit** leave the libusbK driver installed.

## Windows changes

| Component | What changes |
| --- | --- |
| USB driver | The installer binds libusbK to network interface 2. It trusts the bundled Zadig catalog certificate in the local machine's Root and Trusted Publishers stores. The [third-party notes](THIRD_PARTY.md) include its thumbprint. |
| USB configuration | If the iPhone network interface is missing, the app may switch the USB configuration and suspend Apple's filter on the iPhone device. If Apple Mobile Device Service is not running or cannot see the iPhone, the app may suspend Apple's filters on the pairing interface. It saves the previous settings and restores them on Disable, Exit and the next start. Reconnecting the cable applies the restored settings. |
| Network | During a session the app adds a low-metric default route and sets `1.1.1.1` and `1.0.0.1` as DNS servers on the virtual adapter. Other adapters stay enabled. More specific routes can still use them. |
| Startup | **Options → Start at sign-in** is optional. It copies the executable to `%ProgramFiles%\Tetherwire` and registers an elevated scheduled task named `Tetherwire`. Toggle it off to remove the task. |
| Local files | Native components are extracted to `%ProgramFiles%\Tetherwire` as needed. Pairing records and logs are stored in `%ProgramData%\Tetherwire`, which only administrators can change. Windows DPAPI protects the host private key. |

The tunnel carries public IPv4 traffic. It rejects private destinations and
tracks connections initiated by the PC. When possible, it also installs an IPv6
default route to reject IPv6 locally so applications can fall back to IPv4.
IPv6-only services may be unreachable.

## Return to Apple's USB driver

With the iPhone connected, choose **Options → Remove iPhone driver...** and
confirm. The app stops tethering, checks the installed driver package and
reports what it removed. It only removes certificate entries it recorded adding.
Unplug and reconnect the phone so Windows can bind the Apple driver if available.
This keeps pairing records and logs on the PC.

## Upgrading from iPhone USB

Tetherwire was called iPhone USB before. On its first start it takes over from
that version without moving or deleting anything:

- It reads pairing records where the old version left them, under
  `%ProgramData%\iPhoneUSB`, so the iPhone does not ask to trust the PC again.
  Like its own records, it uses them only if an administrator wrote them.
- If **Start at sign-in** was on for the same Windows user, it replaces the
  `iPhoneUSB` scheduled task with its own `Tetherwire` task.
- It does not start while the old version is running.
- It still restores the Apple USB settings saved by the old version. **Remove
  iPhone driver...** also removes the certificate entries the old version
  recorded adding in `%ProgramFiles%\iPhoneUSB\driver`.

Keep `%ProgramFiles%\iPhoneUSB` until you remove the driver, and keep
`%ProgramData%\iPhoneUSB` while you need its pairing records. The old log folder
`%LOCALAPPDATA%\iPhoneUSB` is no longer used.

## Troubleshooting

- **Missing driver** — Open the tray menu and choose **Install iPhone driver...**
  if available. If interface 1 is missing or lacks WinUSB, check Windows Update
  for iPhone drivers.
- **Turn on Personal Hotspot** — The iPhone is connected but its hotspot is off.
  Turn on **Allow Others to Join**. Tetherwire tries again every 5 seconds for a
  minute, then every 30 seconds.
- **Hotspot unavailable** — Unlock the phone, check Personal Hotspot and reconnect
  the cable. Disconnect any Wi-Fi or Bluetooth connection to the same hotspot.
- **Apple Devices cannot see the iPhone** — Make sure Apple Mobile Device Service
  is running. Otherwise choose **Disable**, then reconnect the cable. To use Apple's USB networking again, follow the removal steps above.
- **Still stuck** — Choose **Options → Open log**. The log lives at
  `%ProgramData%\Tetherwire\logs\Tetherwire.log`. Redact device IDs and personal
  paths before sharing excerpts. Never upload pairing records.

## Build from source

On Windows, run this from the repository root in PowerShell. The script uses
the C# compiler included with .NET Framework. No Visual Studio installation is required.

```powershell
.\build.cmd
```

On Linux or WSL, run `sh build.sh` with Docker, `curl`, `sha256sum` and Python 3.
The first build downloads the .NET Framework 4.8 reference assemblies from
NuGet, verifies the archive's SHA-256 digest and uses the `mono:6.12` image.

Both scripts read `build.rsp` and produce `bin/Tetherwire.exe` for Windows x64.
Building the application runs no driver installer and changes no network settings.

Run `.\build.cmd test` on Windows to check TCP acknowledgements, USB frame parsing,
packet filtering and certificate matching offline. No phone or elevation is required.

## Project layout

- `src/Tray.cs` and `DeviceMonitor.cs` handle startup, tray controls and reconnection.
- `src/Usb*.cs` and `Pairing*.cs` handle USB access, mode switching and device trust.
- `src/Session.cs` connects the packet processing code in `Protocol.cs`,
  `PacketFilter.cs` and `AckBatch.cs` to `Tunnel.cs` and `Routes.cs`.
- `src/Setup.cs` manages native files, driver installation, startup and logging.
- `vendor/` contains the embedded dependencies and [third-party notices](THIRD_PARTY.md).
