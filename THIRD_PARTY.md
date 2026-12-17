# Third-party components

The Windows executable embeds the following native components. Their upstream
licenses and notices apply to those components.

## Wintun

The x64 DLL comes from [Wintun 0.14.1](https://www.wintun.net/builds/wintun-0.14.1.zip)
by WireGuard LLC. See the [Prebuilt Binaries License](vendor/wintun/wintun-LICENSE.txt).
The app verifies the DLL before loading it.

SHA-256 of `wintun.dll`

`E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`

## USB driver package

The device-specific INF and catalog were generated with
[Zadig](https://zadig.akeo.ie/) for `USB\VID_05AC&PID_12A8&MI_02`.
The catalog uses a libwdi-generated certificate. Apple did not sign this package.

SHA-1 thumbprint of the catalog signer

`57CED231E8C7D9A893B3C46B8FD2FA390F227ED9`

Keep the INF, catalog and native files together and byte-for-byte unchanged.
The versions below come from the supplied files.

| Component | Files | Source and notices |
| --- | --- | --- |
| libusbK | `libusbK.dll` and `libusbK_x86.dll` (3.1.0.0), `libusbK.sys` (3.0.7.0) | [Upstream releases](https://github.com/mcuee/libusbk/releases), [authors](vendor/licenses/AUTHORS-libusbK.txt), [BSD terms](vendor/licenses/LICENSE-bsd.txt) |
| libusb-win32 | `libusb0.dll` and `libusb0_x86.dll` (1.4.0.0) | [Upstream source](https://github.com/mcuee/libusb-win32/tree/release_1.4.0.0), [authors](vendor/licenses/AUTHORS-libusb0.txt), [LGPL terms](vendor/licenses/libusb-win32-LGPL.txt) |

The [libusbK license directory](https://github.com/mcuee/libusbk/tree/V3.1.0.0/libusbK/license)
also supplies the [GPL v3](vendor/licenses/LICENSE-gpl3.txt) and
[LGPL v3](vendor/licenses/LICENSE-lgpl3.txt) texts included here.
