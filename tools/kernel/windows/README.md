# Windows drivers

| Driver | Used for | Service |
| --- | --- | --- |
| [`adtp-ftcp/`](adtp-ftcp): `ftcp-win.sys` | `adtp-ftcp`, if WinDivert is missing or does not work | `CaliboxFtcp` |
| [`tcp-cc/`](tcp-cc): `tcp-cc-win.sys` | `tcp-congestion` of outbounds | `CaliboxCc` |

`calibox-core.exe` uses a driver if the configuration needs it and the file lies next to the program. It loads the driver by itself, which takes an administrator. Only administrators can open the drivers.

Neither has a signature from Microsoft. Windows only loads them in test mode, so they are not part of the release packages.

## Building

With MinGW-w64 on Linux:

```sh
make -C adtp-ftcp
make -C tcp-cc
./update-hashes.py
```

`calibox-core` only loads the builds whose hashes are in [`drivers.sha256`](drivers.sha256), which is compiled into it. Otherwise anybody who can write to its directory could have their own driver loaded. So rebuild `calibox-core` after `update-hashes.py` changed that file.

The same source and the same compiler always result in the same file. The hashes in the repository are from GCC 16.2.0 and Binutils 2.47. Other versions result in other hashes.

## Signing

The hashes leave out the signature, so sign the drivers with a certificate of your own. For a test certificate that the computer trusts:

```powershell
bcdedit /set testsigning on   # once, then restart. Secure Boot has to be off
Set-AuthenticodeSignature ftcp-win.sys, tcp-cc-win.sys -Certificate $cert -HashAlgorithm SHA256
```
