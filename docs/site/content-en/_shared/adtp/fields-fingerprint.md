**`fingerprint`**: `string`

Who writes the client's opening, which is the ClientHello and its datagrams. The default is `basic`. The server needs neither a setting nor an update.

- `basic`: calibox-core imitates Chrome.
- `cronet`: libcronet, the network library of Chromium. It changes with the version of the library. It still differs from the desktop Chrome of the same version: for example, it has no trust anchors extension.

`cronet` works on Linux (glibc 2.34 or later) and Windows, but not together with `send-earlydata: true`. It needs two files in the directory of the core program:

- `calibox-cronet-helper`: comes with the packages and loads libcronet. It runs for every opening and ends as soon as the opening is there. It does not access the network and never sees the `psk`.
- `libcronet.so` (`libcronet.dll` on Windows): not part of calibox-core. [Kanade-Cronet](https://github.com/ShirabeNetwork/Kanade-Cronet/releases) is one source. It runs with the privileges of the core, so only use a source you trust.

If a file is missing or does not load, you get an error. The core never falls back to `basic`.

Only the opening changes. After it, packet sizes, acknowledgements and keepalives are still those of ADTP.
