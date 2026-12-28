# Third-Party Notices for `calibox-sudoku`

`calibox-sudoku` is a clean-room Rust port of the Sudoku v2 (`tsudoku/1`) protocol and its transport components:

- **tsudoku** (<https://github.com/SUDOKU-ASCII/tsudoku>, commit `853aaf6ea9e3bf03cf75402841efc94bb65f7e95`)
  - Authors: SUDOKU-ASCII contributors
  - License: GNU General Public License v3.0 or later (`GPL-3.0-or-later`; upstream `README.md` states "any later version" and `install.sh` states `GPL-3.0-or-later`)
  - Ported components: 4x4 Sudoku codecs (`Dense` and `LowEntropy` layouts, ASCII handshake codec, 5-hint packed data codec, stateless datagram codec, fixed-point padder), `tsudoku/1` X25519 handshake, `tsumux` stream multiplexer, native UDP QUIC session framing, `httpht` HTTP push/pull transport, and `sudoku://` / `tsudoku://` share links.

- **mihomo** (<https://github.com/MetaCubeX/mihomo>, `transport/sudoku/tsudoku`, `adapter/outbound/sudoku.go`, `listener/sudoku/server.go`)
  - Authors: MetaCubeX contributors
  - License: GNU General Public License v3.0 or later (`GPL-3.0-or-later`; upstream `README.md` states "any later version" and `install.sh` states `GPL-3.0-or-later`)
  - Referenced for outbound/inbound configuration semantics and interoperability.

This crate is distributed under `GPL-3.0-or-later`; see the repository root `LICENSE`.
