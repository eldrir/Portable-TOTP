# Changelog

## [v1.2.0] - 2026-05-19

### Added
- Copy button: small icon button (Segoe MDL2 Assets glyph) next to TOTP code for one-click clipboard copy
- Export button: save all TOTP secrets to a JSON file, with optional passphrase-based encryption (separate from app passphrase)
- Import button: load TOTP secrets from a JSON file, with merge or replace options; supports encrypted and plaintext exports
- Change Passphrase button: rotate the app encryption passphrase — verifies current passphrase, then re-encrypts all stored keys with the new one
- Configurable time step (period) per key — defaults to 30s, user can set 1–300s in Add Key dialog
- Configurable hash algorithm per key — SHA1 (default), SHA256, SHA512 selectable in Add Key dialog
- Period and algorithm fields stored with each key and included in export/import JSON
- Backward-compatible import: old JSON files without period/algorithm fields default to 30s/SHA1
- Edit button (pencil icon) in toolbar to modify existing keys (name, secret, period, algorithm)
- Ctrl+A select-all now works in all dialog edit fields (intercepted before IsDialogMessageW)
- Win32 clipboard integration (OpenClipboard, SetClipboardData)
- File open/save dialogs via comdlg32 (GetSaveFileNameW, GetOpenFileNameW)
- Tests for export file format (unencrypted, encrypted round-trip, wrong passphrase, file I/O)
- Passphrase-based encryption for stored TOTP keys (AES-256-GCM + PBKDF2-SHA256)
- First-run passphrase setup dialog (with confirmation field)
- Passphrase verification on subsequent launches (3 attempts, then exit)
- Encrypted sentinel in overlay verifies passphrase correctness
- New overlay format with `ENCRKEYS` magic (backward-compatible: auto-migrates legacy `TOTPKEYS` format)
- README with project purpose, build instructions, and usage guide
- Unit tests for TOTP engine, secret validation, PE overlay, encryption, and color helpers
- golangci-lint configuration (.golangci.yml)
- GitHub Actions CI pipeline (vet, test, build, lint on Windows runner)
- .gitignore covering binaries, temp files, and context

### Changed
- **Clone-runner architecture**: on launch, the original exe copies itself to a `.run` clone and relaunches from it. The clone runs the UI while the original exe is unlocked, so key saves write directly to the exe — no temp files, swap scripts, or rename tricks. Keys are immediately baked into the portable exe after every change.
- Window resized to 406x244 with generous margins on all sides (accounts for non-client window borders)
- Top toolbar: combo box + edit (pencil) + gap + add/del buttons
- Bottom button row: Export, Import, Passphrase, Theme toggle (4 buttons)
- Theme toggle moved from top bar to bottom row; uses Segoe MDL2 Assets sun/moon icons (\uE706/\uE708)
- ComboBox is now owner-drawn (CBS_OWNERDRAWFIXED) for full dark mode control

### Fixed
- ComboBox selector now renders with correct dark background in dark mode (owner-drawn replaces unreliable WM_CTLCOLORSTATIC)
- Enter key now submits the Add Key dialog (added IDOK handler matching passphrase dialog pattern)

## [1.1.0] - 2026-03-25

### Added
- Multi-key support with named TOTP entries and a ComboBox selector
- Self-modifying executable stores keys in PE overlay — keys travel with the exe
- Add Key dialog with Name and Secret fields, Base32 validation
- Remove Key with confirmation dialog
- Light/dark mode with automatic Windows theme detection
- Theme toggle button in toolbar
- Owner-drawn buttons with rounded corners and Material Design colors
- Rounded progress bar
- Dark title bar via DwmSetWindowAttribute
- Dark mode theming for combo box dropdown, edit fields, and dialog labels
- Hidden temp files (~$totp.exe.tmp) during self-modification
- Batch swap script runs after exit to bake keys into the exe

### Changed
- Window title changed from "Remote TOTP Generator" to "Portable TOTP"
- Window widened to 380x244 with symmetric 16px margins and improved padding
- Add Key dialog widened to 420x180 with larger input fields
- Edit fields use flat 1px borders instead of 3D sunken style
- Dialog labels are now bold
- Tab navigation works in Add Key dialog

### Removed
- Hardcoded TOTP secret constant

## [1.0.0] - 2026-03-25

### Added
- Initial release: single-key TOTP generator with Win32 GUI
- RFC 6238 compliant (SHA1, 6-digit, 30-second period)
- Always-on-top tool window with countdown and color-shifting progress bar
- Zero external dependencies (Go stdlib + Win32 syscalls)
- Embedded application icon via go-winres
