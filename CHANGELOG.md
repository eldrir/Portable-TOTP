# Changelog

## [Unreleased]

### Added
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
- Window widened to 360x210 for better control layout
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
