# Portable TOTP

A single-exe Windows TOTP generator. Keys are stored inside the executable itself, so the entire app — including all your secrets — travels as one file.

## Features

- **Multi-key support** — store multiple named TOTP entries with a dropdown selector
- **Portable** — keys persist in the PE overlay of the exe; no config files, no installer
- **Passphrase encryption** — keys are encrypted with AES-256-GCM using a PBKDF2-SHA256 derived key (100,000 iterations)
- **Change passphrase** — rotate your encryption passphrase at any time from the main window
- **Copy to clipboard** — one-click icon button next to the TOTP code copies it to the clipboard
- **Export / Import** — save all secrets to a JSON file (optionally encrypted with a separate passphrase) and import them back, with merge or replace options
- **Configurable TOTP parameters** — set the time step (1–300 seconds, default 30) and hash algorithm (SHA1, SHA256, SHA512) per key
- **Dark mode** — auto-detects Windows theme with a manual toggle; fully themed controls including owner-drawn combobox
- **Zero dependencies** — Go stdlib + Win32 syscalls only; no external Go modules
- **RFC 6238 compliant** — 6-digit codes with configurable period and hash algorithm

## Encryption

On first launch you are prompted to set a passphrase. This passphrase encrypts all stored TOTP secrets using AES-256-GCM. Each subsequent launch requires the passphrase to unlock your keys.

**Your passphrase cannot be recovered.** There is no reset mechanism. If you forget your passphrase, your stored keys are permanently inaccessible. You would need to re-enroll your TOTP secrets from the original provider.

## How It Works

TOTP secrets are stored as an encrypted blob appended to the executable's PE overlay:

```
[original exe bytes][encrypted payload][4-byte length][8-byte magic "ENCRKEYS"]
```

The encrypted payload contains a verification sentinel alongside your keys, so the app can confirm the passphrase is correct before attempting to load secrets.

Since Windows locks running executables, key changes are saved to a hidden temp file. On exit, a detached batch script waits for the process to end, then swaps the temp file over the original. Next launch cleans up any leftover temp files.

## Antivirus / EDR Notice

The self-modifying exe behavior (writing a modified copy of itself and swapping via a batch script on exit) may trigger heuristic detections in antivirus or EDR software. This is a false positive — the app is modifying its own overlay data, not injecting code. You may need to add an exclusion for `Portable TOTP.exe` and its directory in your security software.

## Prerequisites

- [Go](https://go.dev/) 1.26+
- [go-winres](https://github.com/tc-hib/go-winres) (for embedding the application icon)

## Build

```bash
# Generate Windows resource files (icon + manifest)
go-winres make

# Build the executable
go build -ldflags="-H windowsgui -s -w" -o "Portable TOTP.exe"
```

The `-H windowsgui` flag hides the console window. `-s -w` strips debug info for a smaller binary.

## Usage

1. Run `Portable TOTP.exe` — on first launch, set your encryption passphrase
2. Click **+** to add a TOTP secret (name, base32 key, optional period and algorithm)
3. Select a key from the dropdown to see its current code
4. Click the **copy icon** next to the code to copy it to the clipboard
5. Codes refresh automatically with a color-coded countdown bar
6. Use **Export** to back up secrets to a JSON file (with optional encryption)
7. Use **Import** to load secrets from a JSON file (merge or replace)
8. Use **Passphrase** to change your encryption passphrase
9. Close the app — encrypted keys are baked into the exe for next time

## Testing

```bash
go test -v ./...
```

## Export File Format

Exported JSON files use this structure:

```json
{
  "version": 1,
  "encrypted": false,
  "keys": [
    {
      "name": "GitHub",
      "secret": "JBSWY3DPEHPK3PXP",
      "period": 30,
      "algorithm": "SHA1"
    }
  ]
}
```

When encrypted, the `keys` array is replaced by a `data` field containing a base64-encoded AES-256-GCM blob. The encryption passphrase is independent from your app passphrase. Importing files from older versions without `period` or `algorithm` fields will default to 30 seconds and SHA1.
