# Portable TOTP

A single-exe Windows TOTP generator. Keys are stored inside the executable itself, so the entire app — including all your secrets — travels as one file.

## Features

- **Multi-key support** — store multiple named TOTP entries with a dropdown selector
- **Portable** — keys persist in the PE overlay of the exe; no config files, no installer
- **Passphrase encryption** — keys are encrypted with AES-256-GCM using a PBKDF2-SHA256 derived key (100,000 iterations)
- **Zero dependencies** — Go stdlib + Win32 syscalls only; no external Go modules
- **RFC 6238 compliant** — SHA1, 6-digit, 30-second period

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
2. Click **+ Add** to store a new TOTP secret (name + base32 key)
3. Select a key from the dropdown to see its current code
4. Codes refresh automatically every 30 seconds with a color-coded countdown
5. Close the app — encrypted keys are baked into the exe for next time

## Testing

```bash
go test -v ./...
```

## Roadmap

- Export / backup stored secrets (encrypted or plaintext)
- Change passphrase
- One-click copy of TOTP code to clipboard
