# Portable TOTP

A single-exe Windows TOTP generator. Keys are stored inside the executable itself, so the entire app — including all your secrets — travels as one file.

## Features

- **Multi-key support** — store multiple named TOTP entries with a dropdown selector
- **Portable** — keys persist in the PE overlay of the exe; no config files, no installer
- **Dark/light mode** — auto-detects Windows theme with manual toggle
- **Always-on-top** — stays visible while you type codes into other apps
- **Zero dependencies** — Go stdlib + Win32 syscalls only; no external Go modules
- **RFC 6238 compliant** — SHA1, 6-digit, 30-second period

## How It Works

TOTP secrets are stored as JSON appended to the executable's PE overlay:

```
[original exe bytes][JSON keys][4-byte length][8-byte magic "TOTPKEYS"]
```

Since Windows locks running executables, key changes are saved to a hidden temp file. On exit, a detached batch script waits for the process to end, then swaps the temp file over the original. Next launch cleans up any leftover temp files.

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

1. Run `Portable TOTP.exe` — the window appears in the bottom-right corner, always on top
2. Click **+ Add** to store a new TOTP secret (name + base32 key)
3. Select a key from the dropdown to see its current code
4. Codes refresh automatically every 30 seconds with a color-coded countdown
5. Close the app — keys are baked into the exe for next time

## Testing

```bash
go test -v ./...
```

## License

Proprietary — Shore Consultants.
