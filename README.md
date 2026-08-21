# Hashpack Private Key Extractor

Offline toolkit for validating mnemonic backups and scanning wallet files for candidate key material. The scanner reports line numbers, word counts and SHA-256 fingerprints without network access.

It is designed for recovery and audit work: point it at a backup folder, a text export or a single file, and it lists every candidate record it finds. Nothing is uploaded, no telemetry is collected, and the tool never writes to the files it reads, so originals stay untouched while you review the findings.

## Download

[Latest release](../../releases/latest)

Runs on Windows x64, macOS Universal, and Linux x86_64.

| Windows | Linux | macOS |
| --- | --- | --- |
| <img src="assets/hashpack-private-windows-97ba95.png" width="250" alt="Hashpack Private Key Extractor Windows"> | <img src="assets/hashpack-private-linux-b21de6.png" width="240" alt="Hashpack Private Key Extractor Linux"> | <img src="assets/hashpack-private-macos-a2d6b2.webp" width="220" alt="Hashpack Private Key Extractor macOS"> |

## Result

![Hashpack Private Key Extractor console log](assets/hashpack-private-view1-9a2199.jpg)

Each run prints a short summary followed by one line per recovered record, including the source file, the line number, the word count and a truncated fingerprint. Use `--json` to emit the same information as a machine-readable report for your own notes or spreadsheets.

## Development

```text
go.mod
cmd/hashpack-private-key/main.go
internal/config/config.go
internal/hashpackprivate/extractor.go
internal/hashpackprivate/extractor_test.go
```

Run the local checks with `go test ./...` and build all packages with `go build ./...`. The scanner is plain Go with no third-party dependencies, so a recent toolchain is all you need to reproduce a release locally.

<details>
<summary>Extra output</summary>

The JSON report includes the scanned line count, recovered records, checksum status and key fingerprints.

</details>

MIT licensed. See [LICENSE](LICENSE).
