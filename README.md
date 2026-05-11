# Hashpack Private Key Extractor

Offline toolkit for validating mnemonic backups and scanning wallet files for candidate key material. The scanner reports line numbers, word counts and SHA-256 fingerprints without network access.

It is designed for recovery and audit work: point it at a backup folder, a text export or a single file, and it lists every candidate record it finds. Nothing is uploaded, no telemetry is collected, and the tool never writes to the files it reads, so originals stay untouched while you review the findings.

## Download

[Latest release](../../releases/latest)

Runs on Windows x64, macOS Universal, and Linux x86_64.

| Windows | Linux | macOS |
