# SecureVoting-C (SDG16)

A minimal, educational secure voting system in C using OpenSSL for Ed25519 signatures and SHA-256. Demonstrates transparent, verifiable processes aligned with SDG 16.

## Features
- Voter registration with Ed25519 keypair and anonymized token.
- Ballot casting: signed ballots stored in append-only log.
- Tally: verifies all signatures, prevents double-voting by token, outputs counts and an audit hash of the log.

## Layout
- src/crypto.[ch] – Ed25519 keygen, sign/verify, SHA-256, Base64, RNG.
- src/registry.[ch] – voter registry (CSV: name, pubkey_b64, token_hex).
- src/ballots.[ch] – append ballots (CSV: token_hex, choice, pubkey_b64, sig_b64).
- src/tally.[ch] – verify ballots and compute tally and log hash.
- data/ – registry and ballots storage.

## Build (Windows, CMake + vcpkg)
1. Install CMake and a compiler (MSVC).
2. Install vcpkg and OpenSSL:
   - git clone https://github.com/microsoft/vcpkg
   - .\vcpkg\bootstrap-vcpkg.bat
   - .\vcpkg\vcpkg install openssl
3. Configure and build:
```
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=C:/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release
```
The binary will be at `build/Release/securevoting.exe` (or build/securevoting.exe for single-config generators).

## Usage
- Initialize data directory: created on first run.

- Register voter (admin):
```
securevoting admin register --name Alice
```
Outputs a token and writes private key PEM: `data/keys/Alice_ed25519.pem` (demo only).

- Cast vote (voter):
```
securevoting voter vote --name Alice --token <TOKEN_FROM_REGISTER> --choice Candidate1
```

- Tally (admin):
```
securevoting admin tally
```
Creates `data/tally.csv` and `data/log.sha256`. Also prints counts.

## Notes
- This is for educational purposes. Do not use in production.
- Private keys are stored locally for demo convenience; secure key handling is required in real systems.
