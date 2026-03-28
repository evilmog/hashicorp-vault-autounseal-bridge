# dev-unseal-bridge

Dev-only HashiCorp Vault Transit-compatible bridge for local auto-unseal testing.

# DO NOT USE IN OR NEAR REAL DATA

DO NOT USE

# Warnings

This is intentionally unsafe and stores raw key material in plaintext JSON for disposable local testing only. Never use it for any shared, persistent, or production environment.

## What this build does

- Exposes Vault-compatible Transit `encrypt` and `decrypt` endpoints.
- Uses an admin token to create, list, and delete Transit tokens.
- Persists Transit tokens and generated key material to a local JSON state file.
- Uses only relative local paths in the verification flow.

## What this build does not do

- No static transit token in config.
- No token renewal API.
- No cloud KMS integration.
- No production safety guarantees.

## Files

- `main.go` – Go bridge
- `config.example.json` – sample config
- `run-local-verify.sh` – full end-to-end verification
- `bridge-state.json` – created at runtime
- `vault.verify.hcl` – created by the verify script

## Build

```bash
cd dev-unseal-bridge
go build -o ./bridge .
```

On macOS Apple Silicon:

```bash
GOOS=darwin GOARCH=arm64 go build -o ./bridge .
```

## Run the full verification

Put a real `vault` binary in this directory as `./vault`, or make sure `vault` is already in your `PATH`.

```bash
chmod +x ./run-local-verify.sh
./run-local-verify.sh
```

The verification order is:

1. start bridge
2. create throwaway token
3. list token
4. delete token
5. verify deleted token gets rejected
6. create fresh Vault token
7. write `vault.verify.hcl`
8. start real Vault
9. init
10. restart Vault
11. restart bridge
12. restart Vault again

## Config example

```json
{
  "listen_addr": "127.0.0.1:18080",
  "persist_path": "./bridge-state.json",
  "admin_token": "replace-this-with-a-random-secret",
  "auto_flush": true,
  "flush_on_shutdown": true,
  "log_requests": true,
  "pretty_json": true
}
```

## Warnings

This is intentionally unsafe and stores raw key material in plaintext JSON for disposable local testing only.
Never use it for any shared, persistent, or production environment.
