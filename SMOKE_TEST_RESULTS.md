# Smoke test results

This package was smoke-tested in the container against the real HashiCorp Vault 1.21.4 Linux amd64 binary provided in the conversation.

## Result

PASS

## Verified order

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
13. verify the fresh token is still listed

## Verified behaviors

- No static transit token config exists in the bridge.
- Only admin-managed transit tokens are used.
- Transit tokens are generated in a Vault-like `hvs.` format.
- Token IDs are separate accessor-like opaque IDs.
- Vault initialized successfully with a Transit seal pointed at the bridge.
- Vault auto-unsealed after a Vault restart.
- Vault auto-unsealed again after a bridge restart followed by a Vault restart.
- A deleted transit token was rejected with HTTP 403 on the Transit route.
- Tokens and generated key material persisted across the bridge restart.

## Notes

- The verification script uses the real Vault HTTP API for `sys/init` and `sys/seal-status`.
- The bridge uses relative local paths only.
- This remains dev-only and intentionally unsafe for any real environment.
