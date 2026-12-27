# seal

Encrypts customer secrets before they are stored, and opens them again for the services that are allowed to. It uses envelope encryption with three levels of keys; the root keys stay inside OpenBao (or Vault) and never leave it. Two data classes are in use for object storage so far: kubeconfigs (`kc`) and TLS certificates with their private keys (`certs`).

## How it protects data

Three levels of keys, all AES-256 (symmetric, so there is nothing in stored data for a quantum computer to break):

| Level | What | Where it lives |
|---|---|---|
| Root key | one per environment and data class, `lyrid-<env>-<class>` | inside OpenBao's transit engine; it never leaves |
| Account key | random, one per account and class | the database, wrapped by the root key |
| Data key | random, one per object or field | inside the sealed object, wrapped by the account key |

A service opens an object only if OpenBao lets it unwrap that class. A copy of the bucket, or of the bucket and the database together, opens nothing.

A sealed object is tied to its account, its class and its storage path. Moved to another path or account, or read as another class, it does not open.

## Using it in a service

A service gives the package two small adapters: one for its object storage (`BlobStore`, plus `PutBlobIfMatch` for conditional writes) and one for the account keys (`AccountKeys`).

```go
// at start-up; an error here should stop the service
store, err := seal.StoreFromEnv(blob, accountKeys, false, seal.ClassKubeconfig, seal.ClassCerts)

err = store.PutSealed(ctx, seal.ClassKubeconfig, accountID, bucket, key, data, "")
data, err := store.GetOpened(ctx, seal.ClassKubeconfig, accountID, bucket, key)
```

Name the classes the service stores. Only their switches are read, so a switch meant for a class of another service cannot stop this one. A switch with a misspelled class (`SEAL_WRITE_CERT`) stops the service at start-up instead of being ignored.

Never read or write a bucket that holds customer secrets with the raw storage client.

Before work that is lost if its result cannot be sealed (ordering a certificate, for example), call `EnsureAccountKey`. If the key service does not answer, the work does not start.

## Switches

All are environment variables. **With none set, a service reads and writes plain objects exactly as it did before.**

| Variable | Default | Effect |
|---|---|---|
| `SEAL_WRITE` | `false` | Seal everything `PutSealed` writes. If sealing fails, nothing is written. |
| `SEAL_ON_READ` | `false` | After reading a plain object, seal it where it lies. Needs `SEAL_WRITE`. |
| `SEAL_ALLOW_PLAINTEXT` | `true` | Accept plain objects. Set to `false` only after every stored object is sealed. |
| `SEAL_NO_CREATE` | `false` | This service never creates an account's first key. |

A sealed object is always opened when the key service is configured, whatever the switches say.

### One class at a time

Each of the first three switches can be set for one class alone by adding the class in upper case: `SEAL_WRITE_CERTS`, `SEAL_ON_READ_CERTS`, `SEAL_ALLOW_PLAINTEXT_CERTS`, and the same with `_KC`. A switch that is not set for a class takes the value of the general one.

This is there because classes can have different readers, and a class may only be switched on when all of its readers can open sealed objects.

Use the class switches. A general switch applies to every class of every service that has it set, which is rarely what a roll-out step means. Three rules to know:

- A class held back with `SEAL_WRITE_<CLASS>=false` is held back from everything: a general `SEAL_ON_READ=true` or `SEAL_ALLOW_PLAINTEXT=false` does not reach it.
- The general `SEAL_ALLOW_PLAINTEXT=false` needs the general `SEAL_WRITE=true`. With classes switched on one by one, end plain reads with `SEAL_ALLOW_PLAINTEXT_<CLASS>=false`.
- After a failed attempt to seal on read, that class waits a short time before it tries again. Other classes are not held up.

### Objects in an older encryption

`Store.Legacy` is the hook for a bucket whose objects are already encrypted in another way: it turns an object that is not sealed into its plain content. Reads then work for both forms, and sealing on read seals the content itself, so the older encryption is replaced, not wrapped.

### Key service

| Variable | Default | |
|---|---|---|
| `SEAL_KEYSERVICE_ADDR` | unset: no key service | `https://…` address of OpenBao |
| `SEAL_KEYSERVICE_ROLE` | required | role to log in as |
| `SEAL_KEYSERVICE_AUTH_MOUNT` | `jwt` | for example `jwt-<cluster>` |
| `SEAL_KEYSERVICE_MOUNT` | `transit` | transit engine path |
| `SEAL_KEYSERVICE_ENV` | `R2_BUCKET_ENV` | the `<env>` in the key names |
| `SEAL_KEYSERVICE_TOKEN_FILE` | `/var/run/secrets/lyrid/keyservice/token` | projected service-account token |

Every service that reads the same data must use the same `<env>`. With another value a service asks OpenBao for a key that does not exist, and opens nothing.

`SEAL_DEV_STATIC_KEY` (base64 of 32 bytes) replaces the key service on a developer machine. It is refused when `ENV_CONFIG` or `R2_BUCKET_ENV` says production or staging, or when `R2_BUCKETNAME` is a production or staging bucket.

## Order to switch a class on

The order matters. A program built before this package treats a sealed object as if it were the plain content.

Go through these steps for one class at a time, with the switches of that class (`…_CERTS`, `…_KC`).

1. Deploy code that uses this package to **every** service that reads the class, with no switch set. Nothing changes.
2. Give each of those services the key service settings. They can now open sealed objects.
3. `SEAL_WRITE_<CLASS>=true` on the writers. New and updated objects are sealed.
4. Seal what is already stored: `SEAL_ON_READ_<CLASS>=true`, and read every stored object once.
5. When no plain object is left: `SEAL_ALLOW_PLAINTEXT_<CLASS>=false`.

Rolling back: set `SEAL_WRITE_<CLASS>=false`. Sealed objects stay readable. Do not go back to a program from before step 1 once anything is sealed.

## Setting up OpenBao

```bash
# one root key per environment and class; it cannot be exported
bao write -f transit/keys/lyrid-<env>-kc    type=aes256-gcm96 exportable=false allow_plaintext_backup=false
bao write -f transit/keys/lyrid-<env>-certs type=aes256-gcm96 exportable=false allow_plaintext_backup=false

# what a service may do with them: list only the classes and rights it needs
bao policy write <service>-<env>-seal - <<'HCL'
path "transit/encrypt/lyrid-<env>-kc"    { capabilities = ["update"] }
path "transit/decrypt/lyrid-<env>-kc"    { capabilities = ["update"] }
HCL

# who the service is: one Kubernetes service account in one cluster
bao write auth/jwt-<cluster>/role/<service>-<env> role_type=jwt bound_audiences=openbao user_claim=sub \
  bound_subject=system:serviceaccount:<namespace>:<service account> token_policies=<service>-<env>-seal token_ttl=15m
```

In the pod, mount a projected service-account token with the audience `openbao` at `/var/run/secrets/lyrid/keyservice/token`.

A service with only `decrypt` can open, and can seal for an account that already has a key. It cannot create an account's first key. Either give it `encrypt` as well, or have a service that may create keys call `EnsureAccountKey` first.

## What it does not protect against

- **While plain objects are still accepted**, someone who can write to the bucket can replace a sealed object with a plain one of their own. This ends when `SEAL_ALLOW_PLAINTEXT=false`.
- **An old sealed object put back at its own path** opens: nothing records which version is current.
- **A copy of a plain file made before it was sealed** is still a plain copy. Reissue any credential that was stored in plain text.
- **Sealing in place needs storage that honours `If-Match` on writes.** Cloudflare R2 documents that it does. Test it against a scratch bucket of your storage first.

## Tests

```bash
go test ./seal/                                   # unit tests, no network

# against a real OpenBao (a throwaway dev instance is enough)
SEAL_TEST_BAO_ADDR=http://127.0.0.1:8200 SEAL_TEST_BAO_TOKEN=<root token of the dev instance> \
  go test -run TestIntegrationOpenBao ./seal/
```

The object and field formats are pinned by `TestGoldenFormats`. If that test fails, the format changed and stored data would no longer open: do not update the expected values without a migration.
