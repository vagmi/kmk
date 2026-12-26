# kamukkam specification

**Status:** Draft
**Language:** Rust (single binary)
**Runs on:** Linux hosts with rootless Podman and systemd Quadlets; developer machines on macOS and Linux
**Stores:** Google Cloud Storage, Amazon S3, and servers that speak S3 such as SeaweedFS

## 1. Overview

`kamukkam` (Tamil: கமுக்கம், secrecy) is a secrets manager with no server. Secrets are grouped into per-application bundles, encrypted with `age`, and stored in an object store. Each developer and VM has its own key. A CLI manages the secrets and makes them available to Podman containers.

### Goals

1. **No server to run.** The only shared infrastructure is a bucket.
2. **kamukkam never writes plaintext secrets to disk or to the object store.** Section 8.5 covers what Podman does with a secret after receiving it.
3. **Private keys never leave the machine that generated them.**
4. **Immutable history.** Every change is a new revision, and nothing is overwritten.
5. **Safe concurrent writes** without a lock service.
6. **Containers can start while the object store is unreachable**, using an encrypted local cache.
7. **Native Quadlet syntax.** Applications use ordinary `Secret=` lines.

### Non-goals for v1

- Roles or administrators (section 5)
- Keeping Podman's own copies of secrets off disk
- Dynamic or short-lived credentials
- Supporting AWS SSO (IAM Identity Center). The AWS library may accept it, but it is not tested
- Hiding bundle names, revision counts, object sizes or timestamps from someone who can list the bucket

## 2. Concepts

| Term | Meaning |
|---|---|
| **Identity** | A keypair belonging to one developer, VM or recovery key, known by a label |
| **Bundle** | A named set of key/value secrets, usually one per application |
| **Scope** | The bundles an identity can decrypt: a list of names, or `*` for all |
| **Registry** | The encrypted, signed list of identities and their scopes |
| **Trust code** | A short code naming one registry revision, which tells a new machine where to start |
| **Revision** | One immutable, numbered version of a bundle or the registry |

## 3. Cryptography

- **Library:** the `age` crate, 0.13 or later, using its native post-quantum hybrid keys (`mlkem768x25519`).
- **Private key:** `AGE-SECRET-KEY-PQ-1...`. This is the only secret an identity has.
- **Signing key:** Ed25519, derived from the private key with HKDF-SHA256 and the context `kamukkam ed25519 signing key v1`. Ed25519 is not post-quantum. Unlike encryption, a signature only has to resist forgery while it is in use, and keys and signatures name their algorithm so that it can be replaced.
- **Public identity:** two lines, holding the encryption key (`age1pq1...`, about 1,960 characters) and the signing key (`ed25519:...`). Commands accept it from a file or stdin, not as an argument.
- **Fingerprint:** SHA-256 of the public identity, so it covers both keys. People compare fingerprints when onboarding.
- **Multiple recipients:** each object is encrypted to several public keys, and any one of the matching private keys can decrypt it.

### Signed payloads

Each payload is signed, then encrypted. The plaintext of every object is two lines:

```text
{"signature":"ed25519:..."}
{"format":1,"kind":"bundle",...}
```

The signature covers the exact bytes of the second line, after the prefix `kamukkam signed payload v1` and a newline. Keeping it inside the encryption means each revision is still one object, written in one step.

### Recovery without kamukkam

Every stored object is a standard age file. If kamukkam is unavailable, any age implementation that supports these keys can decrypt it. This has been checked with the Go `age` tool, version 1.4.0: `age -d -i identity.key 00000042.age | tail -n1`.

### Memory

Plaintext and key material are held in zeroizing buffers where the libraries allow it. This is best effort, because parsers and allocators may make copies.

## 4. Storage

### 4.1 Layout

```text
<prefix>/
├── registry/
│   ├── 00000001.age
│   └── 00000002.age
└── bundles/
    └── myapp/
        ├── 00000041.age
        └── 00000042.age      <- the highest number is current
```

Bucket versioning is not required. The backend must provide:

- atomic create-if-absent (`PutMode::Create` in `object_store`)
- strongly consistent listing and reads after a write

`file://` stores are supported for development and tests.

### 4.2 Names

| Name | Pattern |
|---|---|
| Bundle | `[a-z0-9][a-z0-9_-]{0,62}` |
| Key | `[A-Za-z0-9_][A-Za-z0-9_-]{0,62}` |
| Identity label | `[a-z0-9][a-z0-9_-]{0,62}` |

Dots and slashes are not allowed. This keeps `myapp/db_password` and its Podman name, `myapp.db_password`, unambiguous. It also makes names safe to embed in the shell command described in section 8.2.

### 4.3 Bundle payload

This JSON exists only in memory, before encryption or after decryption:

```json
{
  "format": 1,
  "kind": "bundle",
  "store": "sha256:...",
  "bundle": "myapp",
  "revision": 42,
  "updated_at": "2026-12-24T12:00:00Z",
  "updated_by": "dev-laptop",
  "restored_from": null,
  "recipients": [
    { "label": "dev-laptop", "fingerprint": "sha256:..." },
    { "label": "vm-prod-01", "fingerprint": "sha256:..." }
  ],
  "secrets": {
    "db_password": { "encoding": "utf8", "value": "example-value" },
    "keystore": { "encoding": "base64", "value": "AAEC..." }
  }
}
```

- `recipients` records who this revision was encrypted to, so drift from the registry can be detected.
- `store` is a random identifier chosen by `init`. It stops a bundle signed for one store from being accepted by another.
- `updated_by` is the signer.
- Decoded values must be between 1 and 511,999 bytes, which is Podman's limit.

### 4.4 Registry payload

```json
{
  "format": 1,
  "kind": "registry",
  "store": "sha256:...",
  "revision": 2,
  "updated_at": "2026-12-24T12:00:00Z",
  "updated_by": "dev-laptop",
  "identities": {
    "dev-laptop": {
      "public_key": "age1pq1...",
      "signing_key": "ed25519:...",
      "scope": "*",
      "status": "active",
      "added_by": "dev-laptop",
      "added_at": "2026-12-24T11:00:00Z"
    },
    "vm-prod-01": {
      "public_key": "age1pq1...",
      "signing_key": "ed25519:...",
      "scope": ["myapp"],
      "status": "active",
      "added_by": "dev-laptop",
      "added_at": "2026-12-24T12:00:00Z"
    }
  }
}
```

The registry is encrypted to every active identity, so all of them can see every label, key and scope. The recipients of a bundle are the active identities whose scope includes it.

Labels are never reused. A revoked identity stays in the registry with the status `revoked`, and cannot be reactivated. Every key belongs to one identity, and at least one active identity must have scope `*`.

Unknown fields are rejected when reading a bundle or the registry. Any change to their fields needs a new `format` number.

### 4.5 Reading

For a bundle:

1. List the revisions and select the highest.
2. Reject it if it is lower than the highest revision this machine has seen, or if a known revision has different content.
3. Download and decrypt it.
4. Reject it if `format` is unsupported, or if `kind`, `bundle` or `revision` does not match the object's path.
5. Read the registry, **after** the bundle, and check the signer (section 4.6).
6. Record the revision and the ciphertext hash locally.

Step 4 prevents an old revision, or another bundle, from being copied to a new path and accepted. Nothing is recorded until every check has passed, so deleting a forged object restores normal use.

For the registry, start from the revision this machine last accepted and check each later one in turn. A machine that has never used the store needs a trust code first (section 5.3).

### 4.6 Who may sign what

**Bundles.** The signer must be in the registry, with a scope that includes the bundle, and the `store` must match. A revoked identity's signatures remain valid up to the revision recorded for that bundle in `signed_until`, which is set when it is revoked. This keeps history readable without letting it sign anything new.

**Registry.** Each revision must be signed by an identity that was active in the previous revision. The signer:

- can add identities, and widen the scope of existing ones, but only within its own scope
- can revoke identities, but only those whose scope is within its own
- cannot revoke itself

For existing identities, keys and origin never change, scope is never reduced, and revocation is permanent.

Readers check all of this, not only writers, because a peer could use a modified client.

### 4.7 Writing

1. Read the current bundle at revision N, **then** the current registry.
2. Apply the change and work out the recipients from the registry.
3. Create revision N+1 only if it does not exist. If the result is unclear, read the revision back: identical bytes mean this write succeeded.
4. If someone else created it, start again from step 1, with a bounded number of retries and random backoff.
5. Read the registry again. If an identity was removed during the write, re-encrypt the bundle without it. If one was added, report it.

The revision path acts as the sentinel: only one writer can create N+1. A crashed writer leaves no lock behind.

The order in step 1 matters. It ensures a writer cannot combine a newly re-encrypted bundle with an older registry and restore a removed recipient.

If step 2 would **add** a recipient who was not on revision N, `secret set`, `secret delete` and `secret rollback` show the new recipient and ask for confirmation. Non-interactive use requires `--allow-new-recipients`. This exposes unexpected registry changes and unfinished onboarding.

The registry is written in the same way, without steps 1 and 5.

### 4.8 Operations across several objects

Object stores have no transactions across objects. `identity add` and `identity remove` write the registry first, then re-encrypt each affected bundle. Both can be rerun safely after an interruption. `kmk status` reports every readable bundle whose recipients do not match the registry, and `secret reencrypt` repairs them.

## 5. Identities and delegated onboarding

All identities are peers. There are no administrators or roles, and identities differ only in scope. Any identity with bucket write access can onboard another.

An identity cannot grant a scope wider than its own. Every reader enforces this (section 4.6).

### 5.1 First developer

```bash
kmk init --store gs://example-secrets/prod --label dev-laptop
```

1. Refuse to continue if a registry already exists at that location.
2. Generate a keypair, saving the private key with mode `0600`.
3. Create registry revision 1 with this identity and scope `*`.
4. Try to create revision 1 again and require the store to reject it. This confirms that create-if-absent works, without leaving a test object behind.
5. Trust this registry, save the local configuration and recommend adding a recovery key.

The private key is saved before the registry is created. If `init` is interrupted, running it again continues with the same key.

### 5.2 Recovery key

A recovery key is an ordinary identity with scope `*` whose private key is stored offline:

```bash
kmk identity keygen --label recovery --output recovery.key
kmk identity add --label recovery --pubkey-file recovery.key.pub --scope '*'
```

Store the key together with the trust code that `identity add` prints, and the store URL. The code keeps working as the registry changes. To recover on a new machine, run `identity keygen` there, then use the recovery key to let it in:

```bash
export KAMUKKAM_STORE=gs://example-secrets/prod KAMUKKAM_IDENTITY_FILE=recovery.key
kmk identity trust <code>
kmk identity add --label laptop2 --pubkey-file laptop2.pub --scope '*'
```

Unset both variables afterwards, and finish onboarding the new machine as usual.

Without a recovery key, losing every identity that can read a bundle means losing that bundle permanently.

### 5.3 Adding a VM or developer

On the new machine:

```bash
kmk identity keygen --label vm-prod-01 --store gs://example-secrets/prod
```

This saves the private key and configuration, writes the public identity to a file, and prints its fingerprint. It does not contact the store.

On a machine that is already onboarded:

```bash
kmk identity add --label vm-prod-01 --pubkey-file vm-prod-01.pub --scope myapp
```

This shows the fingerprint, which should be compared with the one on the new machine. Scripts must pass the expected value with `--fingerprint`. After confirmation it updates the registry and re-encrypts the bundles in scope. The new identity can read those bundles from the new revisions onwards, but not earlier ones.

It then prints a trust code. Back on the new machine:

```bash
kmk identity trust 7-3f2a9c...
```

The code names a registry revision and 128 bits of its hash. It is not secret, but it must arrive by a route an attacker cannot alter, such as the SSH session used to set up the machine. The machine refuses to use the store without it, and refuses a registry that does not match. The code still works if the registry has changed since.

In a project, the code is in `kamukkam.toml` as well, and this step is not needed (section 7).

Running `identity add` again for the same identity widens its scope. To reduce a scope, remove the identity and add a new one.

Bucket access is granted separately, through the cloud provider.

### 5.4 Removing an identity

```bash
kmk identity remove --label vm-prod-01
```

This marks the identity as revoked, then re-encrypts the registry and each bundle that included it. The command:

- refuses to remove the caller, or the last active identity with scope `*`
- refuses to remove an identity whose scope is wider than the caller's, so the caller can always re-encrypt every affected bundle
- lists the secrets currently in the removed identity's scope, and recommends rotating them
- reminds the user to remove the identity's bucket access

Removal cannot take back what an identity has already read. Until its bucket access is removed, it can also still download and decrypt old revisions.

If the removed identity writes a bundle at the same moment, that revision may not be accepted afterwards. Re-encryption then restores the last accepted one, in the same way as a rollback.

## 6. Bucket permissions

The object store decides who can write. Because revisions are never overwritten, developers do not need permission to overwrite or delete.

| | GCS | S3 |
|---|---|---|
| **VM** | `roles/storage.objectViewer` | `s3:GetObject`, `s3:ListBucket` |
| **Developer** | `roles/storage.objectViewer` and `roles/storage.objectCreator` | VM permissions, plus `s3:PutObject` only when `s3:if-none-match` is present |
| **Pruning** | A separate identity that can delete | A separate identity that can delete |

- VMs use the attached GCE service account or EC2 instance role, so no cloud credentials are stored on them.
- **VMs must be read-only.** The security model depends on it (section 9).
- Buckets should block public access. GCS buckets should use uniform bucket-level access.

## 7. Command line

### Setup

| Command | Purpose |
|---|---|
| `kmk init --label <name> [--store <url>] [--endpoint <url>] [--region <region>] [--bundle <bundle>]` | Create a new store and its first identity. With `--bundle`, also create `kamukkam.toml` and show it. Without `--store`, use the `kamukkam.toml` that is there |
| `kmk status` | Check the store, local identity, cache and recipient drift |

### Identities

| Command | Purpose |
|---|---|
| `identity keygen --label <name> [--store <url> \| --output <file>]` | Generate a keypair offline, to set up this machine or in a separate file |
| `identity show [--public]` | Print the local public identity, fingerprint and current trust code |
| `identity trust <code>` | Start trusting a store on a new machine |
| `identity list` | List identities, scopes and status |
| `identity add --label <name> --pubkey-file <file\|-> --scope <a,b\|*> [--fingerprint <value>]` | Onboard an identity, or widen its scope |
| `identity remove --label <name> [--yes]` | Revoke an identity |

### Secrets

| Command | Purpose |
|---|---|
| `secret set <bundle>/<key> [- \| --file <path>]` | Create or update a value, prompting without echo by default |
| `secret import <file> [--bundle <bundle>]` | Add every variable in a `.env` file, in one revision |
| `secret get <bundle>/<key>` | Write the exact value to stdout |
| `secret delete <bundle>/<key>` | Remove a key in a new revision |
| `secret list [bundle]` | List keys in the caller's scope as `<bundle>/<key>` |
| `secret versions <bundle> [--limit <n>]` | List revisions, newest first, with author where readable |
| `secret rollback <bundle> --to <revision>` | Restore earlier contents as a new revision |
| `secret reencrypt <bundle> \| --all` | Re-encrypt to the recipients in the registry |

- In a project, the bundle can be left out: `secret set <key>`, `secret versions`, `secret rollback --to <revision>`.
- `import` does not expand `$NAME`, skips empty values, and never prints values, even in errors.
- `set` does not accept a value as an argument, because arguments leak into shell history and process listings.
- `get` adds a newline only when printing to a terminal.
- `status` exits with an error if any bundle in scope is unreadable or has the wrong recipients.
- `-` reads the value from standard input, as in `pbpaste | kmk secret set KEY -`. `--stdin` does the same.
- `-` and `--file` preserve bytes exactly, including any trailing newline.
- `set` creates the bundle if needed, provided the caller's scope includes it.
- `delete` does not erase the value from earlier revisions.

**Rollback** decrypts the chosen revision, re-encrypts its contents to the **current** recipients, and writes the result as the next revision. For example, rolling back from 42 to 40 creates 43. The caller must have been a recipient of the chosen revision. Rollback also works when the newest revision is damaged or forged, which makes it the way to repair a bundle. The command warns that credentials rotated since then will return to their old values.

### Projects and environment variables

A `kamukkam.toml` in a project names its store and bundle. It holds no secrets and is meant to be committed. Commands look for it in the current directory and each one above.

```toml
store = "gs://example-secrets/dev"
bundle = "myapp"
trust = "7-3f2a9c5e08955075d9aeba7debd69269"
```

| Command | Purpose |
|---|---|
| `env exec [--bundle <bundle>] <command>` | Run a command with the secrets in its environment |
| `env export [--bundle <bundle>] [bash\|zsh\|fish]` | Print shell commands that set them, for `eval` or a direnv `.envrc` |
| `env hook bash\|zsh\|fish` | Print a script that loads them on entering a project and restores the environment on leaving |
| `env allow`, `env deny` | Decide whether the hook may load this project |
| `env reload` | Have the hook fetch the secrets again |

- `trust` is a trust code (section 5.3). A machine that does not trust the store yet uses it instead of asking for one. A machine that already trusts the store ignores it.
- `init`, `identity add` and `identity remove` update `trust` when they are run in the project, and leave the rest of the file as it is. They never replace a code with an older one.
- This makes the repository the route by which the code arrives. To deceive a new teammate, an attacker has to change both the repository and the bucket.
- If the store cannot be reached, `env exec`, `env export` and the hook use the cache (section 8.6) and print a warning. They wait at most 5 seconds first. No other command does this.
- Secrets replace variables that are already set.
- Keys that are not valid variable names, start with `KAMUKKAM_`, or hold a NUL byte are skipped with a warning.
- The hook loads a project only after `env allow`, which covers the file's path, its store and its bundle. It does not cover `trust`, which changes whenever someone joins. Otherwise a cloned repository could load a bundle that its own scripts then read. `init --bundle` allows the project it creates.
- The hook contacts the store only when the project, its file, its approval or the reload marker changes, not at every prompt.
- `env exec` and `env export` are explicit, so they need no approval. The store must still be one this machine trusts.

### Hosts

| Command | Purpose |
|---|---|
| `podman install` | Run `podman sync`, then set up systemd to repeat it (section 8.4) |
| `podman sync` | Refresh the cache and Podman's secret registrations |
| `podman lookup <bundle>/<key>` | Return one value to Podman |
| `podman list`, `podman store`, `podman delete` | Complete Podman's driver interface (section 8.2) |

## 8. Podman integration

### 8.1 How Podman's shell driver behaves

- Podman keeps its own database of secret names. A secret must be registered before a container can use it.
- Podman passes the driver a randomly generated `SECRET_ID`, not the secret's name.
- Secret names cannot contain `/`, `,` or `=`.
- Driver options are saved with each secret when it is registered. Later changes to `containers.conf` do not affect existing secrets.
- Podman holds its secrets lock while a lookup runs.

### 8.2 Registration

`kmk podman sync` registers each key in the host's scope with its own lookup command. It is equivalent to:

```bash
printf 'managed-by-kamukkam' | podman secret create \
  --driver shell \
  --driver-opts list='/usr/local/bin/kmk podman list' \
  --driver-opts lookup='/usr/local/bin/kmk podman lookup myapp/db_password' \
  --driver-opts store='/usr/local/bin/kmk podman store' \
  --driver-opts delete='/usr/local/bin/kmk podman delete' \
  --label io.kamukkam.managed=true \
  myapp.db_password -
```

Podman stores only the name and commands. The payload is a placeholder.

- `podman store` reads and discards its input, then succeeds.
- `podman delete` succeeds without changing anything in the object store.
- `podman list` prints nothing and succeeds. Podman lists secrets from its own database.

`podman sync` is safe to rerun. It adds missing registrations, replaces outdated ones, and removes managed registrations whose keys no longer exist. It only changes secrets carrying the kamukkam label, and reports an error if an unmanaged secret has the same name.

- One bad bundle or secret does not hold up the others, but the command then exits with an error. What an unreadable bundle has registered is left alone.
- If the store cannot be reached, it registers what is in the cache and removes nothing, because there may be more in the store.
- Podman runs the registered delete command before it removes a secret, and gives up if that fails. If `kmk` has moved since, `podman sync` registers the secret again with the current path before removing it.
- The path of `kmk` goes into shell commands and unit files, so it cannot contain spaces or special characters.

Podman 4.9 or later is required. Debian 12 has 4.3, which has neither `podman secret create --replace` nor Quadlet.

Changing a value does not require a new registration. Adding a key does.

### 8.3 Lookup

`podman lookup` writes only the raw value to stdout, and errors to stderr. Because Podman holds a lock while it runs, the command:

- must never call Podman, which would deadlock
- must finish quickly, with a default limit of 5 seconds on object store access, even when there is nothing cached
- must use the host's own configuration file, and ignore `KAMUKKAM_STORE`, `KAMUKKAM_IDENTITY_FILE` and any `kamukkam.toml`, because Podman runs it in any directory and with any environment. `podman sync` does the same

It uses the current revision from the store. If the store cannot be reached, it uses the encrypted cache and prints a warning. After a failed connection, further lookups go straight to the cache for 30 seconds, and so do those after a `podman sync` that could not connect. Each lookup is a separate process, so this state is kept in the cache directory. A container with many secrets then does not wait for each one.

Permission errors, failed validation and missing keys are errors, and do not fall back to the cache.

Lookups do not only happen when a container starts. For `type=env` secrets, Podman also runs one for every `podman exec` and every health check. This has two effects:

- A container with frequent health checks makes frequent object store requests. Such containers should prefer `type=mount`.
- After a rotation, `podman exec` sees the new value while the application still has the old one. It cannot be used to check whether an application has picked up a rotation.

### 8.4 Quadlet

```ini
# ~/.config/containers/systemd/myapp.container
[Unit]
Description=My application
Wants=kamukkam-sync.service
After=kamukkam-sync.service

[Container]
Image=ghcr.io/example/myapp:latest
Secret=myapp.db_password,type=env,target=DB_PASSWORD
Secret=myapp.tls_key,type=mount,target=/run/secrets/tls.key,mode=0400

[Service]
Restart=always

[Install]
WantedBy=default.target
```

```ini
# ~/.config/systemd/user/kamukkam-sync.service
[Unit]
Description=Synchronise kamukkam secrets with Podman

[Service]
Type=oneshot
ExecStart=/usr/local/bin/kmk podman sync
TimeoutStartSec=2min
```

```ini
# ~/.config/systemd/user/kamukkam-sync.timer
[Unit]
Description=Synchronise kamukkam secrets with Podman periodically

[Timer]
OnBootSec=1min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
```

`kmk podman install` writes the service and the timer, enables the timer, and enables lingering, which the user needs for services to start at boot. It runs `podman sync` first, so that problems show at once. It can be rerun, for example after `kmk` has moved, but does not replace unit files that it did not write.

From Podman 5.3, Quadlet makes each service wait up to 90 seconds for the network at boot, which delays an offline start but does not prevent it. `DefaultDependencies=false` in the `[Quadlet]` section turns this off. Some systems wait by themselves: Ubuntu 24.04 on GCE, booted without a network card, was still waiting for the network after 7 minutes, before any user services had started.

Quadlet creates a new container each time the service starts. To use a rotated secret, restart the service. kamukkam does not restart services itself.

### 8.5 Plaintext held by Podman

Podman stores the secrets it gives to containers unencrypted on the host. For rootless Podman the default location is `~/.local/share/containers/storage/overlay-containers/<id>/userdata/`:

| Type | Location | Visible in the container |
|---|---|---|
| `type=env` | `config.json` | In the process environment |
| `type=mount` | `secrets/<name>` | As the mounted file |

These files remain until the container is removed. With Quadlet that happens on a normal stop. After a crash or power loss they remain until the service next starts.

This is how Podman secrets work, and v1 accepts it. kamukkam's responsibility ends when it hands a secret to Podman. It assumes that only privileged people can use the account that runs the containers, and relies on Podman for isolation, not for protecting secrets from that account. Hosts should use encrypted disks, which GCE provides by default. EBS encryption should be enabled on EC2.

### 8.6 Cache

The cache is in `~/.cache/kamukkam/` and holds the latest encrypted registry and in-scope bundles, but never plaintext. It can be deleted safely. A cached file is only used if its hash matches the one recorded for that revision. The cache also saves requests, because revisions never change. Files are replaced atomically, and concurrent processes coordinate through a local file lock.

The highest revision and hash seen for the registry and each bundle are kept separately, in `~/.local/state/kamukkam/stores/<id>/seen.json`, with one directory for each store. This is what the machine trusts. If it is lost, the machine needs a new trust code. If it is damaged, kamukkam stops with an error instead of starting again without protection.

A removed host can still decrypt what is in its cache.

## 9. Security model

### 9.1 What is protected

| Attacker has | Outcome |
|---|---|
| Bucket read access | Sees names, sizes and timestamps, but no secret values |
| Bucket write access, but no identity key | Cannot read, forge or reuse anything, even with every public key. Can block access by adding junk, until it is deleted |
| A leaked developer cloud credential | As above. Cannot overwrite or delete history |
| Bucket delete access | Can destroy data. Hosts that have seen a newer revision refuse an older one |
| A compromised VM | Can read the secrets in that VM's scope and the registry. Cannot change the store |
| A stolen identity key and bucket write access | Can read and change everything in that identity's scope, but cannot widen it |

### 9.2 Known limits

- **A stolen key with scope `*` and bucket write access has full control.** Signatures cannot tell its owner and the thief apart. It must be removed by another identity with scope `*`.
- **New hosts have no history.** A host reading the store for the first time cannot tell that newer bundle revisions were deleted.
- **Old revisions remain readable** to their original recipients, so removing an identity must be followed by rotating secrets.
- **The registry's history must be kept.** Machines check every registry revision since the last one they accepted, so none of those can be deleted.
- **Junk blocks access.** Someone with bucket write access can add an invalid revision, and readers stop instead of using an older one. An identity that can delete objects must remove it. Rollback can also repair a bundle.

## 10. Configuration

```toml
# ~/.config/kamukkam/config.toml
store = "gs://example-secrets/prod"
label = "vm-prod-01"
identity_file = "~/.config/kamukkam/identity.key"

[podman]
lookup_timeout = "5s"
failure_backoff = "30s"
```

- The store comes from `KAMUKKAM_STORE`, then the project's `kamukkam.toml`, then this file.
- `[podman]` is optional, and these are its defaults. Times are whole numbers of `ms`, `s` or `m`.
- `KAMUKKAM_STORE` and `KAMUKKAM_IDENTITY_FILE` override the file, except for the `podman` commands (section 8.3). `KAMUKKAM_CONFIG` chooses another file. With the first two set, no file is needed.
- `XDG_CONFIG_HOME` and `XDG_STATE_HOME` are respected, on macOS as well as Linux.
- Store URLs can be `gs://bucket/prefix`, `s3://bucket/prefix` or `file:///directory`.
- S3 stores can also have a `region`, and an `endpoint` for other servers that speak S3. Both are separate settings here and in `kamukkam.toml`. In `KAMUKKAM_STORE` they follow the URL, as in `s3://bucket/prefix?endpoint=http://host:port&region=<region>`. `AWS_ENDPOINT_URL` is ignored. The endpoint is part of a store's identity for local trust, and the region is not.
- Cloud credentials are never stored in this file.
- On GCS, developers use Application Default Credentials and VMs use their attached service account. `object_store` supports both.
- On S3, credentials come from the standard AWS chain: environment variables, local profiles (`AWS_PROFILE`) and instance roles. `object_store` does not read AWS profiles itself, so the `aws-config` crate resolves credentials and passes them in through `AmazonS3Builder::with_credentials`.
- If the service that provides AWS credentials cannot be reached, the store counts as unreachable, and the cache can be used. The exception is the EC2 metadata service on a machine that is not an EC2 instance, where it only means that nobody has signed in. The hardware vendor in `/sys/class/dmi/id` tells the two apart.
- kamukkam refuses to use a private key file that other users can read.

## 11. Implementation

| Area | Choice |
|---|---|
| Encryption | `age` 0.13, with legacy key types disabled if the post-quantum API allows it |
| Storage | `object_store` 0.14 with the `gcp` and `aws` features |
| AWS credentials | `aws-config`, adapted to `object_store`'s credential provider |
| CLI | `clap` |
| Async runtime | `tokio` |
| Serialisation | `serde`, `serde_json`, `toml` |
| Signing | `ed25519-dalek` 3, `hkdf` |
| Secret memory | `secrecy`, `zeroize` |

The repository is a Cargo workspace:

| Crate | Contents |
|---|---|
| `kamukkam-core` | Library: encryption, signatures, payloads, revisions, conflict handling and validation. It has no user interface and does not read configuration |
| `kamukkam-cli` | The `kmk` command |

Further command line tools can be added as crates that use the core library.

### Builds and releases

The Rust version is pinned in `rust-toolchain.toml`. GitHub Actions are pinned to exact commits.

- **CI** checks formatting and lints, and runs all tests on static musl builds for x86-64 and arm64 Linux. The command line tests use SeaweedFS. GCS and AWS are not tested in CI.
- **Releases** are made by pushing a tag such as `v0.1.0`, which must match the version in `Cargo.toml`. They contain static Linux programs for x86-64 and arm64, a signed and notarized macOS program for Apple Silicon, and their checksums.
- Release builds use no cache, and the Apple credentials are only available to the signing steps.

## 12. Milestones

### M0: Podman spike (done, 2026-12-24)

Tested with a stub lookup script on a GCE VM running Debian 13, Podman 5.4.2 and systemd 257:

- [x] Per-secret driver options are saved and used for lookup
- [x] `type=env` and `type=mount` both work from a rootless Quadlet
- [x] A changed value is picked up after a service restart, without registering again
- [x] `podman secret create --replace` and `podman secret rm` work with the no-op commands
- [x] The container starts after a clean reboot, and after a crash with the object store blocked, using the cache
- [x] A normal stop removes Podman's plaintext files. After a crash they remain until the service starts
- [x] The VM can read the bucket through its service account, and its writes and deletes are refused
- [x] GCS refuses to create an object that already exists

Not covered: Podman versions other than 5.4.2, and booting with no network at all. The offline test blocked HTTP and HTTPS for the user, but the network itself was up.

Rootless hosts need `dbus-user-session` installed before the user's systemd session starts. Without it, `podman exec` failed until the VM was rebooted.

### M1: Core (done, 2026-12-24)

Payloads, encryption, signatures, revisions, conflict handling and validation, tested against a `file://` store.

**Done when:** concurrent writers lose no updates, and copied, renamed, rolled-back or forged objects are rejected.

### M2: Secrets on GCS (done, 2026-12-24)

`init`, `status` and all `secret` commands, using GCS.

**Done when:** a developer can manage secrets with only the permissions in section 6. Checked by running the command line tests against a GCS bucket with a service account that had only `objectViewer` and `objectCreator`:

```bash
KAMUKKAM_TEST_STORE=gs://bucket/prefix cargo test -p kamukkam-cli
```

### M3: Identities (done, 2026-12-24)

`identity` commands, re-encryption, drift reporting and recovery keys.

**Done when:** a removed identity cannot decrypt new revisions, an interrupted add or remove can be completed by rerunning it, and the recovery key can restore access. Checked on GCS with a read-only service account in the role of the VM, named by `KAMUKKAM_TEST_READER_CREDENTIALS`.

### M3.5: Projects (done, 2026-12-24)

Project files, `env` commands, `.env` import, the README, a container image, and an example with two teammates in containers.

**Done when:** someone new can follow the README from start to finish without help.

### M3.6: S3 interface (done, 2026-12-24)

S3 URLs, the AWS credential chain, and an example that uses SeaweedFS as its bucket. The command line tests pass against SeaweedFS 4.59, including simultaneous writers and credentials from a profile:

```bash
KAMUKKAM_TEST_STORE='s3://bucket/prefix?endpoint=http://localhost:8333' cargo test -p kamukkam-cli
```

### M3.7: Joining, offline use and releases (done, 2026-12-24)

- The trust code is kept in `kamukkam.toml`, so teammates and recovery keys need no separate step.
- The encrypted cache (section 8.6), with `env exec`, `env export` and the shell hook falling back to it.
- The command is named `kmk`.
- CI on static musl builds with SeaweedFS, and the release workflow (section 11).

### M4: Hosts (done, 2026-12-24)

The commands are written. The command line tests pass on GCS and SeaweedFS, with a stand-in for Podman. Separately, the commands were run with real containers on Podman 4.9.3, 5.4.2 and 5.7.1, as root inside containers.

Rootless Quadlets were then tested on GCE VMs with a read-only service account, running Debian 13 (Podman 5.4.2, systemd 257) and Ubuntu 24.04 (Podman 4.9.3):

- Following the README from `keygen` to a running service works, and `podman install` can enable lingering without root
- The service has a rotated value after a restart, and starts again after a crash
- Without a network card, the service starts from the cache, 19 seconds after boot. Debian needed `DefaultDependencies=false` for that, and took 107 seconds without it. Ubuntu needed cloud-init and `systemd-networkd-wait-online` turned off
- A lookup takes 117 to 141 ms with the store, and 30 to 42 ms from the cache during the pause after a failure

- [x] `podman lookup`, with the fallback from `env exec`, and the 30 second pause after a failed connection kept in the cache directory (section 8.3)
- [x] `podman list`, `store` and `delete` as no-ops
- [x] `podman sync`: fill the cache for every bundle in scope, then add, replace and remove registrations. It must work from the cache when offline, and never touch secrets without the kamukkam label
- [x] The `[podman]` settings in section 10
- [x] The systemd units in section 8.4, and `podman install` to set them up
- [x] Documentation for hosts in the README
- [x] Tests with a stand-in for the `podman` command, so that CI covers registration
- [x] On real VMs: rootless Quadlet with `type=env` and `type=mount`, rotation, a crash, a boot with no network at all, a second Podman version, and lookup time from inside GCP
- [x] The command line tests again on GCS, for the first time since the trust code and cache were added

**Done when:** a Quadlet service on GCE uses its secrets, picks up a rotation on restart, and survives a reboot with no network. The minimum supported Podman version is also documented.

### M5: AWS (done, 2026-12-24)

Amazon S3 itself and EC2: the create-only bucket policy and instance roles.

- [x] The command line tests on S3 in a region other than the default, with a role that can only create objects, and a read-only role in place of VMs, named by `KAMUKKAM_TEST_READER_PROFILE`. Both were assumed through AWS profiles
- [x] The policy in the README refuses to replace or delete an object, even without kamukkam
- [x] The M4 checks on EC2, with only an instance role: Debian 13 (Podman 5.4.2) and Ubuntu 24.04 (Podman 4.9.3). A lookup takes 107 to 132 ms
- [x] A boot without a network card. The service started within 8 seconds from the cache, with cloud-init turned off, which otherwise held up the boot for more than 4 minutes. This needed the change to credential errors in section 10
- [x] Traffic that is dropped without an answer: the first lookup takes 1 to 5 seconds, and those after it about 20 ms

**Done when:** the M2 to M4 checks pass on AWS.

### Later

- Keeping Podman's plaintext on tmpfs
- Protecting private keys with `systemd-creds` or an OS keyring
- `prune` for old bundle revisions

## 13. Open questions

1. Should the cache have a maximum age, after which a host refuses to use it? v1 has no limit, which favours availability.
