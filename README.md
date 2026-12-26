# kamukkam

**Share your project's secrets with your team, without sharing a password.**

kamukkam (கமுக்கம், "secrecy") keeps your team's environment variables encrypted in a storage bucket you own. There is no server to run. If you have used encrypted credentials in Rails, the idea will feel familiar, with one difference: there is no master key to pass around. Everyone has their own key, and you can add or remove people one at a time.

A new teammate clones the repository, gets approved once, and runs:

```bash
kmk env exec docker compose up
```

No `.env` file to ask for, and none to leak. The command is called `kmk`, because you will type it often.

> kamukkam is new and has not had an independent security review. Secrets can be kept in Google Cloud Storage, or in anything that works like Amazon S3.

**Contents:** [Try it](#try-it-with-two-containers) · [Install](#install) · [Set up a project](#set-up-a-project) · [Join a project](#join-a-project) · [Amazon S3 and local buckets](#amazon-s3-and-local-buckets) · [Everyday use](#everyday-use) · [Servers with Podman](#servers-with-podman) · [When someone leaves](#when-someone-leaves) · [Troubleshooting](#troubleshooting)

## Try it with two containers

The quickest way to see how it works is to play both sides. This starts one container for Alice, one for Bob, and one with a storage bucket for them to share. You need Docker and a copy of this repository, but no cloud account.

```bash
cd examples/team
docker compose up --build --detach
```

The first build takes a few minutes. Then open two terminals in that folder, one for each person. Both start in `/project`, a folder the two containers share. It stands in for your Git repository: a file one of them creates there is one the other would get with `git pull`.

```bash
docker compose exec alice bash     # terminal 1
docker compose exec bob bash       # terminal 2
```

**1. Alice** sets up the project:

```bash
kmk init --label alice --bundle myapp \
  --store s3://acme-secrets/dev --endpoint http://bucket:8333
```

This creates her key, and a `kamukkam.toml` that says where the secrets are:

```toml
store = "s3://acme-secrets/dev"
endpoint = "http://bucket:8333"
bundle = "myapp"
trust = "1-3f2a9c5e08955075d9aeba7debd69269"
```

The `trust` line lets her teammates' machines check that they have found the real store, and not a copy someone else made. kamukkam keeps it up to date.

Then she adds a secret:

```bash
kmk secret set DATABASE_URL
```

It asks for the value twice and does not show it. Type or paste anything you like.

In a real project, she would now commit `kamukkam.toml` and push it.

**2. Bob** already has the file, because the folder is shared. In a real project, he would get it by cloning or pulling:

```bash
cat kamukkam.toml
```

That tells kamukkam where the secrets are, but he cannot read them yet. He creates his own key and saves the public half where Alice can find it:

```bash
kmk env exec printenv DATABASE_URL     # fails, because he has no key yet
kmk identity keygen --label bob
kmk identity show --public > bob.pub
```

**3. Alice** lets him in. She is asked whether the fingerprint matches the one on his screen:

```bash
kmk identity add --label bob --pubkey-file bob.pub --scope myapp
```

This also updates the `trust` line in `kamukkam.toml`. In a real project, she would commit and push it.

**4. Bob** has the updated file, so he is in:

```bash
kmk env exec printenv DATABASE_URL
```

Bob never typed the bucket's address. It came from `kamukkam.toml`.

To clean up, leave both containers and run `docker compose down --volumes`.

## Install

Download the program for your computer. On Linux it has no dependencies, and works on any distribution.

```bash
# macOS on Apple Silicon. On Linux, use kmk-linux-x86_64 or kmk-linux-arm64
name=kmk-macos-arm64

curl -fsSLO https://github.com/vagmi/kmk/releases/latest/download/$name.tar.gz
curl -fsSL https://github.com/vagmi/kmk/releases/latest/download/SHA256SUMS | grep $name | shasum -a 256 -c
tar -xzf $name.tar.gz
sudo install -m 755 kmk /usr/local/bin/kmk
```

Or build it yourself, for example on an Intel Mac. You need [Rust](https://rustup.rs) 1.100 or later, and a copy of this repository:

```bash
cargo install --locked --path crates/kamukkam-cli
```

## Set up a project

One person does this once. These steps use Google Cloud. For S3 or a bucket on your own machine, only the first two steps differ: see [Amazon S3 and local buckets](#amazon-s3-and-local-buckets).

**1. Create a bucket** and sign in to Google Cloud on your machine:

```bash
gcloud storage buckets create gs://acme-secrets --location=us-central1 \
  --uniform-bucket-level-access --public-access-prevention
gcloud auth application-default login
```

**2. Set up kamukkam** in your project's folder:

```bash
kmk init --label alice --bundle myapp --store gs://acme-secrets/dev
```

This creates your key, which stays on your machine, and a small `kamukkam.toml`:

```toml
store = "gs://acme-secrets/dev"
bundle = "myapp"
trust = "1-3f2a9c5e08955075d9aeba7debd69269"
```

A *bundle* is a set of secrets that belong together, usually one for each application. The file holds no secrets. The `trust` line lets teammates' machines check that they have found the real store. You can also write the first two lines yourself, and then run `kmk init --label alice`, which adds the third.

**3. Bring in your existing `.env`**, or add secrets one at a time:

```bash
kmk secret import .env
kmk secret set STRIPE_KEY              # asks for the value
pbpaste | kmk secret set STRIPE_KEY -  # or takes it from the clipboard
```

On Linux, use `wl-paste --no-newline` or `xclip -selection clipboard -o` instead of `pbpaste`.

Read what `import` prints before going on. It skips empty variables, keeps `${...}` as it is without expanding it, and replaces secrets that already exist.

**4. Commit `kamukkam.toml`**, then delete `.env`. Commit the file again whenever kamukkam changes its `trust` line, which happens when people join or leave. If it was ever committed, change those secrets too, because they are still in your Git history.

**5. Make a recovery key.** If your laptop is the only way in, losing it means losing the secrets.

```bash
kmk identity keygen --label recovery --output ~/recovery.key
kmk identity add --label recovery --pubkey-file ~/recovery.key.pub --scope '*'
```

Move `recovery.key` somewhere safe and offline, and commit `kamukkam.toml`. The two together are all you need to get back in. See [if you lose your laptop](#if-you-lose-your-laptop).

## Join a project

You need the repository, kamukkam installed, and a teammate who has access and can also change who can use the bucket.

**1. You** clone the repository, or pull the latest changes, so that you have its `kamukkam.toml`. In that folder, create your key and send `bob.pub` to your teammate. It is not secret, so chat or email is fine.

```bash
kmk identity keygen --label bob
kmk identity show --public > bob.pub
```

A label belongs to one key for good. If you use several machines, give each its own, such as `bob-laptop`.

**2. Your teammate** gives you access to the bucket, then to the secrets:

```bash
for role in objectViewer objectCreator; do
  gcloud storage buckets add-iam-policy-binding gs://acme-secrets \
    --member=user:bob@example.com --role=roles/storage.$role
done

kmk identity add --label bob --pubkey-file bob.pub --scope myapp
```

`--scope` lists the bundles you can use, separated by commas, or `'*'` for all of them.

They are shown a fingerprint, and should check it against yours, from `kmk identity show`. Compare them some other way than you sent the file, such as on a call, so that you both know the key was not swapped.

They then commit and push `kamukkam.toml`, which now has a new `trust` line.

**3. You** pull the change and sign in:

```bash
git pull
gcloud auth application-default login
```

That is all. Try `kmk secret list`.

You only need one key. To join another project, skip `keygen` and send the same public identity.

## Amazon S3 and local buckets

Only `kamukkam.toml` differs. Write it as shown here, then run `kmk init --label alice`.

**Amazon S3.** Create a private bucket, and give its region:

```toml
store = "s3://acme-secrets/dev"
region = "eu-west-1"
bundle = "myapp"
```

kamukkam finds your AWS sign-in the usual way: `AWS_PROFILE`, environment variables, or the role of the machine. Give everyone who changes secrets a policy like this. It lets them add objects, but never replace or delete one, so nobody can destroy your history:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::acme-secrets" },
    { "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-secrets/*" },
    {
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::acme-secrets/*",
      "Condition": { "Null": { "s3:if-none-match": "false" } }
    }
  ]
}
```

Servers only read, so leave out the last statement for them.

**A bucket on your own machine or network.** Servers such as [SeaweedFS](https://github.com/seaweedfs/seaweedfs) work the same way. Start one:

```bash
docker run --detach --name secrets-bucket \
  --publish 127.0.0.1:8333:8333 --volume secrets-bucket:/data \
  --env AWS_ACCESS_KEY_ID=dev --env AWS_SECRET_ACCESS_KEY=dev-secret \
  --env S3_BUCKET=acme-secrets chrislusf/seaweedfs:4.59

export AWS_ACCESS_KEY_ID=dev AWS_SECRET_ACCESS_KEY=dev-secret
```

Then give its address as the `endpoint`:

```toml
store = "s3://acme-secrets/dev"
endpoint = "http://localhost:8333"
bundle = "myapp"
```

`init` checks that the server supports what kamukkam needs to keep simultaneous changes safe, and refuses to use one that does not.

## Everyday use

### Run something with the secrets

```bash
kmk env exec npm start
kmk env exec bin/rails server
```

The command gets the project's secrets as environment variables, and nothing is written to disk.

### Docker Compose

List the variables a service needs, without values:

```yaml
services:
  web:
    build: .
    environment:
      - DATABASE_URL
      - STRIPE_KEY
```

Then start it through kamukkam, and Compose passes the values on:

```bash
kmk env exec docker compose up
```

The image does not need kamukkam, and the secrets are not in it. For a single container, use `kmk env exec docker run -e DATABASE_URL myimage`. Anyone who can use Docker on your machine can see the variables with `docker inspect`.

### Load them automatically

Like [direnv](https://direnv.net), kamukkam can load the secrets when you enter a project and remove them when you leave. Add one line to your shell's startup file:

| Shell | File | Line |
|---|---|---|
| zsh | `~/.zshrc` | `eval "$(kmk env hook zsh)"` |
| bash | `~/.bashrc` | `eval "$(kmk env hook bash)"` |
| fish | `~/.config/fish/config.fish` | `kmk env hook fish \| source` |

Open a new terminal, go to the project, and allow it once:

```bash
kmk env allow
```

You are asked again if `kamukkam.toml` points to a different store or bundle, so that nobody can change which secrets your shell loads without you noticing. After a teammate changes a value, run `kmk env reload`.

**Already using direnv?** You do not need the hook. Put this in the project's `.envrc`:

```bash
watch_file kamukkam.toml
eval "$(kmk env export)"
```

### Change, look up and undo

```bash
kmk secret list                  # names only
kmk secret get DATABASE_URL
kmk secret set DATABASE_URL      # everyone gets it the next time they run something
kmk secret delete OLD_KEY
kmk secret versions              # who changed something, and when
kmk identity list                # who has access
kmk secret rollback --to 3
```

You can only see and restore versions from after you joined.

### More than one environment

Use a bundle for each, and give people only the ones they need:

```bash
kmk secret set myapp-staging/DATABASE_URL
kmk env exec --bundle myapp-staging bin/deploy
kmk identity add --label bob --pubkey-file bob.pub --scope myapp-staging
```

Adding someone again, with the same key, widens their access. It never takes any away.

## Servers with Podman

A Linux server can give secrets to its [Podman](https://podman.io) containers directly. It needs Podman 4.9 or later, and has its own key, like a teammate. It only ever reads from the bucket, and its containers can start while the bucket is unreachable.

**1. Let the server read the bucket.** On Google Cloud, give the VM's service account the `objectViewer` role, and nothing more:

```bash
gcloud storage buckets add-iam-policy-binding gs://acme-secrets \
  --member=serviceAccount:web@acme.iam.gserviceaccount.com --role=roles/storage.objectViewer
```

On AWS, give the EC2 instance a role with the first two statements of the [policy above](#amazon-s3-and-local-buckets). In the next step, use the `s3://` address and add `--region`.

**2. On the server,** install `kmk` in `/usr/local/bin`. Then, as the user that runs the containers, create a key:

```bash
kmk identity keygen --label web-1 --store gs://acme-secrets/prod
kmk identity show --public > web-1.pub
```

**3. On your machine,** copy `web-1.pub` over and add it. Compare the fingerprint with the one the server printed:

```bash
kmk identity add --label web-1 --pubkey-file web-1.pub --scope myapp
```

**4. On the server,** enter the trust code this printed, and connect Podman:

```bash
kmk identity trust 7-3f2a9c...
kmk podman install
```

Podman now has every secret the server may read, named `<bundle>.<key>`. A systemd timer looks for new and deleted ones every 15 minutes, and `kmk podman sync` does it straight away.

**5. Use them** in a Quadlet file, such as `~/.config/containers/systemd/myapp.container`:

```ini
[Unit]
Wants=kamukkam-sync.service
After=kamukkam-sync.service

[Container]
Image=ghcr.io/acme/myapp:latest
Secret=myapp.DATABASE_URL,type=env,target=DATABASE_URL
Secret=myapp.TLS_KEY,type=mount,target=/run/secrets/tls.key,mode=0400

[Service]
Restart=always

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user start myapp
```

`podman run --secret myapp.DATABASE_URL,type=env,target=DATABASE_URL ...` works too.

From version 5.3, Podman waits up to 90 seconds for a network when the server boots. To start without one straight away, add this to the file:

```ini
[Quadlet]
DefaultDependencies=false
```

The server itself may also wait. Many cloud images do not finish starting without a network, because of cloud-init.

After you change a value, restart the service to use it: `systemctl --user restart myapp`. While a container exists, Podman keeps its secrets unencrypted in that user's home folder, so give the account to nobody else.

## When someone leaves

```bash
kmk identity remove --label bob
```

They cannot read anything new from then on. This also lists every secret they could read, so that you can change them, because they may have kept copies.

Then remove their access to the bucket. Until you do, they can still read old versions.

```bash
for role in objectViewer objectCreator; do
  gcloud storage buckets remove-iam-policy-binding gs://acme-secrets \
    --member=user:bob@example.com --role=roles/storage.$role
done
```

Removing is permanent. If they come back, they need a new key and a new label.

### If you lose your laptop

Create a key on the new one, and have a teammate add it with a new label, such as `bob-2`, then remove the old label.

If nobody else has access, use the recovery key. On the new laptop, in the project's folder:

```bash
kmk identity keygen --label alice-2
kmk identity show --public > alice-2.pub

export KAMUKKAM_IDENTITY_FILE=/path/to/recovery.key
kmk identity add --label alice-2 --pubkey-file alice-2.pub --scope '*'
kmk identity remove --label alice
unset KAMUKKAM_IDENTITY_FILE
```

Commit `kamukkam.toml`, and you are back to normal.

If you do not have the project either, you also need the store's address and a trust code. Set `KAMUKKAM_STORE` to the address, and run `kmk identity trust <code>` first. Any code printed since you added the recovery key will do.

## Troubleshooting

| You see | What to do |
|---|---|
| `this identity does not have access yet` | Ask a teammate to run `kmk identity add` for you and push `kamukkam.toml`. Then pull it. |
| `this machine does not know which registry to trust` | Your `kamukkam.toml` has no `trust` line. Pull the latest one, or ask a teammate for the code that `kmk identity show` prints and enter it with `kmk identity trust <code>`. |
| A Git conflict on the `trust` line | Two people were added at once. Keep the line whose code starts with the higher number. |
| `using the saved copy` | The bucket could not be reached, so you have the last values this machine saw. |
| `this identity cannot decrypt ...` | Ask someone with access to run `kmk identity add` for you, with a scope that includes this bundle. |
| `Access denied` or `no AWS credentials found` | This is about the bucket, not kamukkam. Check your access to it, and that you are signed in to Google Cloud or AWS. |
| `this bucket is in another AWS region` | Add the bucket's `region` below `store` in `kamukkam.toml`. |
| `... is not allowed yet` | Check `kamukkam.toml`, then run `kmk env allow`. |
| `Podman already has a secret with this name` | It was made without kamukkam. Remove it with `podman secret rm`, then run `kmk podman sync`. |
| `no secret with name or id` from Podman | Run `kmk podman sync`. If the secret is still missing, check the server's scope with `kmk status`. |
| Your app still has an old value | Restart it. With the shell hook, run `kmk env reload` first. |
| `the trust code does not match this store` | Check with your teammates before doing anything else. The `trust` line may have been copied from another project, or someone may have replaced the store. |
| `... no longer has access to the store` | Someone removed you. To return, you need a new key and a new label. |

`kmk status` checks your setup, and that everyone's access is up to date. Every command explains itself with `--help`.

You can work offline. `kmk env exec`, the shell hook and Podman use the last values this machine saw, which are kept encrypted, and tell you when they do. Other commands need to reach the bucket.

For how it works and what it protects against, see the [specification](plans/SPEC.md).

## License

Copyright 2026 Vagmi Mudumbai. Licensed under the [Apache License 2.0](LICENSE).
