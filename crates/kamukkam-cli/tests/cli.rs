//! Runs the real command against a store.
//!
//! The store is a temporary directory, unless `KAMUKKAM_TEST_STORE` holds the
//! URL of an empty location such as `gs://bucket/prefix`, or
//! `s3://bucket/prefix?endpoint=http://localhost:8333`. Each test then uses
//! its own prefix below it. Nothing in a
//! bucket is deleted afterwards.
//!
//! `KAMUKKAM_TEST_READER_CREDENTIALS` can then name a Google credentials file
//! with read-only access, to use on the machines that stand in for VMs.

use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use kamukkam_core::{FileWitness, IdentityKey, PublicIdentity, Scope, StoreUrl, Vault};

/// One person's machine: a home directory, and the store it uses.
struct Machine {
    home: tempfile::TempDir,
    store: String,
    /// Shared, so that a local store outlives the machine that made it.
    #[allow(dead_code)]
    directory: Option<Arc<tempfile::TempDir>>,
    /// Uses the read-only credentials, if there are any.
    reader: bool,
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

impl Machine {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let (store, directory) = match std::env::var("KAMUKKAM_TEST_STORE") {
            Ok(base) => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                // Clocks can be too coarse to tell two tests apart.
                static COUNT: AtomicU32 = AtomicU32::new(0);
                let count = COUNT.fetch_add(1, Ordering::Relaxed);
                let id = format!("{}-{}-{count}", std::process::id(), now.as_secs());
                (below(&base, &id), None)
            }
            Err(_) => {
                let directory = tempfile::tempdir().unwrap();
                let store = format!("file://{}", directory.path().display());
                (store, Some(Arc::new(directory)))
            }
        };
        Self {
            home,
            store,
            directory,
            reader: false,
        }
    }

    /// Another machine for the same store, set up but without access yet.
    fn vm(&self, label: &str) -> Self {
        let machine = Self {
            home: tempfile::tempdir().unwrap(),
            store: self.store.clone(),
            directory: self.directory.clone(),
            reader: true,
        };
        machine.ok(&[
            "identity",
            "keygen",
            "--label",
            label,
            "--store",
            &self.store,
        ]);
        machine
    }

    fn shown_code(&self) -> String {
        let shown = text(&self.ok(&["identity", "show"]));
        let line = shown.lines().find(|l| l.starts_with("Trust code:"));
        line.unwrap().split_whitespace().last().unwrap().to_owned()
    }

    /// Another person's machine, with its own copy of the project.
    fn clone_project(&self) -> Self {
        let machine = Self {
            home: tempfile::tempdir().unwrap(),
            store: self.store.clone(),
            directory: self.directory.clone(),
            reader: false,
        };
        machine.pull(self);
        machine
    }

    fn pull(&self, from: &Machine) {
        fs::copy(from.file("kamukkam.toml"), self.file("kamukkam.toml")).unwrap();
    }

    fn public_file(&self) -> String {
        let path = self.file("config/kamukkam/identity.key.pub");
        path.to_str().unwrap().to_owned()
    }

    /// Runs `identity add`, as someone who has checked the fingerprint.
    fn add(&self, label: &str, file: &str, scope: &str) -> Output {
        let public: PublicIdentity = fs::read_to_string(file).unwrap().parse().unwrap();
        let fingerprint = public.fingerprint().to_string();
        self.run(&[
            "identity",
            "add",
            "--label",
            label,
            "--pubkey-file",
            file,
            "--scope",
            scope,
            "--fingerprint",
            &fingerprint,
        ])
    }

    /// Gives a machine access, and has it trust the store.
    fn onboard(&self, label: &str, machine: &Machine, scope: &str) {
        let output = self.add(label, &machine.public_file(), scope);
        assert!(output.status.success(), "{}", text(&output.stderr));
        machine.ok(&["identity", "trust", &trust_code(&output)]);
    }

    fn ready() -> Self {
        let machine = Self::new();
        machine.ok(&["init", "--store", &machine.store, "--label", "dev"]);
        machine
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kmk"));
        // Somewhere without a kamukkam.toml above it.
        command
            .args(args)
            .stdin(Stdio::null())
            .current_dir(self.home.path());
        // Leaves cloud credentials alone, and nothing else that matters here.
        for name in [
            "KAMUKKAM_STORE",
            "KAMUKKAM_CONFIG",
            "KAMUKKAM_IDENTITY_FILE",
            "KAMUKKAM_ENV",
        ] {
            command.env_remove(name);
        }
        command
            .env("XDG_CONFIG_HOME", self.home.path().join("config"))
            .env("XDG_STATE_HOME", self.home.path().join("state"))
            .env("XDG_CACHE_HOME", self.home.path().join("cache"));
        if self.reader
            && let Ok(path) = std::env::var("KAMUKKAM_TEST_READER_CREDENTIALS")
        {
            command.env("GOOGLE_APPLICATION_CREDENTIALS", path);
        }
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> Vec<u8> {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            text(&output.stderr)
        );
        output.stdout
    }

    /// Expects failure, and returns what was printed as the error.
    fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} should have failed");
        assert!(
            output.stdout.is_empty(),
            "{args:?} printed {:?}",
            output.stdout
        );
        text(&output.stderr)
    }

    fn pipe(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The command may stop reading early, when the value is too long.
        let _ = child.stdin.take().unwrap().write_all(input);
        child.wait_with_output().unwrap()
    }

    fn set(&self, path: &str, value: &[u8]) {
        let output = self.pipe(&["secret", "set", path, "--stdin"], value);
        assert!(output.status.success(), "{}", text(&output.stderr));
    }

    fn file(&self, relative: &str) -> PathBuf {
        self.home.path().join(relative)
    }

    /// The same identity and trust as the command, through the library. Used for
    /// what has no command yet.
    async fn vault(&self) -> Vault {
        let key: IdentityKey = fs::read_to_string(self.file("config/kamukkam/identity.key"))
            .unwrap()
            .parse()
            .unwrap();
        let mut stores = fs::read_dir(self.file("state/kamukkam/stores")).unwrap();
        let witness = stores.next().unwrap().unwrap().path().join("seen.json");
        let url: StoreUrl = self.store.parse().unwrap();
        let (store, prefix) = url.open().await.unwrap();
        Vault::new(store, prefix, key, Arc::new(FileWitness::new(witness)))
    }
}

/// A location inside another one. S3 URLs can have options at the end.
fn below(store: &str, name: &str) -> String {
    match store.split_once('?') {
        Some((location, options)) => format!("{location}/{name}?{options}"),
        None => format!("{store}/{name}"),
    }
}

fn trust_code(output: &Output) -> String {
    let printed = text(&output.stdout);
    let line = printed.lines().find(|l| l.starts_with("Trust code: "));
    line.expect(&printed)["Trust code: ".len()..].to_owned()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn block_on<T>(work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(work)
}

#[test]
fn a_secret_through_its_whole_life() {
    let m = Machine::ready();
    m.set("myapp/db_password", b"one");
    m.set("myapp/API_KEY", b"key");
    m.set("other/token", b"t");
    assert_eq!(m.ok(&["secret", "get", "myapp/db_password"]), b"one");
    assert_eq!(
        text(&m.ok(&["secret", "list"])),
        "myapp/API_KEY\nmyapp/db_password\nother/token\n"
    );
    assert_eq!(text(&m.ok(&["secret", "list", "other"])), "other/token\n");

    m.set("myapp/db_password", b"two");
    m.ok(&["secret", "delete", "myapp/API_KEY"]);
    assert_eq!(
        text(&m.ok(&["secret", "list", "myapp"])),
        "myapp/db_password\n"
    );

    m.ok(&["secret", "rollback", "myapp", "--to", "2"]);
    assert_eq!(m.ok(&["secret", "get", "myapp/db_password"]), b"one");
    assert_eq!(m.ok(&["secret", "get", "myapp/API_KEY"]), b"key");

    let versions = text(&m.ok(&["secret", "versions", "myapp"]));
    let rows: Vec<&str> = versions.lines().skip(1).collect();
    assert_eq!(rows.len(), 5, "{versions}");
    assert!(rows[0].starts_with("5 ") && rows[0].ends_with("dev, restored from 2"));
    assert!(rows[4].starts_with("1 ") && rows[4].ends_with("dev"));
    let limited = m.run(&["secret", "versions", "myapp", "--limit", "2"]);
    assert_eq!(text(&limited.stdout).lines().count(), 3);
    assert!(text(&limited.stderr).contains("3 older revisions"));

    let status = text(&m.ok(&["status"]));
    assert!(status.contains("Everything is in order."), "{status}");
    assert!(status.contains("2 in scope"), "{status}");
}

#[test]
fn values_are_kept_exactly() {
    let m = Machine::ready();
    let binary: Vec<u8> = (0..=255).collect();
    for value in [&b"trailing newline\n"[..], b"\0", &binary] {
        m.set("myapp/value", value);
        assert_eq!(m.ok(&["secret", "get", "myapp/value"]), value);
    }
    let file = m.file("input");
    fs::write(&file, &binary).unwrap();
    m.ok(&[
        "secret",
        "set",
        "myapp/file",
        "--file",
        file.to_str().unwrap(),
    ]);
    assert_eq!(m.ok(&["secret", "get", "myapp/file"]), binary);
}

#[test]
fn mistakes_are_explained_and_change_nothing() {
    let m = Machine::ready();
    m.set("myapp/a", b"1");
    assert!(
        m.fails(&["secret", "get", "myapp/b"])
            .contains("has no key b")
    );
    assert!(
        m.fails(&["secret", "get", "nope/a"])
            .contains("does not exist")
    );
    assert!(
        m.fails(&["secret", "delete", "myapp/b"])
            .contains("has no key b")
    );
    assert!(
        m.fails(&["secret", "versions", "nope"])
            .contains("does not exist")
    );
    assert!(
        m.fails(&["secret", "reencrypt", "nope"])
            .contains("does not exist")
    );
    assert!(
        m.fails(&["secret", "rollback", "nope", "--to", "1"])
            .contains("does not exist")
    );
    assert!(
        m.fails(&["secret", "rollback", "myapp", "--to", "9"])
            .contains("has no revision 9")
    );
    m.fails(&["secret", "reencrypt"]);
    assert!(m.fails(&["secret", "get", "a"]).contains("name a bundle"));
    for path in ["", "myapp/", "my.app/a", "../a", "myapp/a/b"] {
        m.fails(&["secret", "get", path]);
    }
    // A value on the command line would end up in shell history.
    assert!(
        m.fails(&["secret", "set", "myapp/a", "hunter2"])
            .contains("shell history")
    );
    assert!(
        m.fails(&["secret", "set", "myapp/a"])
            .contains("no terminal")
    );

    let empty = m.pipe(&["secret", "set", "myapp/a", "--stdin"], b"");
    assert!(!empty.status.success());
    let long = m.pipe(
        &["secret", "set", "myapp/a", "--stdin"],
        &vec![b'x'; 512_000],
    );
    assert!(text(&long.stderr).contains("longer than"));

    assert_eq!(m.ok(&["secret", "get", "myapp/a"]), b"1");
    assert_eq!(
        text(&m.ok(&["secret", "versions", "myapp"]))
            .lines()
            .count(),
        2
    );
    assert_eq!(text(&m.ok(&["secret", "list"])), "myapp/a\n");
}

#[test]
fn local_files_are_private() {
    let m = Machine::ready();
    let key = m.file("config/kamukkam/identity.key");
    assert_eq!(mode(&key), 0o600);
    assert_eq!(mode(key.parent().unwrap()), 0o700);
    assert_eq!(mode(&m.file("state/kamukkam")), 0o700);

    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(m.fails(&["secret", "list"]).contains("chmod 600"));
}

#[test]
fn init_can_be_repeated_but_never_takes_over() {
    let m = Machine::ready();
    m.set("myapp/a", b"1");
    let init = ["init", "--store", &m.store, "--label", "dev"];
    let key = fs::read(m.file("config/kamukkam/identity.key")).unwrap();
    assert!(m.fails(&init).contains("already has a registry"));

    // As if interrupted after creating the store, but before saving settings.
    fs::remove_file(m.file("config/kamukkam/config.toml")).unwrap();
    assert!(m.fails(&["status"]).contains("kmk init"));
    m.ok(&init);
    assert_eq!(
        fs::read(m.file("config/kamukkam/identity.key")).unwrap(),
        key
    );
    assert_eq!(m.ok(&["secret", "get", "myapp/a"]), b"1");

    // Someone else cannot initialise the same store.
    let stranger = Machine::new();
    let refused = stranger.fails(&init);
    assert!(refused.contains("already has a registry"), "{refused}");
    assert!(!stranger.file("config/kamukkam/config.toml").exists());

    // One configuration is for one store.
    let elsewhere = format!("file://{}/elsewhere", m.home.path().display());
    assert!(
        m.fails(&["init", "--store", &elsewhere, "--label", "dev"])
            .contains("already set up")
    );
    assert!(!m.file("elsewhere").exists());
}

#[test]
fn environment_overrides() {
    let m = Machine::ready();
    m.set("myapp/a", b"1");
    let empty = format!("file://{}/empty", m.home.path().display());
    fs::create_dir(m.file("empty")).unwrap();
    let output = m
        .command(&["secret", "list"])
        .env("KAMUKKAM_STORE", &empty)
        .output()
        .unwrap();
    assert!(
        text(&output.stderr).contains("not been initialised"),
        "{output:?}"
    );

    let key = m.file("config/kamukkam/identity.key");
    let moved = m.file("moved.key");
    fs::rename(key, &moved).unwrap();
    assert!(m.fails(&["secret", "list"]).contains("does not exist"));
    let output = m
        .command(&["secret", "get", "myapp/a"])
        .env("KAMUKKAM_IDENTITY_FILE", &moved)
        .output()
        .unwrap();
    assert_eq!(output.stdout, b"1");
}

#[test]
fn processes_writing_at_once_lose_nothing() {
    const WRITERS: usize = 6;
    let m = Machine::ready();
    std::thread::scope(|scope| {
        for n in 0..WRITERS {
            let m = &m;
            scope.spawn(move || m.set(&format!("myapp/k{n}"), b"x"));
        }
    });
    assert_eq!(text(&m.ok(&["secret", "list"])).lines().count(), WRITERS);
    let versions = text(&m.ok(&["secret", "versions", "myapp"]));
    assert_eq!(versions.lines().count(), WRITERS + 1, "{versions}");
}

#[test]
fn new_identities_get_access_only_when_approved() {
    let m = Machine::ready();
    m.set("myapp/a", b"1");
    let new = IdentityKey::generate().public();
    block_on(async {
        m.vault()
            .await
            .add_identity(&"vm".parse().unwrap(), &new, &Scope::All)
            .await
    })
    .unwrap();

    let status = m.run(&["status"]);
    assert!(!status.status.success());
    assert!(text(&status.stdout).contains("vm should have access but does not"));

    let refused = m.pipe(&["secret", "set", "myapp/a", "--stdin"], b"2");
    assert!(!refused.status.success());
    let message = text(&refused.stderr);
    assert!(
        message.contains("vm") && message.contains("--allow-new-recipients"),
        "{message}"
    );
    assert_eq!(m.ok(&["secret", "get", "myapp/a"]), b"1");

    m.ok(&["secret", "reencrypt", "--all"]);
    m.ok(&["status"]);
    m.set("myapp/a", b"2");

    block_on(async {
        m.vault()
            .await
            .revoke_identity(&"vm".parse().unwrap())
            .await
    })
    .unwrap();
    let status = m.run(&["status"]);
    assert!(text(&status.stdout).contains("vm still has access but should not"));
    m.ok(&["secret", "reencrypt", "myapp"]);
    m.ok(&["status"]);
}

#[test]
fn a_vm_joins_reads_its_secrets_and_leaves() {
    let dev = Machine::ready();
    dev.set("myapp/a", b"1");
    dev.set("private/b", b"2");
    let vm = dev.vm("vm");
    assert!(vm.fails(&["secret", "list"]).contains("identity trust"));

    let added = dev.add("vm", &vm.public_file(), "myapp,later");
    let printed = text(&added.stdout);
    assert!(added.status.success(), "{}", text(&added.stderr));
    assert!(
        printed.contains("Re-encrypted myapp, now at revision 2"),
        "{printed}"
    );
    assert!(!printed.contains("private"), "{printed}");
    assert!(printed.contains("later does not exist yet"), "{printed}");
    vm.ok(&["identity", "trust", &trust_code(&added)]);

    assert_eq!(vm.ok(&["secret", "get", "myapp/a"]), b"1");
    assert_eq!(text(&vm.ok(&["secret", "list"])), "myapp/a\n");
    vm.fails(&["secret", "get", "private/b"]);
    vm.ok(&["status"]);
    // A bundle in scope that is created afterwards needs nothing more.
    dev.set("later/c", b"3");
    assert_eq!(vm.ok(&["secret", "get", "later/c"]), b"3");
    dev.ok(&["status"]);

    let removed = text(&dev.ok(&["identity", "remove", "--label", "vm", "--yes"]));
    assert!(
        removed.contains("  myapp/a\n") && removed.contains("  later/c\n"),
        "{removed}"
    );
    assert!(!removed.contains("private"), "{removed}");
    vm.fails(&["secret", "get", "myapp/a"]);
    dev.ok(&["status"]);
    let list = text(&dev.ok(&["identity", "list"]));
    assert!(
        list.lines()
            .any(|l| l.starts_with("vm ") && l.contains("revoked")),
        "{list}"
    );
    assert!(
        list.lines()
            .any(|l| l.starts_with("dev ") && l.ends_with("(this identity)"))
    );
}

#[test]
fn adding_needs_the_right_fingerprint() {
    let dev = Machine::ready();
    let vm = dev.vm("vm");
    let file = vm.public_file();
    let add = [
        "identity",
        "add",
        "--label",
        "vm",
        "--pubkey-file",
        &file,
        "--scope",
        "*",
    ];
    assert!(dev.fails(&add).contains("--fingerprint"));
    let wrong = [&add[..], &["--fingerprint", "sha256:00"]].concat();
    assert!(dev.fails(&wrong).contains("nothing was changed"));
    assert_eq!(text(&dev.ok(&["identity", "list"])).lines().count(), 2);

    // The fingerprint and public identity are the ones the VM shows.
    let shown = text(&vm.ok(&["identity", "show"]));
    let line = shown
        .lines()
        .find(|l| l.starts_with("Fingerprint: "))
        .unwrap();
    let fingerprint = &line["Fingerprint: ".len()..];
    let public = vm.ok(&["identity", "show", "--public"]);
    assert_eq!(text(&public), fs::read_to_string(&file).unwrap());
    let piped = [
        "identity",
        "add",
        "--label",
        "vm",
        "--pubkey-file",
        "-",
        "--scope",
        "*",
        "--fingerprint",
        fingerprint,
    ];
    let output = dev.pipe(&piped, &public);
    assert!(output.status.success(), "{}", text(&output.stderr));

    // Neither a private key nor half a public identity is accepted.
    let private = fs::read(vm.file("config/kamukkam/identity.key")).unwrap();
    let half = text(&public).lines().next().unwrap().to_owned();
    for bad in [&private[..], half.as_bytes(), b""] {
        let output = dev.pipe(&piped, bad);
        let message = text(&output.stderr);
        assert!(message.contains("not a public identity"), "{message}");
        assert!(!message.contains("SECRET-KEY"), "{message}");
    }
}

#[test]
fn trust_needs_the_right_code() {
    let dev = Machine::ready();
    let vm = dev.vm("vm");
    let code = trust_code(&dev.add("vm", &vm.public_file(), "*"));
    let last = if code.ends_with('0') { "1" } else { "0" };
    let wrong = format!("{}{last}", &code[..code.len() - 1]);
    assert!(
        vm.fails(&["identity", "trust", &wrong])
            .contains("does not match")
    );
    assert!(
        vm.fails(&["identity", "trust", "7-abc"])
            .contains("expected a trust code")
    );
    assert!(vm.fails(&["secret", "list"]).contains("identity trust"));
    vm.ok(&["identity", "trust", &code]);
    vm.ok(&["identity", "trust", &code]);
}

#[test]
fn interrupted_changes_are_finished_by_running_them_again() {
    let dev = Machine::ready();
    for name in ["one/a", "two/a", "three/a"] {
        dev.set(name, b"x");
    }
    let vm = dev.vm("vm");
    let label = "vm".parse().unwrap();

    // As if stopped after the registry and one bundle.
    let public = fs::read_to_string(vm.public_file())
        .unwrap()
        .parse()
        .unwrap();
    block_on(async {
        let vault = dev.vault().await;
        vault
            .add_identity(&label, &public, &Scope::All)
            .await
            .unwrap();
        vault
            .reencrypt_bundle(&"two".parse().unwrap())
            .await
            .unwrap();
    });
    assert!(!dev.run(&["status"]).status.success());
    dev.onboard("vm", &vm, "*");
    dev.ok(&["status"]);
    assert_eq!(text(&vm.ok(&["secret", "list"])).lines().count(), 3);

    block_on(async {
        let vault = dev.vault().await;
        vault.revoke_identity(&label).await.unwrap();
        vault
            .reencrypt_bundle(&"two".parse().unwrap())
            .await
            .unwrap();
    });
    assert!(!dev.run(&["status"]).status.success());
    let output = text(&dev.ok(&["identity", "remove", "--label", "vm", "--yes"]));
    assert!(output.contains("Re-encrypted one") && !output.contains("Re-encrypted two"));
    // The advice on what to rotate covers all of it, not only what was left.
    assert!(output.contains("  two/a\n"), "{output}");
    dev.ok(&["status"]);
}

#[test]
fn peers_are_limited_by_their_scope() {
    let dev = Machine::ready();
    dev.set("myapp/a", b"1");
    // A second developer, with write access to the bucket but a limited scope.
    let mut peer = dev.vm("peer");
    peer.reader = false;
    dev.onboard("peer", &peer, "myapp");
    peer.set("myapp/a", b"2");
    assert_eq!(dev.ok(&["secret", "get", "myapp/a"]), b"2");

    let other = dev.vm("other");
    let refused = peer.add("other", &other.public_file(), "*");
    assert!(
        text(&refused.stderr).contains("cannot grant"),
        "{refused:?}"
    );
    assert!(
        peer.add("other", &other.public_file(), "myapp")
            .status
            .success()
    );
    for label in ["dev", "peer"] {
        peer.fails(&["identity", "remove", "--label", label, "--yes"]);
    }
    assert!(
        dev.fails(&["identity", "remove", "--label", "dev", "--yes"])
            .contains("itself")
    );
    assert!(
        dev.fails(&["identity", "remove", "--label", "nobody", "--yes"])
            .contains("does not exist")
    );
    assert!(
        dev.fails(&["identity", "remove", "--label", "peer"])
            .contains("--yes")
    );

    // Adding again widens the scope, and a label cannot change hands.
    assert!(
        dev.add("peer", &peer.public_file(), "extra")
            .status
            .success()
    );
    let list = text(&dev.ok(&["identity", "list"]));
    assert!(list.contains("extra,myapp"), "{list}");
    let taken = dev.add("peer", &dev.vm("thief").public_file(), "*");
    assert!(text(&taken.stderr).contains("different key"));
}

#[test]
fn a_recovery_key_restores_access_from_nothing() {
    let dev = Machine::ready();
    dev.set("myapp/a", b"1");
    let safe = tempfile::tempdir().unwrap();
    let key = safe.path().join("recovery.key");
    let key = key.to_str().unwrap();
    dev.ok(&["identity", "keygen", "--label", "recovery", "--output", key]);
    assert_eq!(mode(Path::new(key)), 0o600);
    // An existing key is never replaced.
    dev.fails(&["identity", "keygen", "--label", "recovery", "--output", key]);
    let code = trust_code(&dev.add("recovery", &format!("{key}.pub"), "*"));
    // Life goes on, and the saved code must still work.
    dev.set("myapp/a", b"2");
    let unused = dev.vm("unused");
    assert!(
        dev.add("unused", &unused.public_file(), "myapp")
            .status
            .success()
    );

    // The laptop is lost. All that is left is the key, the code and the URL.
    let mut laptop = dev.vm("laptop2");
    laptop.reader = false;
    drop(dev);
    let recover = |args: &[&str]| {
        let output = laptop
            .command(args)
            .env("KAMUKKAM_STORE", &laptop.store)
            .env("KAMUKKAM_IDENTITY_FILE", key)
            .env("XDG_CONFIG_HOME", safe.path().join("no-config"))
            .env("XDG_STATE_HOME", safe.path().join("state"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            text(&output.stderr)
        );
        output
    };
    recover(&["identity", "trust", &code]);
    assert_eq!(recover(&["secret", "get", "myapp/a"]).stdout, b"2");
    let file = laptop.public_file();
    let public: PublicIdentity = fs::read_to_string(&file).unwrap().parse().unwrap();
    let fingerprint = public.fingerprint().to_string();
    let added = recover(&[
        "identity",
        "add",
        "--label",
        "laptop2",
        "--pubkey-file",
        &file,
        "--scope",
        "*",
        "--fingerprint",
        &fingerprint,
    ]);
    laptop.ok(&["identity", "trust", &trust_code(&added)]);
    laptop.ok(&["identity", "remove", "--label", "dev", "--yes"]);
    assert_eq!(laptop.ok(&["secret", "get", "myapp/a"]), b"2");
    laptop.ok(&["status"]);
}

#[test]
fn keygen_does_not_replace_an_identity() {
    let dev = Machine::ready();
    let key = fs::read(dev.file("config/kamukkam/identity.key")).unwrap();
    let again = ["identity", "keygen", "--label", "x", "--store", &dev.store];
    assert!(dev.fails(&again).contains("already has an identity"));
    assert_eq!(
        fs::read(dev.file("config/kamukkam/identity.key")).unwrap(),
        key
    );
    dev.fails(&["identity", "keygen", "--label", "x"]);
}

/// Awkward for a shell, a parser, or both.
const AWKWARD: &str = "a'b\"c $HOME `id` $(id) \\ \\n ; & \n  two  # x %s !! தமிழ்";

/// A machine in a project folder that `init` set up.
fn project() -> Machine {
    let m = Machine::new();
    m.ok(&[
        "init", "--store", &m.store, "--label", "dev", "--bundle", "myapp",
    ]);
    m
}

#[test]
fn a_project_file_supplies_the_store_and_bundle() {
    let m = project();
    let written = fs::read_to_string(m.file("kamukkam.toml")).unwrap();
    let url: StoreUrl = m.store.parse().unwrap();
    let endpoint = url
        .endpoint()
        .map_or(String::new(), |e| format!("endpoint = \"{e}\"\n"));
    let code = m.shown_code();
    let expected = format!(
        "store = \"{}\"\n{endpoint}bundle = \"myapp\"\ntrust = \"{code}\"\n",
        url.url()
    );
    assert_eq!(written, expected);
    m.set("API_KEY", b"1");
    assert_eq!(m.ok(&["secret", "get", "API_KEY"]), b"1");
    assert_eq!(m.ok(&["secret", "get", "myapp/API_KEY"]), b"1");
    m.set("API_KEY", b"2");
    m.ok(&["secret", "rollback", "--to", "1"]);
    assert_eq!(text(&m.ok(&["secret", "versions"])).lines().count(), 4);

    // It also applies in folders below, and is checked strictly.
    fs::create_dir_all(m.file("src/deep")).unwrap();
    let below = m
        .command(&["secret", "get", "API_KEY"])
        .current_dir(m.file("src/deep"))
        .output()
        .unwrap();
    assert_eq!(below.stdout, b"1");
    fs::write(
        m.file("kamukkam.toml"),
        format!("{written}password = \"x\"\n"),
    )
    .unwrap();
    assert!(
        m.fails(&["secret", "get", "API_KEY"])
            .contains("kamukkam.toml is not valid")
    );
}

#[test]
fn a_teammate_joins_from_the_project_file() {
    let dev = project();
    dev.set("API_KEY", b"1");
    let mate = Machine {
        home: tempfile::tempdir().unwrap(),
        store: dev.store.clone(),
        directory: dev.directory.clone(),
        reader: false,
    };
    // As if cloned.
    fs::copy(dev.file("kamukkam.toml"), mate.file("kamukkam.toml")).unwrap();
    assert!(
        mate.fails(&["env", "exec", "true"])
            .contains("identity keygen")
    );
    mate.ok(&["identity", "keygen", "--label", "mate"]);
    dev.onboard("mate", &mate, "myapp");
    assert_eq!(mate.ok(&["env", "exec", "printenv", "API_KEY"]), b"1\n");

    // Their identity can join, or create, any number of other projects.
    let store = below(&mate.store, "second");
    fs::remove_file(mate.file("kamukkam.toml")).unwrap();
    mate.ok(&[
        "init", "--store", &store, "--label", "mate", "--bundle", "other",
    ]);
    mate.set("TOKEN", b"t");
    assert_eq!(mate.ok(&["env", "exec", "printenv", "TOKEN"]), b"t\n");
}

#[test]
fn exec_runs_a_command_with_the_secrets() {
    let m = project();
    m.set("AWKWARD", AWKWARD.as_bytes());
    m.set("PLAIN", b"new");
    m.set("not-a-variable", b"x");
    m.set("BINARY", b"a\0b");
    m.set("KAMUKKAM_STORE", b"file:///elsewhere");
    let output = m
        .command(&[
            "env",
            "exec",
            "--",
            "sh",
            "-c",
            "printf %s \"$AWKWARD\"; exit 7",
        ])
        .output()
        .unwrap();
    assert_eq!(text(&output.stdout), AWKWARD);
    assert_eq!(output.status.code(), Some(7));
    let warnings = text(&output.stderr);
    for name in ["not-a-variable", "BINARY", "KAMUKKAM_STORE"] {
        assert!(warnings.contains(name), "{warnings}");
    }
    assert!(!warnings.contains("elsewhere"));

    // The rest of the environment stays, and arguments are not mistaken for ours.
    let output = m
        .command(&[
            "env",
            "exec",
            "sh",
            "-c",
            "echo $PLAIN $KEPT $1",
            "x",
            "--bundle",
        ])
        .env("PLAIN", "old")
        .env("KEPT", "kept")
        .output()
        .unwrap();
    assert_eq!(text(&output.stdout), "new kept --bundle\n");
    assert_eq!(
        m.run(&["env", "exec", "no-such-command"]).status.code(),
        Some(127)
    );
    assert!(
        m.fails(&["env", "exec", "--bundle", "nope", "true"])
            .contains("does not exist")
    );
}

#[test]
fn import_reads_a_dotenv_file() {
    let m = project();
    m.set("KEPT", b"k");
    m.set("CHANGED", b"old");
    let file = m.file(".env");
    fs::write(&file, "# local\nCHANGED=new\nexport KEY='a b'\nEMPTY=\n").unwrap();
    let output = m.run(&["secret", "import", ".env"]);
    let message = text(&output.stderr);
    assert!(output.status.success(), "{message}");
    assert!(
        message.contains("changed  CHANGED") && message.contains("added    KEY"),
        "{message}"
    );
    assert!(
        message.contains("EMPTY is empty") && !message.contains("a b"),
        "{message}"
    );
    assert!(message.contains("now at revision 3"), "{message}");
    assert_eq!(m.ok(&["secret", "get", "KEY"]), b"a b");
    assert_eq!(m.ok(&["secret", "get", "KEPT"]), b"k");

    fs::write(&file, "GOOD=1\nhunter2\n").unwrap();
    let message = m.fails(&["secret", "import", ".env"]);
    assert!(
        message.contains("line 2") && !message.contains("hunter2"),
        "{message}"
    );
    assert!(m.fails(&["secret", "get", "GOOD"]).contains("has no key"));
}

/// The shells to test. bash is always there. The others are used if installed.
fn shells() -> Vec<&'static str> {
    ["bash", "zsh", "fish"]
        .into_iter()
        .filter(|shell| {
            let found = Command::new(shell).arg("--version").output().is_ok();
            assert!(found || *shell != "bash", "bash is needed for this test");
            found
        })
        .collect()
}

impl Machine {
    fn shell(&self, shell: &str, script: &str) -> Output {
        let program = env!("CARGO_BIN_EXE_kmk");
        let mut command = Command::new(shell);
        // The same environment as for the command itself.
        for (name, value) in self.command(&[]).get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        command
            .args(["-c", &script.replace("@BIN", program)])
            .current_dir(self.home.path())
            .output()
            .unwrap()
    }
}

#[test]
fn export_survives_every_shell() {
    let m = project();
    m.set("AWKWARD", AWKWARD.as_bytes());
    for shell in shells() {
        let script = match shell {
            "fish" => "@BIN env export fish | source; printenv AWKWARD",
            "zsh" => "eval \"$(@BIN env export zsh)\"; printenv AWKWARD",
            _ => "eval \"$(@BIN env export)\"; printenv AWKWARD",
        };
        let output = m.shell(shell, script);
        assert_eq!(
            text(&output.stdout),
            format!("{AWKWARD}\n"),
            "{shell}: {output:?}"
        );
    }
}

#[test]
fn the_hook_loads_and_unloads() {
    let m = project();
    m.set("SECRET", b"it's");
    m.set("SHARED", b"project");
    fs::create_dir(m.file("inside")).unwrap();
    for shell in shells() {
        // Runs what the hook runs before each prompt.
        let (start, prompt) = match shell {
            "fish" => (
                "@BIN env hook fish | source; set -gx SHARED mine",
                "_kamukkam_hook",
            ),
            "zsh" => (
                "eval \"$(@BIN env hook zsh)\"; export SHARED=mine",
                "_kamukkam_hook",
            ),
            _ => (
                "eval \"$(@BIN env hook bash)\"; export SHARED=mine",
                "_kamukkam_hook",
            ),
        };
        let show = "echo \"[$SECRET][$SHARED]\"";
        let script = format!(
            "{start}
            {prompt}; {show}
            cd inside; {prompt}; {show}
            cd /; {prompt}; {show}
            {prompt}; echo \"<$KAMUKKAM_ENV>\""
        );
        let output = m.shell(shell, &script);
        let message = text(&output.stderr);
        assert_eq!(
            text(&output.stdout),
            "[it's][project]\n[it's][project]\n[][mine]\n<>\n",
            "{shell}: {message}"
        );
        // Once on entering and once on leaving. Not at every prompt.
        assert_eq!(
            message.matches("loaded myapp: SECRET SHARED").count(),
            1,
            "{message}"
        );
        assert_eq!(message.matches("unloaded").count(), 1, "{message}");
        assert!(!message.contains("it's"), "{message}");
    }
}

#[test]
fn the_hook_needs_approval_for_each_version_of_the_file() {
    let m = project();
    m.set("SECRET", b"one");
    m.set("other/SECRET", b"two");
    let run = |script: &str| {
        let output = m.shell(
            "bash",
            &format!("eval \"$(@BIN env hook bash)\"\nH=_kamukkam_hook\n{script}"),
        );
        (text(&output.stdout), text(&output.stderr))
    };
    let show = "$H; echo \"[$SECRET]\"";
    assert_eq!(run(show).0, "[one]\n");

    // A change to the file, as could arrive with a pull, is not trusted.
    let file = fs::read_to_string(m.file("kamukkam.toml")).unwrap();
    fs::write(m.file("kamukkam.toml"), file.replace("myapp", "other")).unwrap();
    let (out, message) = run(&format!("{show}; {show}"));
    assert_eq!(out, "[]\n[]\n");
    assert_eq!(message.matches("env allow").count(), 1, "{message}");
    let (out, _) = run(&format!(
        "{show}; @BIN env allow >/dev/null; {show}; @BIN env deny >/dev/null; {show}"
    ));
    assert_eq!(out, "[]\n[two]\n[]\n");

    // New values arrive on request.
    fs::write(m.file("kamukkam.toml"), &file).unwrap();
    let set = "printf 1.1 | @BIN secret set SECRET --stdin 2>/dev/null";
    let (out, _) = run(&format!("{show}; {set}; {show}; @BIN env reload; {show}"));
    assert_eq!(out, "[one]\n[one]\n[1.1]\n");

    // Damage is reported once, clears the secrets, and does not stop the shell.
    let (out, message) = run(&format!(
        "{show}; echo broken > kamukkam.toml; {show}; {show}"
    ));
    assert_eq!(out, "[1.1]\n[]\n[]\n");
    assert_eq!(message.matches("is not valid").count(), 1, "{message}");
}

#[test]
fn a_value_can_be_piped_in_with_a_dash() {
    let m = project();
    let output = m.pipe(&["secret", "set", "KEY", "-"], b"pasted");
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(!text(&output.stderr).contains("newline"));
    assert_eq!(m.ok(&["secret", "get", "KEY"]), b"pasted");

    let output = m.pipe(&["secret", "set", "KEY", "-"], b"line\n");
    assert!(text(&output.stderr).contains("ends with a newline"));
    assert_eq!(m.ok(&["secret", "get", "KEY"]), b"line\n");
    let output = m.pipe(&["secret", "set", "KEY", "-"], b"-----BEGIN\nx\n");
    assert!(!text(&output.stderr).contains("newline"));

    let message = m.fails(&["secret", "set", "KEY", "hunter2"]);
    assert!(!message.contains("hunter2"), "{message}");
    m.fails(&["secret", "set", "KEY", "-", "--stdin"]);
}

#[test]
fn removal_lists_everything_the_identity_could_read() {
    let dev = project();
    dev.set("BEFORE", b"b");
    dev.ok(&["secret", "delete", "BEFORE"]);
    for key in ["KEPT", "DELETED", "ROTATED"] {
        dev.set(key, b"1");
    }
    let vm = dev.vm("vm");
    dev.onboard("vm", &vm, "myapp");
    dev.set("UNDONE", b"1");
    dev.ok(&["secret", "rollback", "--to", "6"]);
    dev.ok(&["secret", "delete", "DELETED"]);
    dev.set("ROTATED", b"2");

    let remove = ["identity", "remove", "--label", "vm", "--yes"];
    let output = text(&dev.ok(&remove));
    let (current, past) = output.split_once("no longer here").expect(&output);
    assert!(
        current.contains("myapp/KEPT") && current.contains("myapp/ROTATED"),
        "{output}"
    );
    assert!(
        past.contains("myapp/DELETED") && past.contains("myapp/UNDONE"),
        "{output}"
    );
    assert!(!output.contains("BEFORE"), "{output}");

    // Once a secret has been changed, running it again leaves it out.
    dev.set("KEPT", b"2");
    let output = text(&dev.ok(&remove));
    assert!(
        !output.contains("KEPT") && output.contains("ROTATED"),
        "{output}"
    );

    // What each side sees from then on.
    assert!(
        vm.fails(&["secret", "get", "myapp/KEPT"])
            .contains("probably removed")
    );
    let again = dev.add("vm", &vm.public_file(), "myapp");
    assert!(!again.status.success());
    assert!(
        text(&again.stderr).contains("a new key and a new label"),
        "{again:?}"
    );
}

#[test]
fn init_on_your_own_store_makes_no_false_claims() {
    let dev = project();
    let init = [
        "init", "--store", &dev.store, "--label", "dev", "--bundle", "myapp",
    ];
    let output = text(&dev.ok(&init));
    assert!(output.contains("already has access"), "{output}");
    assert!(
        !output.contains("only way") && !output.contains("Created"),
        "{output}"
    );
}

#[test]
fn init_shows_the_file_it_creates_or_uses_the_one_there() {
    let m = Machine::new();
    let url: StoreUrl = m.store.parse().unwrap();
    assert!(
        m.fails(&["init", "--label", "dev"])
            .contains("--store and --bundle")
    );
    let mut args = vec![
        "init",
        "--label",
        "dev",
        "--bundle",
        "myapp",
        "--store",
        url.url(),
    ];
    if let Some(endpoint) = url.endpoint() {
        args.extend(["--endpoint", endpoint]);
    }
    let shown = text(&m.ok(&args));
    let written = fs::read_to_string(m.file("kamukkam.toml")).unwrap();
    for line in written.lines() {
        assert!(shown.contains(&format!("\n  {line}\n")), "{shown}");
    }

    // A file written by hand is enough.
    let other = Machine::new();
    let url: StoreUrl = other.store.parse().unwrap();
    let store = written.lines().next().unwrap();
    let hand = written.replace(store, &format!("store = \"{}\"", url.url()));
    fs::write(other.file("kamukkam.toml"), format!("# ours\n{hand}")).unwrap();
    let shown = text(&other.ok(&["init", "--label", "dev"]));
    // It gets the code for this store, in place of the one it was copied with.
    let code = other.shown_code();
    assert!(
        shown.contains("Created a store") && shown.contains("  # ours"),
        "{shown}"
    );
    let saved = fs::read_to_string(other.file("kamukkam.toml")).unwrap();
    assert!(
        saved.starts_with(
            "# ours
"
        ) && saved.contains(&code),
        "{saved}"
    );
    assert_eq!(saved.matches("trust").count(), 1);
    other.set("KEY", b"1");
    assert_eq!(other.ok(&["env", "exec", "printenv", "KEY"]), b"1\n");
    // The machine's own settings are complete too, away from the project.
    let away = other
        .command(&["secret", "get", "myapp/KEY"])
        .current_dir("/")
        .output()
        .unwrap();
    assert_eq!(away.stdout, b"1");
    m.fails(&["init", "--label", "dev", "--endpoint", "http://localhost:1"]);
}

#[test]
fn a_teammate_only_needs_the_project_and_approval() {
    let dev = project();
    dev.set("KEY", b"1");
    let file = fs::read_to_string(dev.file("kamukkam.toml")).unwrap();
    fs::write(dev.file("kamukkam.toml"), format!("# keep me\n{file}")).unwrap();
    let mate = dev.clone_project();
    let keygen = text(&mate.ok(&["identity", "keygen", "--label", "mate"]));
    assert!(keygen.contains("git pull"), "{keygen}");
    // Showing the identity works before there is any access.
    mate.ok(&["identity", "show"]);
    assert!(
        mate.fails(&["secret", "get", "KEY"])
            .contains("does not have access yet")
    );

    let added = dev.add("mate", &mate.public_file(), "myapp");
    assert!(
        text(&added.stdout).contains("now in kamukkam.toml"),
        "{added:?}"
    );
    let updated = fs::read_to_string(dev.file("kamukkam.toml")).unwrap();
    assert!(updated.starts_with("# keep me\nstore ="), "{updated}");
    assert!(updated.contains(&trust_code(&added)), "{updated}");
    // Still the old file, until it is pulled.
    assert!(mate.fails(&["secret", "get", "KEY"]).contains("pull it"));
    mate.pull(&dev);
    let first = mate.run(&["secret", "get", "KEY"]);
    assert_eq!(first.stdout, b"1");
    assert!(text(&first.stderr).contains("now trusts"));
    assert!(mate.run(&["secret", "get", "KEY"]).stderr.is_empty());

    // A wrong code is refused, and an older one does not replace a newer one.
    let stranger = dev.clone_project();
    let code = trust_code(&added);
    let wrong = format!("{}{}", &code[..2], "0".repeat(32));
    fs::write(
        stranger.file("kamukkam.toml"),
        updated.replace(&code, &wrong),
    )
    .unwrap();
    stranger.ok(&["identity", "keygen", "--label", "stranger"]);
    assert!(
        stranger
            .fails(&["secret", "get", "KEY"])
            .contains("does not match")
    );
    fs::write(mate.file("kamukkam.toml"), &updated).unwrap();
    dev.ok(&["identity", "remove", "--label", "mate", "--yes"]);
    assert!(
        !fs::read_to_string(dev.file("kamukkam.toml"))
            .unwrap()
            .contains(&code)
    );
}

#[test]
fn the_project_and_a_recovery_key_are_enough() {
    let dev = project();
    dev.set("KEY", b"1");
    let safe = tempfile::tempdir().unwrap();
    let key = safe.path().join("recovery.key");
    let key = key.to_str().unwrap();
    dev.ok(&["identity", "keygen", "--label", "recovery", "--output", key]);
    assert!(
        dev.add("recovery", &format!("{key}.pub"), "*")
            .status
            .success()
    );

    let new = dev.clone_project();
    drop(dev);
    new.ok(&["identity", "keygen", "--label", "dev-2"]);
    let file = new.public_file();
    let public: PublicIdentity = fs::read_to_string(&file).unwrap().parse().unwrap();
    let fingerprint = public.fingerprint().to_string();
    for args in [
        &[
            "identity",
            "add",
            "--label",
            "dev-2",
            "--pubkey-file",
            &file,
            "--scope",
            "*",
            "--fingerprint",
            &fingerprint,
        ][..],
        &["identity", "remove", "--label", "dev", "--yes"],
    ] {
        let output = new
            .command(args)
            .env("KAMUKKAM_IDENTITY_FILE", key)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
    }
    assert_eq!(new.ok(&["secret", "get", "KEY"]), b"1");
    new.ok(&["status"]);
}

#[test]
fn the_hook_does_not_ask_again_when_someone_joins() {
    let dev = project();
    dev.set("SECRET", b"1");
    let mate = dev.clone_project();
    mate.ok(&["identity", "keygen", "--label", "mate"]);
    assert!(
        dev.add("mate", &mate.public_file(), "myapp")
            .status
            .success()
    );
    let output = dev.shell(
        "bash",
        "eval \"$(@BIN env hook bash)\"; _kamukkam_hook; echo \"[$SECRET]\"",
    );
    assert_eq!(text(&output.stdout), "[1]\n", "{output:?}");
}

/// Needs a store that is reached over the network, so it only runs with
/// `KAMUKKAM_TEST_STORE`. The core library tests cover the rest.
#[test]
fn exec_uses_the_saved_copy_when_offline() {
    let m = project();
    if m.store.starts_with("file:") {
        eprintln!("skipped: not a network store");
        return;
    }
    m.set("KEY", b"1");
    let offline = |args: &[&str]| {
        let mut command = m.command(args);
        for name in ["HTTPS_PROXY", "HTTP_PROXY"] {
            command.env(name, "http://127.0.0.1:9");
        }
        command.env("NO_PROXY", "").output().unwrap()
    };
    let output = offline(&["env", "exec", "printenv", "KEY"]);
    assert_eq!(output.stdout, b"1\n", "{output:?}");
    assert!(text(&output.stderr).contains("saved copy of myapp, revision 1"));
    // Everything else says that it could not reach the store.
    assert!(
        !offline(&["secret", "set", "KEY", "--file", "/dev/null"])
            .status
            .success()
    );
    assert!(!offline(&["secret", "get", "KEY"]).status.success());
    // Without a copy there is nothing to fall back on.
    fs::remove_dir_all(m.file("cache")).unwrap();
    assert!(
        !offline(&["env", "exec", "printenv", "KEY"])
            .status
            .success()
    );
}
