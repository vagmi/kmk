//! Runs the real command against a store.
//!
//! The store is a temporary directory, unless `KAMUKKAM_TEST_STORE` holds the
//! URL of an empty location such as `gs://bucket/prefix`. Each test then uses
//! its own prefix below it. Nothing is deleted afterwards.

use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use kamukkam_core::{FileWitness, IdentityKey, Scope, StoreUrl, Vault};

/// One person's machine: a home directory, and the store it uses.
struct Machine {
    home: tempfile::TempDir,
    store: String,
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

impl Machine {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let store = match std::env::var("KAMUKKAM_TEST_STORE") {
            Ok(base) => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                format!("{base}/{}-{}", std::process::id(), now.as_nanos())
            }
            Err(_) => format!("file://{}/store", home.path().display()),
        };
        Self { home, store }
    }

    fn ready() -> Self {
        let machine = Self::new();
        machine.ok(&["init", "--store", &machine.store, "--label", "dev"]);
        machine
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kamukkam"));
        command.args(args).stdin(Stdio::null());
        // Leaves cloud credentials alone, and nothing else that matters here.
        for name in [
            "KAMUKKAM_STORE",
            "KAMUKKAM_CONFIG",
            "KAMUKKAM_IDENTITY_FILE",
        ] {
            command.env_remove(name);
        }
        command
            .env("XDG_CONFIG_HOME", self.home.path().join("config"))
            .env("XDG_STATE_HOME", self.home.path().join("state"));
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
    fn vault(&self) -> Vault {
        let key: IdentityKey = fs::read_to_string(self.file("config/kamukkam/identity.key"))
            .unwrap()
            .parse()
            .unwrap();
        let mut stores = fs::read_dir(self.file("state/kamukkam/stores")).unwrap();
        let witness = stores.next().unwrap().unwrap().path().join("seen.json");
        let (store, prefix) = self.store.parse::<StoreUrl>().unwrap().open().unwrap();
        Vault::new(store, prefix, key, Arc::new(FileWitness::new(witness)))
    }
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
    for path in ["myapp", "myapp/", "my.app/a", "../a", "myapp/a/b"] {
        m.fails(&["secret", "get", path]);
    }
    // A value on the command line would end up in shell history.
    assert!(
        m.fails(&["secret", "set", "myapp/a", "value"])
            .contains("unexpected argument")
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
    assert!(m.fails(&["status"]).contains("kamukkam init"));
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
    block_on(
        m.vault()
            .add_identity(&"vm".parse().unwrap(), &new, &Scope::All),
    )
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

    block_on(m.vault().revoke_identity(&"vm".parse().unwrap())).unwrap();
    let status = m.run(&["status"]);
    assert!(text(&status.stdout).contains("vm still has access but should not"));
    m.ok(&["secret", "reencrypt", "myapp"]);
    m.ok(&["status"]);
}
