//! The `kmk` command.

mod config;
mod dotenv;
mod environment;
mod identity;
mod input;
mod message;
mod offline;
mod podman;
mod project;
mod secret;
mod setup;

use std::{ffi::OsString, path::PathBuf, process::ExitCode};

use clap::{Args, Parser, Subcommand};
use kamukkam_core::{Anchor, BundleName, Error, KeyName, Label, Revision, Scope, StoreUrl};

/// Encrypted secrets on object storage, shared by a team and its servers.
#[derive(Parser)]
#[command(name = "kmk", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new store, with this machine as its first identity
    Init {
        #[command(flatten)]
        store: StoreArgs,
        /// A name for this machine's identity
        #[arg(long)]
        label: Label,
        /// Also write kamukkam.toml here, for a project that uses this bundle
        #[arg(long)]
        bundle: Option<BundleName>,
    },
    /// Check the store, this identity, and that everyone's access is up to date
    Status,
    /// Manage who can use the store
    #[command(subcommand)]
    Identity(IdentityCommand),
    /// Use a project's secrets as environment variables
    #[command(subcommand)]
    Env(EnvCommand),
    /// Read and change secrets
    #[command(subcommand)]
    Secret(SecretCommand),
    /// Make secrets available to Podman containers on this machine
    #[command(subcommand)]
    Podman(PodmanCommand),
}

/// Which store to use. A kamukkam.toml in the project can say this instead.
#[derive(Args)]
struct StoreArgs {
    /// Where the secrets are, such as gs://bucket/prefix or s3://bucket/prefix.
    /// Taken from kamukkam.toml by default
    #[arg(long, value_name = "URL")]
    store: Option<String>,
    /// The server to use instead of Amazon S3, such as http://localhost:8333
    #[arg(long, value_name = "URL", requires = "store")]
    endpoint: Option<String>,
    /// The region of an S3 bucket
    #[arg(long, requires = "store")]
    region: Option<String>,
}

impl StoreArgs {
    fn url(&self) -> kamukkam_core::Result<Option<StoreUrl>> {
        self.store
            .as_ref()
            .map(|url| StoreUrl::from_parts(url, self.endpoint.as_deref(), self.region.as_deref()))
            .transpose()
    }
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Create a key for this machine, or into a file. Does not contact the store
    Keygen {
        /// A name for the identity
        #[arg(long)]
        label: Label,
        #[command(flatten)]
        store: StoreArgs,
        /// Write the key to this file instead, such as for a recovery key
        #[arg(long, value_name = "PATH", conflicts_with = "store")]
        output: Option<PathBuf>,
    },
    /// Show this machine's identity
    Show {
        /// Print only the public identity, for `identity add`
        #[arg(long)]
        public: bool,
    },
    /// Start trusting the store on this machine, with the code from `identity add`
    Trust { code: Anchor },
    /// List every identity
    List,
    /// Give another machine or person access, or widen the access they have
    Add {
        #[arg(long)]
        label: Label,
        /// The file holding the public identity, or - for standard input
        #[arg(long, value_name = "PATH")]
        pubkey_file: PathBuf,
        /// Bundles separated by commas, or * for all. They need not exist yet
        #[arg(long)]
        scope: Scope,
        /// Continue without asking, if the fingerprint is this one
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Take away an identity's access. This is permanent
    Remove {
        #[arg(long)]
        label: Label,
        /// Do not ask first
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum EnvCommand {
    /// Run a command with the project's secrets in its environment
    Exec {
        /// Use this bundle instead of the one in kamukkam.toml
        #[arg(long)]
        bundle: Option<BundleName>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
    /// Print shell commands that set the project's secrets, for use with eval
    Export {
        #[arg(long)]
        bundle: Option<BundleName>,
        #[arg(value_enum, default_value_t = Shell::Bash)]
        shell: Shell,
    },
    /// Print a script that loads secrets on entering a project, for a shell's startup file
    Hook {
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Let the shell hook load this project's secrets
    Allow,
    /// Stop the shell hook from loading this project's secrets
    Deny,
    /// Have the shell hook fetch the secrets again
    Reload,
    /// Called by the shell hook before each prompt
    #[command(hide = true)]
    Update {
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Shell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Subcommand)]
enum SecretCommand {
    /// Create or update a secret, asking for its value unless told otherwise
    Set {
        /// <bundle>/<key>, or only <key> in a project with a kamukkam.toml
        path: SecretPath,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        recipients: Recipients,
    },
    /// Add every variable in a .env file, in one new revision
    Import {
        /// The file to read, or - for standard input
        file: PathBuf,
        /// Use this bundle instead of the one in kamukkam.toml
        #[arg(long)]
        bundle: Option<BundleName>,
        #[command(flatten)]
        recipients: Recipients,
    },
    /// Print the value of a secret
    Get {
        /// <bundle>/<key>, or only <key> in a project with a kamukkam.toml
        path: SecretPath,
    },
    /// Remove a secret. Earlier revisions still contain it
    Delete {
        /// <bundle>/<key>, or only <key> in a project with a kamukkam.toml
        path: SecretPath,
        #[command(flatten)]
        recipients: Recipients,
    },
    /// List secrets as <bundle>/<key>, without their values
    List {
        /// Only list this bundle
        bundle: Option<BundleName>,
    },
    /// List the revisions of a bundle, newest first
    Versions {
        /// Taken from kamukkam.toml by default
        bundle: Option<BundleName>,
        /// How many revisions to show
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Restore the contents of an earlier revision, as a new revision
    Rollback {
        /// Taken from kamukkam.toml by default
        bundle: Option<BundleName>,
        /// The revision to restore
        #[arg(long, value_parser = parse_revision)]
        to: Revision,
        #[command(flatten)]
        recipients: Recipients,
    },
    /// Encrypt to the identities that should have access now
    Reencrypt {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        bundle: Option<BundleName>,
        /// Every bundle in this identity's scope
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum PodmanCommand {
    /// Sync now, and set up systemd to do it at boot and every 15 minutes
    Install,
    /// Register every secret in scope with Podman, as <bundle>.<key>
    Sync,
    /// Called by Podman for the value of a secret
    Lookup {
        /// <bundle>/<key>
        path: SecretPath,
    },
    /// Called by Podman, which keeps its own list
    #[command(hide = true)]
    List,
    /// Called by Podman when a secret is registered
    #[command(hide = true)]
    Store,
    /// Called by Podman when a registration is removed
    #[command(hide = true)]
    Delete,
}

#[derive(Args)]
#[group(multiple = false)]
struct Source {
    /// Read the value from standard input, as in `pbpaste | kmk secret set KEY -`
    #[arg(value_name = "-", allow_hyphen_values = true)]
    dash: Option<String>,
    /// The same as -
    #[arg(long)]
    stdin: bool,
    /// Read the value from a file, exactly as it is
    #[arg(long, value_name = "PATH")]
    file: Option<PathBuf>,
}

#[derive(Args)]
struct Recipients {
    /// Do not ask before giving newly added identities access to the bundle
    #[arg(long)]
    allow_new_recipients: bool,
}

#[derive(Clone)]
struct SecretPath {
    /// Taken from kamukkam.toml if missing.
    bundle: Option<BundleName>,
    key: KeyName,
}

impl std::str::FromStr for SecretPath {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let (bundle, key) = match value.split_once('/') {
            Some((bundle, key)) => {
                let bundle = bundle.parse().map_err(|e: Error| e.to_string())?;
                (Some(bundle), key)
            }
            None => (None, value),
        };
        Ok(Self {
            bundle,
            key: key.parse().map_err(|e: Error| e.to_string())?,
        })
    }
}

fn parse_revision(value: &str) -> Result<Revision, String> {
    let number: u32 = value.parse().map_err(|_| "expected a number".to_owned())?;
    number.try_into().map_err(|e: Error| e.to_string())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the async runtime must start");
    match runtime.block_on(run(cli.command)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {}", message::describe(&error));
            if let Some(hint) = error.downcast_ref::<Error>().and_then(hint) {
                eprintln!("hint: {hint}");
            }
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Command) -> anyhow::Result<ExitCode> {
    match command {
        Command::Init {
            store,
            label,
            bundle,
        } => setup::init(store.url()?, label, bundle).await,
        Command::Status => setup::status().await,
        Command::Env(command) => environment::run(command).await,
        Command::Identity(command) => identity::run(command).await,
        Command::Secret(command) => secret::run(command).await,
        Command::Podman(command) => podman::run(command).await,
    }
}

fn hint(error: &Error) -> Option<&'static str> {
    Some(match error {
        Error::NotTrusted => {
            "get the latest kamukkam.toml, or run `kmk identity trust <code>` with the code that `kmk identity add` printed"
        }
        Error::AnchorMismatch => {
            "each store has its own codes; if this is the right one, someone may have replaced the store"
        }
        Error::AlreadyInitialised => {
            "to join it, run `kmk identity keygen --label <name> --store <url>`"
        }
        Error::NotInitialised => "run `kmk init` to create a store here",
        Error::NotARecipient { .. } => {
            "if this identity should have access, someone who has it must run `kmk identity add` or `kmk secret reencrypt`"
        }
        Error::NewRecipients(_) => {
            "rerun in a terminal to review them, or pass --allow-new-recipients"
        }
        Error::Corrupt { .. } | Error::Untrusted { .. } | Error::Misplaced { .. } => {
            "`kmk secret versions` and `kmk secret rollback` can restore an earlier revision of a bundle"
        }
        _ => return None,
    })
}
