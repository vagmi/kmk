//! The `kamukkam` command.

mod config;
mod input;
mod message;
mod secret;
mod setup;

use std::{path::PathBuf, process::ExitCode};

use clap::{Args, Parser, Subcommand};
use kamukkam_core::{BundleName, Error, KeyName, Label, Revision, StoreUrl};

/// Encrypted secrets on object storage, for Podman and people.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new store, with this machine as its first identity
    Init {
        /// Where to keep the secrets, such as gs://bucket/prefix
        #[arg(long)]
        store: StoreUrl,
        /// A name for this machine's identity
        #[arg(long)]
        label: Label,
    },
    /// Check the store, this identity, and who can read each bundle
    Status,
    /// Read and change secrets
    #[command(subcommand)]
    Secret(SecretCommand),
}

#[derive(Subcommand)]
enum SecretCommand {
    /// Create or update a secret, asking for its value unless told otherwise
    Set {
        /// <bundle>/<key>
        path: SecretPath,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        recipients: Recipients,
    },
    /// Print the value of a secret
    Get {
        /// <bundle>/<key>
        path: SecretPath,
    },
    /// Remove a secret. Earlier revisions still contain it
    Delete {
        /// <bundle>/<key>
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
        bundle: BundleName,
        /// How many revisions to show
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Restore the contents of an earlier revision, as a new revision
    Rollback {
        bundle: BundleName,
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

#[derive(Args)]
#[group(multiple = false)]
struct Source {
    /// Read the value from standard input, exactly as it is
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
    bundle: BundleName,
    key: KeyName,
}

impl std::str::FromStr for SecretPath {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let (bundle, key) = value
            .split_once('/')
            .ok_or("expected <bundle>/<key>, such as myapp/db_password")?;
        Ok(Self {
            bundle: bundle.parse().map_err(|e: Error| e.to_string())?,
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
        Command::Init { store, label } => setup::init(store, label).await,
        Command::Status => setup::status().await,
        Command::Secret(command) => secret::run(command).await,
    }
}

fn hint(error: &Error) -> Option<&'static str> {
    Some(match error {
        Error::NotInitialised => "run `kamukkam init` to create a store here",
        Error::NotARecipient { .. } => {
            "someone who can read it must run `kamukkam secret reencrypt`, if this identity should have access"
        }
        Error::NewRecipients(_) => {
            "rerun in a terminal to review them, or pass --allow-new-recipients"
        }
        Error::Corrupt { .. } | Error::Untrusted { .. } | Error::Misplaced { .. } => {
            "`kamukkam secret versions` and `kamukkam secret rollback` can restore an earlier revision of a bundle"
        }
        _ => return None,
    })
}
