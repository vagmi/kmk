use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    fs,
    io::{self, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        process::CommandExt,
    },
    path::PathBuf,
    process::{Command, ExitCode},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use base64::{Engine, prelude::BASE64_STANDARD};
use kamukkam_core::{Bundle, BundleName, Error, SecretValue, Vault};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    EnvCommand, Shell,
    config::{self, Locations},
    dotenv::is_variable_name,
    message,
    project::{self, FILE_NAME, Project},
};

/// Holds what the shell hook has loaded, and what to put back afterwards.
const STATE: &str = "KAMUKKAM_ENV";

type Variables = BTreeMap<String, SecretValue>;

pub async fn run(command: EnvCommand) -> Result<ExitCode> {
    match command {
        EnvCommand::Exec { bundle, command } => exec(bundle, command).await,
        EnvCommand::Export { bundle, shell } => {
            let variables = load(&project::bundle_or_default(bundle)?).await?;
            let mut script = Script::new(shell);
            for (name, value) in &variables {
                script.set(name, value.expose());
            }
            script.print()
        }
        EnvCommand::Hook { shell } => {
            print!("{}", hook(shell)?);
            Ok(ExitCode::SUCCESS)
        }
        EnvCommand::Allow => allow(),
        EnvCommand::Deny => deny(),
        EnvCommand::Reload => reload(),
        EnvCommand::Update { shell } => update(shell).await,
    }
}

/// How long to wait for the store when there is a saved copy to use instead.
const PATIENCE: Duration = Duration::from_secs(5);

/// Reads the newest revision, or the saved one if the store cannot be reached.
async fn read(vault: &Vault, name: &BundleName) -> Result<Bundle> {
    let missing = || Error::BundleNotFound(name.clone());
    let live = vault.bundle(name);
    // Problems with the copy do not matter unless it is needed.
    let Some(saved) = vault.cached_bundle(name).ok().flatten() else {
        return Ok(live.await?.ok_or_else(missing)?);
    };
    let reason = match tokio::time::timeout(PATIENCE, live).await {
        Err(_) => "object store: no answer".to_owned(),
        Ok(Err(error)) if error.is_unreachable() => message::describe(&error.into()),
        Ok(result) => return Ok(result?.ok_or_else(missing)?),
    };
    eprintln!("warning: {reason}");
    eprintln!(
        "warning: using the saved copy of {name}, revision {} from {}",
        saved.revision,
        saved.updated_at.format("%Y-%m-%d %H:%M UTC")
    );
    Ok(saved)
}

async fn load(bundle: &BundleName) -> Result<Variables> {
    let vault = config::session().await?.vault;
    let bundle = read(&vault, bundle).await?;
    let mut variables = Variables::new();
    for (key, value) in bundle.secrets {
        let name = key.as_str();
        // Setting our own variables could redirect the commands that follow.
        if !is_variable_name(name) || name.starts_with("KAMUKKAM_") {
            eprintln!("warning: {name} cannot be an environment variable, so it was skipped");
        } else if value.expose().contains(&0) {
            eprintln!("warning: {name} is not text, so it was skipped");
        } else {
            variables.insert(name.to_owned(), value);
        }
    }
    Ok(variables)
}

async fn exec(bundle: Option<BundleName>, command: Vec<OsString>) -> Result<ExitCode> {
    let variables = load(&project::bundle_or_default(bundle)?).await?;
    let (program, arguments) = command.split_first().context("name a command to run")?;
    // Replaces this process, so signals and the exit code need no forwarding.
    let error = Command::new(program)
        .args(arguments)
        .envs(
            variables
                .iter()
                .map(|(name, value)| (name, OsStr::from_bytes(value.expose()))),
        )
        .exec();
    eprintln!("error: cannot run {}: {error}", program.display());
    // What shells use for "not found" and "cannot run".
    Ok(ExitCode::from(if error.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    }))
}

/// Shell commands, quoted so that values cannot be anything but values.
struct Script {
    shell: Shell,
    text: Zeroizing<Vec<u8>>,
}

impl Script {
    fn new(shell: Shell) -> Self {
        Self {
            shell,
            text: Zeroizing::default(),
        }
    }

    fn set(&mut self, name: &str, value: &[u8]) {
        let prefix = match self.shell {
            Shell::Bash | Shell::Zsh => format!("export {name}='"),
            Shell::Fish => format!("set -gx {name} '"),
        };
        self.text.extend_from_slice(prefix.as_bytes());
        for byte in value {
            match (self.shell, byte) {
                (Shell::Bash | Shell::Zsh, b'\'') => self.text.extend_from_slice(b"'\\''"),
                (Shell::Fish, b'\'' | b'\\') => self.text.extend_from_slice(&[b'\\', *byte]),
                _ => self.text.push(*byte),
            }
        }
        self.text.extend_from_slice(b"';\n");
    }

    fn unset(&mut self, name: &str) {
        let line = match self.shell {
            Shell::Bash | Shell::Zsh => format!("unset {name};\n"),
            Shell::Fish => format!("set -e {name};\n"),
        };
        self.text.extend_from_slice(line.as_bytes());
    }

    fn print(self) -> Result<ExitCode> {
        let mut out = io::stdout().lock();
        out.write_all(&self.text)?;
        out.flush()?;
        Ok(ExitCode::SUCCESS)
    }
}

fn hook(shell: Shell) -> Result<String> {
    // The full path, so that a project cannot substitute its own command.
    let program = env::current_exe().context("cannot find the path of this command")?;
    let program = program.to_str().context("the path is not valid text")?;
    let quoted = match shell {
        Shell::Bash | Shell::Zsh => format!("'{}'", program.replace('\'', "'\\''")),
        Shell::Fish => format!("'{}'", program.replace('\\', "\\\\").replace('\'', "\\'")),
    };
    Ok(match shell {
        Shell::Bash => format!(
            r#"_kamukkam_hook() {{
  local status=$?
  eval "$({quoted} env update bash)"
  return $status
}}
if [[ ";${{PROMPT_COMMAND[*]:-}};" != *_kamukkam_hook* ]]; then
  PROMPT_COMMAND="_kamukkam_hook${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}"
fi
"#
        ),
        Shell::Zsh => format!(
            r#"_kamukkam_hook() {{
  eval "$({quoted} env update zsh)"
}}
autoload -Uz add-zsh-hook
add-zsh-hook precmd _kamukkam_hook
"#
        ),
        Shell::Fish => format!(
            r#"function _kamukkam_hook --on-event fish_prompt
  {quoted} env update fish | source
end
"#
        ),
    })
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    /// What was loaded. If this has not changed, there is nothing to do.
    id: String,
    /// The value each variable had before, in base64, or none if it was not set.
    previous: BTreeMap<String, Option<String>>,
}

impl State {
    fn current() -> Option<Self> {
        let bytes = BASE64_STANDARD.decode(env::var(STATE).ok()?).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// The value a variable had before the hook changed anything.
    fn original(state: Option<&Self>, name: &str) -> Option<String> {
        match state.and_then(|state| state.previous.get(name)) {
            Some(previous) => previous.clone(),
            None => env::var_os(name).map(|value| BASE64_STANDARD.encode(value.into_vec())),
        }
    }
}

async fn update(shell: Shell) -> Result<ExitCode> {
    let locations = Locations::find()?;
    let state = State::current();
    // A broken project file must not break the prompt.
    let (project, problem) = match Project::find() {
        Ok(project) => (project, None),
        Err(error) => (None, Some(message::describe(&error))),
    };
    let allowed = match &project {
        Some(project) => approval(&locations, project).exists(),
        None => false,
    };
    let id = match (&project, &problem) {
        (None, None) => None,
        (Some(project), _) => {
            let reloaded = fs::read(reload_marker(&locations)).unwrap_or_default();
            Some(hash(&[
                project.path.as_os_str().as_bytes(),
                project.text.as_bytes(),
                &[u8::from(allowed)],
                &reloaded,
            ]))
        }
        (None, Some(problem)) => Some(hash(&[problem.as_bytes()])),
    };
    if state.as_ref().map(|state| &state.id) == id.as_ref() {
        return Ok(ExitCode::SUCCESS);
    }

    let mut script = Script::new(shell);
    let mut next = State::default();
    let mut variables = Variables::new();
    if let Some(problem) = problem {
        eprintln!("kmk: {problem}");
    } else if let Some(project) = &project {
        if !allowed {
            eprintln!(
                "kmk: {} is not allowed yet. It uses {} from {}.",
                project.path.display(),
                project.bundle,
                project.store
            );
            eprintln!("kmk: run `kmk env allow` to load it here.");
        } else {
            match load(&project.bundle).await {
                Ok(loaded) => {
                    let names: Vec<&str> = loaded.keys().map(String::as_str).collect();
                    eprintln!("kmk: loaded {}: {}", project.bundle, names.join(" "));
                    variables = loaded;
                }
                Err(error) => {
                    eprintln!("kmk: {}", message::describe(&error));
                    eprintln!("kmk: run `kmk env reload` to try again.");
                }
            }
        }
    } else if state.as_ref().is_some_and(|s| !s.previous.is_empty()) {
        eprintln!("kmk: unloaded");
    }

    if let Some(state) = &state {
        for (name, value) in &state.previous {
            if variables.contains_key(name) {
                continue;
            }
            match value.as_ref().and_then(|v| BASE64_STANDARD.decode(v).ok()) {
                Some(value) => script.set(name, &value),
                None => script.unset(name),
            }
        }
    }
    for (name, value) in &variables {
        next.previous
            .insert(name.clone(), State::original(state.as_ref(), name));
        script.set(name, value.expose());
    }
    match id {
        Some(id) => {
            next.id = id;
            let encoded = BASE64_STANDARD.encode(serde_json::to_vec(&next)?);
            script.set(STATE, encoded.as_bytes());
        }
        None => script.unset(STATE),
    }
    script.print()
}

fn hash(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Exists if the hook may load this project. Covers where the file is, and what it
/// loads. The trust code is left out, because it changes whenever someone joins.
fn approval(locations: &Locations, project: &Project) -> PathBuf {
    let name = hash(&[
        project.path.as_os_str().as_bytes(),
        project.store.as_str().as_bytes(),
        project.bundle.as_str().as_bytes(),
    ]);
    locations.state.join("allowed").join(name)
}

fn reload_marker(locations: &Locations) -> PathBuf {
    locations.state.join("reload")
}

fn this_project() -> Result<Project> {
    match Project::find()? {
        Some(project) => Ok(project),
        None => bail!("there is no {FILE_NAME} here"),
    }
}

fn allow() -> Result<ExitCode> {
    let project = this_project()?;
    allow_project(&Locations::find()?, &project)?;
    println!(
        "The shell hook will load {} from {} in {}",
        project.bundle,
        project.store,
        project.path.with_file_name("").display()
    );
    Ok(ExitCode::SUCCESS)
}

pub fn allow_project(locations: &Locations, project: &Project) -> Result<()> {
    let path = approval(locations, project);
    config::create_private_directory(path.parent().expect("it is in a directory"))?;
    fs::write(&path, format!("{}\n", project.path.display()))?;
    Ok(())
}

fn deny() -> Result<ExitCode> {
    let project = this_project()?;
    match fs::remove_file(approval(&Locations::find()?, &project)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
        _ => println!("The shell hook will not load {}", project.path.display()),
    }
    Ok(ExitCode::SUCCESS)
}

fn reload() -> Result<ExitCode> {
    let locations = Locations::find()?;
    config::create_private_directory(&locations.state)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    fs::write(reload_marker(&locations), now.to_string())?;
    Ok(ExitCode::SUCCESS)
}
