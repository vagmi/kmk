use std::{
    fs::File,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::Path,
};

use anyhow::{Context, Result, bail};
use kamukkam_core::{MAX_SECRET_BYTES, SecretValue};
use zeroize::Zeroizing;

/// Asks for a secret twice, without showing it.
pub fn prompt_secret(name: &str) -> Result<SecretValue> {
    if !io::stdin().is_terminal() {
        bail!(
            "there is no terminal to ask for the value; add - to read it from standard input, or use --file"
        );
    }
    let mut first = Zeroizing::new(rpassword::prompt_password(format!("Value for {name}: "))?);
    let second = Zeroizing::new(rpassword::prompt_password("Repeat the value: ")?);
    if first != second {
        bail!("the values do not match; nothing was changed");
    }
    Ok(SecretValue::new(std::mem::take(&mut *first).into_bytes())?)
}

pub fn read_stdin() -> Result<SecretValue> {
    read_secret(io::stdin().lock())
}

pub fn read_file(path: &Path) -> Result<SecretValue> {
    let file = File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    read_secret(file)
}

fn read_secret(source: impl Read) -> Result<SecretValue> {
    // One byte more than allowed is enough to tell that it is too long.
    let limit = MAX_SECRET_BYTES + 1;
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit));
    source.take(limit as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SECRET_BYTES {
        bail!("the value is longer than {MAX_SECRET_BYTES} bytes");
    }
    Ok(SecretValue::new(std::mem::take(&mut *bytes))?)
}

/// Reads a text file that holds secrets, or standard input for `-`.
pub fn read_text(path: &Path) -> Result<Zeroizing<String>> {
    const LIMIT: u64 = 8 * 1024 * 1024;
    let mut text = Zeroizing::new(String::new());
    if path == Path::new("-") {
        io::stdin().lock().take(LIMIT).read_to_string(&mut text)
    } else {
        File::open(path).and_then(|file| file.take(LIMIT).read_to_string(&mut text))
    }
    .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(text)
}

/// Whether there is someone to ask.
pub fn can_ask() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

pub fn confirm(question: &str) -> Result<bool> {
    eprint!("{question} [y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}
