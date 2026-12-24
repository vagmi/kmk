use std::{iter::Peekable, str::Chars};

use kamukkam_core::{KeyName, SecretValue, Secrets};
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct Parsed {
    pub values: Secrets,
    pub warnings: Vec<String>,
}

/// Whether programs and shells can use this as an environment variable.
pub fn is_variable_name(name: &str) -> bool {
    !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Reads the common subset of `.env` formats.
///
/// `$NAME` is not expanded, because that is more often part of a password than a
/// reference. Errors give a line number, and never the contents.
pub fn parse(text: &str) -> Result<Parsed, String> {
    let mut reader = Reader {
        chars: text
            .strip_prefix('\u{feff}')
            .unwrap_or(text)
            .chars()
            .peekable(),
        line: 1,
    };
    let mut parsed = Parsed {
        values: Secrets::new(),
        warnings: Vec::new(),
    };
    loop {
        reader.skip_while(char::is_whitespace);
        match reader.chars.peek() {
            None => return Ok(parsed),
            Some('#') => {
                reader.skip_while(|c| c != '\n');
                continue;
            }
            Some(_) => {}
        }
        let line = reader.line;
        let at = |problem: &str| format!("line {line}: {problem}");
        let left = reader.take_while(|c| c != '=' && c != '\n');
        if reader.chars.next() != Some('=') {
            return Err(at("expected NAME=value"));
        }
        let name = left.trim();
        let name = name
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map_or(name, str::trim_start);
        let key: KeyName = Some(name)
            .filter(|name| is_variable_name(name))
            .and_then(|name| name.parse().ok())
            .ok_or_else(|| at("this is not a valid variable name"))?;
        let (value, literal) = reader.value().map_err(at)?;
        if value.is_empty() {
            parsed
                .warnings
                .push(format!("{key} is empty, so it was skipped"));
            continue;
        }
        if !literal && value.contains("${") {
            let warning = format!("{key} contains ${{...}}, which is kept as it is, not expanded");
            parsed.warnings.push(warning);
        }
        let value =
            SecretValue::new(value.as_bytes().to_vec()).map_err(|_| at("the value is too long"))?;
        parsed.values.insert(key, value);
    }
}

struct Reader<'a> {
    chars: Peekable<Chars<'a>>,
    line: usize,
}

impl Reader<'_> {
    fn next(&mut self) -> Option<char> {
        let next = self.chars.next();
        if next == Some('\n') {
            self.line += 1;
        }
        next
    }

    fn skip_while(&mut self, matches: impl Fn(char) -> bool) {
        while self.chars.peek().is_some_and(|c| matches(*c)) {
            self.next();
        }
    }

    fn take_while(&mut self, matches: impl Fn(char) -> bool) -> Zeroizing<String> {
        let mut taken = Zeroizing::new(String::new());
        while let Some(c) = self.chars.peek().copied().filter(|c| matches(*c)) {
            self.next();
            taken.push(c);
        }
        taken
    }

    /// Returns the value, and whether it was in single quotes.
    fn value(&mut self) -> Result<(Zeroizing<String>, bool), &'static str> {
        self.skip_while(|c| c == ' ' || c == '\t');
        let quote = match self.chars.peek() {
            Some(quote @ ('"' | '\'')) => *quote,
            _ => {
                let rest = self.take_while(|c| c != '\n');
                // A # only starts a comment after a space, as in a URL fragment.
                let end = rest
                    .char_indices()
                    .find(|(i, c)| {
                        *c == '#' && (*i == 0 || rest[..*i].ends_with(char::is_whitespace))
                    })
                    .map_or(rest.len(), |(i, _)| i);
                return Ok((Zeroizing::new(rest[..end].trim().to_owned()), false));
            }
        };
        self.next();
        let mut value = Zeroizing::new(String::new());
        loop {
            match self.next().ok_or("the closing quote is missing")? {
                c if c == quote => break,
                '\\' if quote == '"' => match self.next().ok_or("the closing quote is missing")? {
                    'n' => value.push('\n'),
                    'r' => value.push('\r'),
                    't' => value.push('\t'),
                    c @ ('"' | '\\' | '$') => value.push(c),
                    c => value.extend(['\\', c]),
                },
                c => value.push(c),
            }
        }
        let rest = self.take_while(|c| c != '\n');
        if !rest.trim().is_empty() && !rest.trim_start().starts_with('#') {
            return Err("there is text after the closing quote");
        }
        Ok((value, quote == '\''))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &str) -> Vec<(String, String)> {
        parse(text)
            .unwrap()
            .values
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    String::from_utf8(v.expose().to_vec()).unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn common_forms() {
        for (text, expected) in [
            ("A=1", "1"),
            ("A = 1 \r\n", "1"),
            ("export A=1", "1"),
            ("\u{feff}A=1", "1"),
            ("A=1 # note", "1"),
            ("A=http://x/#top", "http://x/#top"),
            ("A=pa$$word=", "pa$$word="),
            ("A='x # \\n $y'", "x # \\n $y"),
            (
                r#"A="x # \n \"q\" \\ \$ \d" # note"#,
                "x # \n \"q\" \\ $ \\d",
            ),
            (
                "A=\"-----BEGIN\nabc\n-----END\"\n",
                "-----BEGIN\nabc\n-----END",
            ),
            ("A=it's", "it's"),
            ("A=old\nA=new", "new"),
        ] {
            assert_eq!(values(text), [("A".into(), expected.into())], "{text:?}");
        }
        assert_eq!(values("# only\n\n  # comments\n"), []);
        assert_eq!(values("A=1\n\nB=2").len(), 2);
        assert_eq!(values("export=1")[0].0, "export");
    }

    #[test]
    fn mistakes_name_the_line_but_not_the_contents() {
        for (text, line) in [
            ("A=1\nhunter2\n", 2),
            ("A=\"x\ny\"\nhunter-2=1", 3),
            ("1A=hunter2", 1),
            ("\n\nA=\"hunter2", 3),
            ("A='x' hunter2", 1),
        ] {
            let error = parse(text).unwrap_err();
            assert!(error.starts_with(&format!("line {line}:")), "{error}");
            assert!(!error.contains("hunter"), "{error}");
        }
    }

    #[test]
    fn empty_and_expanded_values_are_pointed_out() {
        let parsed = parse("A=\nB=''\nC=${HOME}\nD='${HOME}'").unwrap();
        assert_eq!(parsed.values.len(), 2);
        assert_eq!(parsed.warnings.len(), 3, "{:?}", parsed.warnings);
    }
}
