use kamukkam_core::Error;

/// Describes an error in one readable line.
///
/// Errors from the object store repeat each other at every level and include
/// whole XML responses. Only the innermost one says what went wrong.
pub fn describe(error: &anyhow::Error) -> String {
    let mut parts: Vec<String> = Vec::new();
    for cause in error.chain() {
        if let Some(error) = cause.downcast_ref::<Error>()
            && let Some(message) = describe_store_error(error)
        {
            parts.push(message);
            break;
        }
        // Many errors already include their cause.
        let message = cause.to_string();
        if !parts.iter().any(|part| part.contains(&message)) {
            parts.push(message);
        }
    }
    parts.join(": ")
}

fn describe_store_error(error: &Error) -> Option<String> {
    match error {
        Error::Store(source) => {
            let mut root: &dyn std::error::Error = source;
            while let Some(next) = root.source() {
                root = next;
            }
            Some(format!("object store: {}", summarise(&root.to_string())))
        }
        Error::RecipientsUnconfirmed { revision, source } => Some(format!(
            "saved as revision {revision}, but could not confirm that its recipients are current: {}",
            describe_store_error(source).unwrap_or_else(|| source.to_string())
        )),
        _ => None,
    }
}

fn summarise(message: &str) -> String {
    // What S3 does when asked in the wrong region.
    if message.contains("redirect without LOCATION") {
        return "this bucket is in another AWS region; set the right one as `region` beside the store, or with --region".to_owned();
    }
    let Some((status, body)) = message
        .split_once("<?xml")
        .or(message.split_once("<Error>"))
    else {
        return message.trim().to_owned();
    };
    let tag = |name: &str| {
        let (_, rest) = body.split_once(&format!("<{name}>"))?;
        Some(rest.split_once(&format!("</{name}>"))?.0.trim())
    };
    match (tag("Message"), tag("Details")) {
        (Some(message), Some(details)) => format!("{message} {details}"),
        (Some(message), None) => message.to_owned(),
        _ => status.trim_end_matches([' ', ':']).to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_is_kept_and_nothing_is_repeated() {
        let error = anyhow::Error::from(Error::InvalidKey("bad")).context("x.pub is wrong");
        assert_eq!(describe(&error), "x.pub is wrong: invalid key: bad");
        let io = std::io::Error::other("disk full");
        let error = anyhow::Error::from(Error::Witness(io));
        assert_eq!(describe(&error).matches("disk full").count(), 1);
    }

    #[test]
    fn xml_responses_are_reduced_to_their_message() {
        let denied = "Server returned non-2xx status code: 403 Forbidden: \
            <?xml version=\"1.0\"?>\n<Error><Code>AccessDenied</Code>\
            <Message>Access denied.</Message><Details>x lacks y</Details></Error>";
        assert_eq!(summarise(denied), "Access denied. x lacks y");
        let missing = "404: <?xml?><Error><Message>No such bucket.</Message></Error>";
        assert_eq!(summarise(missing), "No such bucket.");
        assert_eq!(
            summarise("503 Unavailable: <?xml?><html/>"),
            "503 Unavailable"
        );
        assert_eq!(summarise("Connection refused"), "Connection refused");
        let redirect = "Received redirect without LOCATION, this normally indicates ...";
        assert!(summarise(redirect).contains("another AWS region"));
    }
}
