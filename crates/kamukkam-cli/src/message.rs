/// Describes an error in one readable line.
///
/// Errors from the object store repeat each other at every level and include
/// whole XML responses. Only the innermost one says what went wrong.
pub fn describe(error: &anyhow::Error) -> String {
    match error.downcast_ref::<kamukkam_core::Error>() {
        Some(kamukkam_core::Error::Store(_)) => {
            format!(
                "object store: {}",
                summarise(&error.root_cause().to_string())
            )
        }
        Some(kamukkam_core::Error::RecipientsUnconfirmed { revision, source })
            if matches!(**source, kamukkam_core::Error::Store(_)) =>
        {
            format!(
                "saved as revision {revision}, but could not confirm that its recipients are current: object store: {}",
                summarise(&error.root_cause().to_string())
            )
        }
        Some(error) => error.to_string(),
        None => format!("{error:#}"),
    }
}

fn summarise(message: &str) -> String {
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
    }
}
