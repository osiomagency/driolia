//! Builds command lines for the POSIX shells that run on the servers.

use base64::Engine;
use base64::prelude::BASE64_STANDARD;

/// Quote a value so a POSIX shell reads it as one literal argument.
pub fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Wrap a multi-line script so it survives any login shell and any quoting.
pub fn script(script: &str) -> String {
    format!("echo {} | base64 -d | sh", BASE64_STANDARD.encode(script))
}

#[cfg(test)]
mod tests {
    #[test]
    fn quotes_cannot_be_escaped_from() {
        assert_eq!(super::quote("it's; rm"), r"'it'\''s; rm'");
    }
}
