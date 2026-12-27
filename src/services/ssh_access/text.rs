//! Texts written by whoever has an account on a server: the name of a key, a line of the journal.

/// More than anybody writes in the comment of a key.
const MAX_LENGTH: usize = 300;

/// Without what a page or a terminal would act on rather than show. The views escape the rest.
pub fn shown(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|character| !is_hidden(*character))
        .take(MAX_LENGTH)
        .collect()
}

/// Control characters, and those that hide text or turn its direction around.
pub fn is_hidden(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{feff}' | '\u{fff9}'..='\u{fffd}' | '\u{e0000}'..='\u{e007f}'
        )
}
