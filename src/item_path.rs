//! Turns file and entry names, which may be hostile, into the paths shown in the listing.

/// Longer paths are shortened, so that crafted names cannot use up memory or disk
const LIMIT: usize = 4096;

/// A path as it is listed.
pub struct ItemPath {
    pub text: String,
    /// The name is written to look like something it is not
    pub disguised: bool,
    pub shortened: bool,
}

impl ItemPath {
    /// A file found on disk.
    pub fn on_disk(path: &str) -> Self {
        Self::build(String::new(), path)
    }

    /// An entry of the archive at `archive`.
    pub fn inside(archive: &str, name: &str) -> Self {
        Self::build(format!("{archive}!/"), name)
    }

    fn build(mut text: String, name: &str) -> Self {
        // Windows drops these at the end, so `a.exe.` can become `a.exe` when copied
        let mut disguised = name.ends_with(['.', ' ']);
        let mut characters = name.chars().peekable();
        while let Some(c) = characters.next() {
            if c.is_control() || is_direction_mark(c) {
                // Shown as its number, as it could hide or reorder what follows
                disguised = true;
                text.extend(c.escape_unicode());
            } else if c == '!' && characters.peek() == Some(&'/') {
                // `!/` marks the inside of an archive, which a name must not imitate
                text.push_str("!\\");
            } else {
                text.push(c);
            }
        }
        let (text, shortened) = shorten(text, LIMIT);
        ItemPath {
            text,
            disguised,
            shortened,
        }
    }
}

/// A note that may quote a file, such as the target of a link: characters that could hide
/// or reorder text are shown as their numbers, and it is cut to `limit`.
pub fn plain_note(note: &str, limit: usize) -> String {
    let mut plain = String::new();
    for c in note.chars() {
        if c.is_control() || is_direction_mark(c) {
            plain.extend(c.escape_unicode());
        } else {
            plain.push(c);
        }
    }
    shorten(plain, limit).0
}

/// Characters that change the direction text is shown in, so `gpj.exe` can look like
/// `exe.jpg`
fn is_direction_mark(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Cuts the middle out of text over `limit` characters, keeping the start and the end, where
/// the extension is. Returns whether it did.
pub fn shorten(text: String, limit: usize) -> (String, bool) {
    let length = text.chars().count();
    if length <= limit {
        return (text, false);
    }
    let head = limit / 3;
    let tail = limit - head - 1;
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(length - tail).collect();
    (format!("{start}…{end}"), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_names_are_made_plain() {
        let path = ItemPath::inside("a.zip", "x\u{202e}gpj.exe");
        assert_eq!(path.text, "a.zip!/x\\u{202e}gpj.exe");
        assert!(path.disguised);

        let path = ItemPath::inside("a.zip", "b!/c.txt\n");
        assert_eq!(path.text, "a.zip!/b!\\/c.txt\\u{a}");
        assert!(path.disguised);

        let path = ItemPath::inside("a.zip", "plain !name.txt");
        assert_eq!(path.text, "a.zip!/plain !name.txt");
        assert!(!path.disguised && !path.shortened);
    }

    #[test]
    fn long_paths_keep_their_start_and_extension() {
        let path = ItemPath::inside("a.zip", &format!("{}.exe", "é".repeat(10_000)));
        assert!(path.shortened);
        assert_eq!(path.text.chars().count(), LIMIT);
        assert!(path.text.starts_with("a.zip!/é") && path.text.ends_with("é.exe"));
    }
}
