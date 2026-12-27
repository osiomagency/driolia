//! Reads SSH public keys: the lines of an `authorized_keys` file, and the one that somebody pastes.

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::prelude::{BASE64_STANDARD, BASE64_STANDARD_NO_PAD};
use sha2::{Digest, Sha256};

use crate::services::ssh_access::text;

/// Below, an RSA key can be broken by whoever has the means.
const MIN_RSA_BITS: usize = 2048;

/// The longest line accepted: an RSA key of 16384 bits takes 2 800 characters.
const MAX_NEW_KEY_LENGTH: usize = 8_000;

/// As sshd does, a key without its final `=` is read all the same.
const LENIENT_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// A key read from its type and its base64.
#[derive(Clone, Debug, PartialEq)]
pub struct PublicKey {
    /// "ED25519", "RSA 3072".
    pub label: String,
    /// "SHA256:" and 43 characters, as `ssh-keygen -l` writes it.
    pub fingerprint: String,
    weakness: Option<&'static str>,
}

impl PublicKey {
    /// `kind` is the name that comes first on the line, which the data must repeat.
    fn read(kind: &str, data: &[u8]) -> Option<Self> {
        let mut fields = Fields(data);

        if fields.next()? != kind.as_bytes() {
            return None;
        }

        let (name, bits, weakness) = match kind {
            "ssh-ed25519" => ("ED25519", (fields.next()?.len() == 32).then_some(None)?, None),
            "sk-ssh-ed25519@openssh.com" => {
                let is_key = fields.next()?.len() == 32 && !fields.next()?.is_empty();

                ("ED25519-SK", is_key.then_some(None)?, None)
            }
            "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => (
                "ECDSA",
                Some(fields.next_point(kind.strip_prefix("ecdsa-sha2-")?)?),
                None,
            ),
            "sk-ecdsa-sha2-nistp256@openssh.com" => {
                let is_key = fields.next_point("nistp256").is_some() && !fields.next()?.is_empty();

                ("ECDSA-SK", is_key.then_some(None)?, None)
            }
            "ssh-rsa" => {
                let (exponent, modulus) = (fields.next_number()?, fields.next_number()?);

                // Both are odd in every real key.
                if exponent.last()? % 2 == 0 || modulus.last()? % 2 == 0 {
                    return None;
                }

                let bits = bit_length(modulus);

                (
                    "RSA",
                    Some(bits),
                    (bits < MIN_RSA_BITS).then_some("une clé RSA de moins de 2048 bits n'est plus sûre"),
                )
            }
            "ssh-dss" => {
                let bits = bit_length(fields.next_number()?);

                for _ in 0..3 {
                    fields.next_number()?;
                }

                (
                    "DSA",
                    Some(bits),
                    Some("les clés DSA ne sont plus sûres, et SSH les refuse"),
                )
            }
            _ => return None,
        };

        fields.0.is_empty().then(|| Self {
            label: bits.map_or_else(|| name.to_owned(), |bits| format!("{name} {bits}")),
            fingerprint: format!("SHA256:{}", BASE64_STANDARD_NO_PAD.encode(Sha256::digest(data))),
            weakness,
        })
    }

    pub fn is_weak(&self) -> bool {
        self.weakness.is_some()
    }

    /// The key of a line that holds nothing else than `type base64 comment`.
    pub fn of_line(line: &str) -> Option<Self> {
        let mut words = line.split_ascii_whitespace();
        let (kind, data) = (words.next()?, words.next()?);

        Self::read(kind, &LENIENT_BASE64.decode(data).ok()?)
    }
}

/// What a key is made of: byte strings, each after its length.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn next(&mut self) -> Option<&'a [u8]> {
        let (length, rest) = self.0.split_first_chunk::<4>()?;
        let (field, rest) = rest.split_at_checked(usize::try_from(u32::from_be_bytes(*length)).ok()?)?;
        self.0 = rest;

        Some(field)
    }

    /// A positive number without needless zeros, its sign byte removed.
    fn next_number(&mut self) -> Option<&'a [u8]> {
        match self.next()? {
            [] | [0] | [0x80..=0xff, ..] => None,
            [0, rest @ ..] if rest[0] < 0x80 => None,
            [0, rest @ ..] => Some(rest),
            number => Some(number),
        }
    }

    /// The size of an elliptic curve point, after the name of its curve.
    fn next_point(&mut self, curve: &str) -> Option<usize> {
        let (bits, length) = match curve {
            "nistp256" => (256, 65),
            "nistp384" => (384, 97),
            "nistp521" => (521, 133),
            _ => return None,
        };
        let is_point =
            self.next()? == curve.as_bytes() && self.next().is_some_and(|point| point.len() == length && point[0] == 4);

        is_point.then_some(bits)
    }
}

fn bit_length(number: &[u8]) -> usize {
    number
        .first()
        .map_or(0, |first| number.len() * 8 - first.leading_zeros() as usize)
}

fn is_kind(word: &str) -> bool {
    matches!(
        word,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ssh-dss"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    )
}

/// A line of an `authorized_keys` file that opens the account. Its texts come from whoever owns the
/// account: they are only fit to be shown.
#[derive(Clone, Debug, PartialEq)]
pub struct AuthorizedKey {
    pub key: PublicKey,
    /// Its comment, often empty.
    pub name: String,
    /// What comes before the key: `from="10.0.0.0/8",no-pty`.
    pub options: Option<String>,
}

impl AuthorizedKey {
    /// Opens the account to every key that it signs, not to itself.
    pub fn is_authority(&self) -> bool {
        self.options.as_deref().is_some_and(|options| {
            options
                .split(',')
                .any(|option| option.trim().eq_ignore_ascii_case("cert-authority"))
        })
    }
}

#[derive(Debug, PartialEq)]
pub enum KeyLine {
    /// Empty, or a comment.
    Nothing,
    Key(AuthorizedKey),
    /// sshd ignores it.
    Unreadable,
}

impl KeyLine {
    pub fn read(line: &[u8]) -> Self {
        let line = String::from_utf8_lossy(line);
        let line = line.trim();

        if line.is_empty() || line.starts_with('#') {
            return Self::Nothing;
        }

        let first = line.split_ascii_whitespace().next().unwrap_or_default();
        let (options, rest) = if is_kind(first) {
            (None, line)
        } else {
            let (options, rest) = line.split_at(end_of_options(line));

            (Some(options), rest.trim_start())
        };

        match PublicKey::of_line(rest) {
            Some(key) => Self::Key(AuthorizedKey {
                key,
                name: text::shown(comment(rest)),
                options: options.map(text::shown),
            }),
            None => Self::Unreadable,
        }
    }
}

/// Options end at the first space outside quotes. A quote may be escaped inside them.
fn end_of_options(line: &str) -> usize {
    let mut is_quoted = false;
    let mut is_escaped = false;

    for (index, character) in line.char_indices() {
        match character {
            '"' if !is_escaped => is_quoted = !is_quoted,
            ' ' | '\t' if !is_quoted => return index,
            _ => {}
        }

        is_escaped = character == '\\' && !is_escaped;
    }

    line.len()
}

/// What follows the type and the base64.
fn comment(key: &str) -> &str {
    key.splitn(3, [' ', '\t']).nth(2).unwrap_or_default().trim()
}

/// A key that was pasted, checked, ready to be written in an `authorized_keys` file.
#[derive(Clone, Debug, PartialEq)]
pub struct NewKey {
    pub line: String,
    pub name: String,
    pub key: PublicKey,
}

/// Why a pasted key is refused, in a sentence that never repeats what was pasted.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyRefusal {
    pub reason: String,
    pub is_private: bool,
}

impl NewKey {
    pub fn parse(pasted: &str) -> Result<Self, KeyRefusal> {
        let pasted = pasted.trim();

        if is_private(pasted) {
            return Err(KeyRefusal {
                reason: "C'est une clé privée : elle ne doit jamais quitter ta machine. Le panel ne l'a pas gardée. \
                         Colle le contenu du fichier qui finit par .pub."
                    .to_owned(),
                is_private: true,
            });
        }

        Self::parse_public(pasted).map_err(|reason| KeyRefusal {
            reason,
            is_private: false,
        })
    }

    fn parse_public(pasted: &str) -> Result<Self, String> {
        if pasted.is_empty() {
            return Err("Colle une clé publique.".to_owned());
        }

        if pasted.contains("BEGIN SSH2 PUBLIC KEY") {
            return Err(
                "Cette clé est au format SSH2. Convertis-la avec « ssh-keygen -i -f fichier », puis colle le résultat."
                    .to_owned(),
            );
        }

        if pasted.chars().count() > MAX_NEW_KEY_LENGTH {
            return Err("Ce texte est trop long pour une clé publique.".to_owned());
        }

        if pasted.lines().count() > 1 {
            return Err("Une clé publique tient sur une seule ligne. Colle une clé à la fois.".to_owned());
        }

        if pasted.chars().any(text::is_hidden) {
            return Err("Cette ligne contient des caractères invisibles. Copie de nouveau la clé.".to_owned());
        }

        let words: Vec<&str> = pasted.split_ascii_whitespace().collect();
        let kind = words[0];

        if !is_kind(kind) {
            return Err(if kind.contains("-cert-v01@openssh.com") {
                "C'est un certificat. Colle la clé publique elle-même."
            } else if words.iter().any(|word| is_kind(word)) {
                "Colle la clé seule, sans options devant (from=, command=…)."
            } else {
                "Ce n'est pas une clé publique SSH. Elle commence par ssh-ed25519, ssh-rsa ou ecdsa-sha2-…"
            }
            .to_owned());
        }

        let key = words
            .get(1)
            .and_then(|data| BASE64_STANDARD.decode(data).ok())
            .and_then(|data| PublicKey::read(kind, &data))
            .ok_or("Cette clé est abîmée ou incomplète. Copie de nouveau toute la ligne.")?;

        if let Some(weakness) = key.weakness {
            return Err(format!(
                "Clé refusée : {weakness}. Crées-en une avec « ssh-keygen -t ed25519 »."
            ));
        }

        let name = words[2..].join(" ");

        Ok(Self {
            line: format!("{kind} {} {name}", words[1]).trim_end().to_owned(),
            name,
            key,
        })
    }
}

/// The private keys of OpenSSH, OpenSSL and PuTTY, even when only a part of one was pasted.
fn is_private(pasted: &str) -> bool {
    let pasted = pasted.to_ascii_uppercase();

    pasted.contains("PRIVATE KEY")
        || pasted.contains("PRIVATE-LINES")
        || pasted.contains("PUTTY-USER-KEY-FILE")
        // The base64 of "openssh-key-v1", the first line of a key without its header.
        || pasted.contains("B3BLBNNZAC1RZXKTDJ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made by `ssh-keygen` of Debian 13, with the fingerprints that `ssh-keygen -l` gives.
    const KEYS: &str = include_str!("../../../tests/fixtures/ssh-public-keys.txt");

    fn sample(label: &str) -> (&'static str, &'static str) {
        KEYS.lines()
            .filter_map(|line| line.split_once('\t'))
            .find(|(_, key)| PublicKey::of_line(key).is_some_and(|key| key.label == label))
            .unwrap()
    }

    #[test]
    fn keys_are_read_as_ssh_keygen_reads_them() {
        let mut labels = Vec::new();

        for (listed, line) in KEYS.lines().filter_map(|line| line.split_once('\t')) {
            let key = PublicKey::of_line(line).unwrap_or_else(|| panic!("{line}"));
            let (bits, rest) = listed.split_once(' ').unwrap();

            assert_eq!(rest.split(' ').next(), Some(key.fingerprint.as_str()));

            if let Some(size) = key.label.split(' ').nth(1) {
                assert_eq!(size, bits);
            }

            labels.push(key.label);
        }

        assert_eq!(
            labels,
            ["ED25519", "RSA 3072", "RSA 1024", "ECDSA 256", "ECDSA 384", "ECDSA 521"]
        );
    }

    #[test]
    fn options_may_hold_spaces_commas_and_quotes() {
        let (_, key) = sample("ED25519");
        let line = format!(r#"command="echo \"a, b\" c",from="10.0.0.0/8",no-pty {key}"#);
        let KeyLine::Key(read) = KeyLine::read(line.as_bytes()) else {
            panic!("unreadable");
        };

        assert_eq!(
            read.options.as_deref(),
            Some(r#"command="echo \"a, b\" c",from="10.0.0.0/8",no-pty"#)
        );
        assert_eq!(read.name, "laptop de test");
        assert!(!read.is_authority());

        let KeyLine::Key(read) = KeyLine::read(format!("cert-authority {key}\r").as_bytes()) else {
            panic!("unreadable");
        };
        assert!(read.is_authority());
    }

    #[test]
    fn lines_that_open_nothing_are_told_apart() {
        let (_, key) = sample("ED25519");

        for nothing in ["", "   ", "\t", "# ssh-ed25519 AAAA", "\r"] {
            assert_eq!(KeyLine::read(nothing.as_bytes()), KeyLine::Nothing, "{nothing:?}");
        }

        for unreadable in [
            "ssh-ed25519",
            "ssh-ed25519 AAAA laptop",
            "hello",
            "1024 35 1234567 old@protocol",
            &key.replace("ssh-ed25519 ", "ssh-rsa "),
            &format!("command=\"unfinished {key}"),
        ] {
            assert_eq!(
                KeyLine::read(unreadable.as_bytes()),
                KeyLine::Unreadable,
                "{unreadable}"
            );
        }

        assert_eq!(KeyLine::read(b"\xff\xfe\x00"), KeyLine::Unreadable);
    }

    #[test]
    fn names_lose_what_could_fool_a_terminal_or_a_reader() {
        let (_, key) = sample("ED25519");
        let line = format!("{key} \u{1b}[2J\u{202e}<script>");
        let KeyLine::Key(read) = KeyLine::read(line.as_bytes()) else {
            panic!("unreadable");
        };

        assert_eq!(read.name, "laptop de test [2J<script>");
    }

    #[test]
    fn a_pasted_key_is_accepted_as_it_is() {
        for label in ["ED25519", "RSA 3072", "ECDSA 256", "ECDSA 384", "ECDSA 521"] {
            let (_, line) = sample(label);
            let key = NewKey::parse(&format!("  {line}\n")).unwrap();

            assert_eq!(key.line, line);
            assert_eq!(key.key.label, label);
        }

        let (_, line) = sample("ED25519");
        let nameless = line.split(' ').take(2).collect::<Vec<_>>().join(" ");
        assert_eq!(NewKey::parse(&nameless).unwrap().line, nameless);
    }

    #[test]
    fn what_is_not_one_plain_strong_public_key_is_refused() {
        let (_, line) = sample("ED25519");
        let (_, weak) = sample("RSA 1024");
        let words: Vec<&str> = line.split(' ').collect();

        for (pasted, reason) in [
            ("", "Colle une clé publique."),
            ("bonjour", "Ce n'est pas une clé publique SSH"),
            (&format!("{line}\n{line}"), "une seule ligne"),
            (&format!("{line}\r{line}"), "caractères invisibles"),
            (&format!("{line}\u{1b}[31m"), "caractères invisibles"),
            (&format!("from=\"*\" {line}"), "sans options"),
            (&format!("{} {}", words[0], &words[1][..40]), "abîmée"),
            (&format!("{} {}A", words[0], words[1]), "abîmée"),
            (&line.replace("ssh-ed25519 ", "ssh-rsa "), "abîmée"),
            (&line.replace(words[1], "$(reboot)"), "abîmée"),
            (weak, "2048 bits"),
            (&format!("{line}{}", "x".repeat(9_000)), "trop long"),
            ("ssh-ed25519-cert-v01@openssh.com AAAA", "certificat"),
            ("---- BEGIN SSH2 PUBLIC KEY ----\nAAAA", "format SSH2"),
        ] {
            let refusal = NewKey::parse(pasted).unwrap_err();
            assert!(refusal.reason.contains(reason), "{pasted:?} gave {refusal:?}");
            assert!(!refusal.is_private);
        }
    }

    #[test]
    fn a_dsa_key_is_refused_for_what_it_is() {
        let number = |bytes: usize| {
            let mut field = u32::try_from(bytes + 1).unwrap().to_be_bytes().to_vec();
            field.push(0);
            field.extend(std::iter::repeat_n(0xff, bytes));
            field
        };
        let mut data = b"\0\0\0\x07ssh-dss".to_vec();
        for bytes in [128, 20, 128, 128] {
            data.extend(number(bytes));
        }

        let refusal = NewKey::parse(&format!("ssh-dss {}", BASE64_STANDARD.encode(&data))).unwrap_err();
        assert!(refusal.reason.contains("DSA"), "{refusal:?}");
    }

    #[test]
    fn a_private_key_is_refused_without_being_repeated() {
        for pasted in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETSECRET\n-----END OPENSSH PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----\nSECRETSECRET",
            "PuTTY-User-Key-File-3: ssh-ed25519\nSECRETSECRET",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUSECRETSECRET",
        ] {
            let refusal = NewKey::parse(pasted).unwrap_err();

            assert!(
                refusal.is_private && refusal.reason.contains("clé privée"),
                "{refusal:?}"
            );
            assert!(!refusal.reason.contains("SECRET"));
        }
    }
}
