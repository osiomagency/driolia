//! Adds and removes lines in the `authorized_keys` files.

use super::report::{Account, FileKind, KeyFile};
use crate::services::guarded_change::GuardedChange;
use crate::support::posix;

const EDIT: &str = include_str!("edit_keys.sh");

/// An account owns its home, and could turn a folder into a link that leads root elsewhere. So root only works
/// by itself where every folder on the way belongs to it, and takes the rights of the account anywhere else.
const AS_OWNER: &str = r#"is_root_only() {
    way=$1
    while :; do
        [ "$(stat -c %u "${way:-/}")" = 0 ] || return 1
        [ -L "${way:-/}" ] || case $(stat -c %A "${way:-/}") in ?????w* | ????????w*) return 1 ;; esac
        [ -n "$way" ] || return 0
        way=${way%/*}
    done
}
as_owner() {
    account=$1 folder=${3%/*} code=$2
    shift 2
    cd /
    if [ "$(id -u "$account")" = 0 ] || { is_root_only "$folder" && is_root_only "$(readlink -f "$folder")"; }; then
        sh -c "$code" keys "$@"
    elif command -v runuser >/dev/null; then
        runuser -u "$account" -- sh -c "$code" keys "$@"
    else
        su -s /bin/sh "$account" -c "$code" keys "$@"
    fi
}"#;

/// Tells what is there rather than whether something is: a check that could not run must not pass for "nothing".
const LOOK: &str = r#"if [ -e "$1" ] || [ -L "$1" ]; then echo present; else echo absent; fi"#;

pub enum Edit<'a> {
    /// The line to append.
    Add(&'a str),
    /// The key to take away, by its fingerprint.
    Remove(&'a str),
}

/// Change the files of an account. The caller has checked that they can be edited.
pub fn change(label: String, account: &Account, files: &[&KeyFile], edit: &Edit<'_>) -> GuardedChange {
    let owner = posix::quote(&account.name);
    let edit_code = posix::quote(EDIT);
    let mut save = vec![AS_OWNER.to_owned()];
    let mut apply = save.clone();
    let mut undo = save.clone();

    for (index, file) in files.iter().enumerate() {
        let path = posix::quote(&file.path);
        let look = format!("$(as_owner {owner} {} {path})", posix::quote(LOOK));
        let expected = file.checksum().unwrap_or_else(|| "absent".to_owned());
        let (action, value) = match edit {
            Edit::Add(line) => ("add", posix::quote(line)),
            Edit::Remove(fingerprint) => {
                let lines: Vec<_> = file
                    .lines_of(fingerprint)
                    .into_iter()
                    .map(|line| format!("{line}d"))
                    .collect();

                ("remove", posix::quote(&lines.join(";")))
            }
        };
        // Outside its home, sshd reads the file of an account with the rights of that account.
        let mode = if account.uid != 0 && !file.path.contains("/.ssh/") {
            "644"
        } else {
            "600"
        };

        save.push(format!(
            r#"case {look} in
    present) as_owner {owner} 'cat "$1"' {path} > "$keep/{index}" ;;
    absent) : > "$keep/{index}.absent" ;;
    *) exit 1 ;;
esac"#
        ));
        apply.push(format!(
            "as_owner {owner} {edit_code} {path} {action} {expected} {value} {mode}"
        ));
        undo.push(format!(
            r#"if [ -e "$keep/{index}.absent" ]; then
    as_owner {owner} 'rm -f "$1"' {path}
elif [ -e "$keep/{index}" ]; then
    as_owner {owner} {edit_code} {path} restore any '' {mode} < "$keep/{index}"
fi"#
        ));
    }

    GuardedChange {
        label,
        save: save.join("\n"),
        apply: apply.join("\n"),
        undo: undo.join("\n"),
    }
}

/// The file a new key goes to: the first one that sshd reads.
pub fn first(account: &Account) -> Result<&KeyFile, String> {
    let file = account
        .files
        .first()
        .ok_or_else(|| format!("sshd ne lit aucun fichier de clés pour {}.", account.name))?;

    ensure_editable(file)?;

    Ok(file)
}

pub fn ensure_editable(file: &KeyFile) -> Result<(), String> {
    match file.kind {
        FileKind::File | FileKind::Absent => Ok(()),
        FileKind::Link => Err(format!(
            "{} passe par un lien symbolique : le panel n'y écrit pas.",
            file.path
        )),
        FileKind::Large => Err(format!("{} est trop gros : le panel n'y touche pas.", file.path)),
    }
}
