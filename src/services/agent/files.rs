//! The files of the agent, the script that puts them on a server, and the signed one that replaces them.

use crate::models::Connection;
use crate::monitoring::probe_script;
use crate::support::posix;

/// To raise with every change of the files below or of the bundled probes, before `cargo run --example sign-agent`:
/// the panel tells which agents are outdated.
pub const VERSION: &str = "3";

const AGENT: &str = include_str!("agent.sh");
const INSTALL: &str = include_str!("install.sh");
const PLACE: &str = include_str!("place.sh");
const FULL_UNIT: &str = include_str!("full.service");
const METRICS_UNIT: &str = include_str!("metrics.service");
const UPDATE_UNIT: &str = include_str!("update.service");
const UPDATE_PATH: &str = include_str!("update.path");

/// What the servers check the signature of a release with. Only the authors of Driolia hold the other half.
pub const RELEASE_KEY: &str = include_str!("release.pem");

/// Of `release()`, in base64. The panel cannot make one.
pub const RELEASE_SIGNATURE: &str = include_str!("release.sig");

/// Ends each file inside the script.
const END_OF_FILE: &str = "FIN_DU_FICHIER_DRIOLIA";

pub const UNINSTALL_COMMAND: &str = "sh /usr/local/lib/driolia-agent/agent.sh uninstall";

/// The script to run as root on a server. It writes the files below, readable in the script
/// itself, and exchanges the token of `install_url` for a key.
pub fn installer(panel_url: &str, install_url: &str, connection: Connection) -> String {
    let mode = match connection {
        Connection::MetricsAgent => "metrics",
        Connection::Ssh | Connection::Agent => "full",
    };
    let panel_url = posix::quote(panel_url);
    let mut script = format!(
        "#!/bin/sh\n# Installe l'agent Driolia sur ce serveur.\nset -eu\n\n\
         PANEL_URL={panel_url}\nINSTALL_URL={}\nMODE='{mode}'\n\n",
        posix::quote(install_url),
    );

    script.push_str(&file(
        "write_config",
        &format!("PANEL_URL={panel_url}\nMODE='{mode}'\n"),
    ));
    script.push_str(&files());
    script.push_str(INSTALL);

    // A checkout on Windows may have turned the line endings of the files above into CRLF.
    script.replace('\r', "")
}

/// The script that replaces the files of an agent, whose server tells its MODE. It is signed, so it must be the same
/// on every panel of this version.
pub fn release() -> String {
    let mut script = format!("#!/bin/sh\n# version {VERSION}\nset -eu\n\n");

    script.push_str(&files());
    script.push_str("place_files\n");

    script.replace('\r', "")
}

/// What an agent downloads: the signature on the first line, then what it signs.
pub fn signed_release() -> String {
    format!("{}\n{}", RELEASE_SIGNATURE.trim(), release())
}

/// The functions that print the files of the agent, and the one that puts them in their place.
fn files() -> String {
    let mut script = String::new();

    for (function, content) in [
        ("write_agent", AGENT),
        ("write_metrics", &probe_script::bundled_metrics()),
        ("write_inventory", &probe_script::bundled_inventory()),
        ("write_release_key", RELEASE_KEY),
        ("write_update_unit", UPDATE_UNIT),
        ("write_update_path", UPDATE_PATH),
        ("write_full_unit", FULL_UNIT),
        ("write_metrics_unit", METRICS_UNIT),
    ] {
        script.push_str(&file(function, content));
    }

    script.push_str(PLACE);

    script
}

/// A function that prints a file.
fn file(function: &str, content: &str) -> String {
    format!("{function}() {{\n    cat <<'{END_OF_FILE}'\n{content}{END_OF_FILE}\n}}\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_carries_the_version_the_panel_knows() {
        assert!(AGENT.contains(&format!("\nVERSION='{VERSION}'\n")));
    }

    #[test]
    fn no_file_can_end_early_nor_run_into_the_next_line() {
        let probes = [probe_script::bundled_metrics(), probe_script::bundled_inventory()];

        for content in [
            AGENT,
            FULL_UNIT,
            METRICS_UNIT,
            UPDATE_UNIT,
            UPDATE_PATH,
            RELEASE_KEY,
            &probes[0],
            &probes[1],
        ] {
            assert!(!content.contains(END_OF_FILE));
            assert!(content.ends_with('\n'));
        }
    }
}
