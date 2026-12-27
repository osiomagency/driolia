//! The files of the agent, and the script that puts them on a server.

use crate::models::Connection;
use crate::monitoring::probe_script;
use crate::support::posix;

/// To raise with every change of the files below: the panel tells which agents are outdated.
pub const VERSION: &str = "2";

const AGENT: &str = include_str!("agent.sh");
const INSTALL: &str = include_str!("install.sh");
const FULL_UNIT: &str = include_str!("full.service");
const METRICS_UNIT: &str = include_str!("metrics.service");

/// Ends each file inside the script.
const END_OF_FILE: &str = "FIN_DU_FICHIER_DRIOLIA";

pub const UNINSTALL_COMMAND: &str = "sh /usr/local/lib/driolia-agent/agent.sh uninstall";

/// The script to run as root on a server. It writes the files below, readable in the script
/// itself, and exchanges the token of `install_url` for a key.
pub fn installer(panel_url: &str, install_url: &str, connection: Connection) -> String {
    let (mode, unit) = match connection {
        Connection::MetricsAgent => ("metrics", METRICS_UNIT),
        Connection::Ssh | Connection::Agent => ("full", FULL_UNIT),
    };
    let panel_url = posix::quote(panel_url);
    let mut script = format!(
        "#!/bin/sh\n# Installe l'agent Driolia sur ce serveur.\nset -eu\n\n\
         PANEL_URL={panel_url}\nINSTALL_URL={}\nMODE='{mode}'\n\n",
        posix::quote(install_url),
    );

    script.push_str(&file("write_agent", AGENT));
    script.push_str(&file(
        "write_config",
        &format!("PANEL_URL={panel_url}\nMODE='{mode}'\n"),
    ));
    script.push_str(&file("write_unit", unit));

    if mode == "metrics" {
        script.push_str(&file("write_metrics", &probe_script::bundled_metrics()));
        script.push_str(&file("write_inventory", &probe_script::bundled_inventory()));
    }

    script.push_str(INSTALL);

    // A checkout on Windows may have turned the line endings of the files above into CRLF.
    script.replace('\r', "")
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

        for content in [AGENT, FULL_UNIT, METRICS_UNIT, &probes[0], &probes[1]] {
            assert!(!content.contains(END_OF_FILE));
            assert!(content.ends_with('\n'));
        }
    }
}
