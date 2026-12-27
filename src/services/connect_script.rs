//! Builds what a person runs on a server to let the panel in.

use ::url::{Host, Url};
use laravel::prelude::*;
use serde::Serialize;

use crate::http::handlers::connect;
use crate::models::Server;
use crate::support::posix;

/// What `servers/partials/connect-steps.html` and the settings need, under the name `steps`.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ConnectionSteps {
    pub manual_command: String,
    /// None once the server is connected: its one-time token is gone.
    pub download_command: Option<String>,
    pub panel_is_reachable: bool,
}

pub fn connection_steps(server: &Server) -> laravel::Result<ConnectionSteps> {
    let download_command = match &server.connect_token {
        Some(token) => Some(download_command(&route!(connect::show, token)?)),
        None => None,
    };

    Ok(ConnectionSteps {
        manual_command: manual_command(server),
        download_command,
        panel_is_reachable: is_reachable_from_servers(&laravel::url::to("/")),
    })
}

/// The command that authorizes the panel's key, to paste on the server as the panel's user.
pub fn manual_command(server: &Server) -> String {
    let key = posix::quote(&server.public_key);

    format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && \
         (grep -qxF {key} ~/.ssh/authorized_keys 2>/dev/null || echo {key} >> ~/.ssh/authorized_keys) && \
         chmod 600 ~/.ssh/authorized_keys"
    )
}

/// The one-liner that downloads and runs the script; it needs the panel to be reachable from the server.
pub fn download_command(script_url: &str) -> String {
    format!("curl -fsSL {} | sh", posix::quote(script_url))
}

/// Whether servers on the internet can call the panel back at this URL.
pub fn is_reachable_from_servers(url: &str) -> bool {
    let Ok(url) = Url::parse(url) else {
        return false;
    };

    match url.host() {
        Some(Host::Domain(domain)) => {
            domain != "localhost"
                && ![".test", ".local", ".localhost", ".internal"]
                    .iter()
                    .any(|suffix| domain.ends_with(suffix))
        }
        Some(Host::Ipv4(address)) => {
            !(address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.octets()[0] == 0
                || address.octets()[0] >= 240)
        }
        Some(Host::Ipv6(address)) => {
            !(address.is_loopback()
                || address.is_unspecified()
                || address.is_unique_local()
                || address.is_unicast_link_local())
        }
        None => false,
    }
}

/// The script served to the server: it authorizes the panel's key, then tells the panel it is ready.
pub fn script(server: &Server, callback_url: &str) -> String {
    let settings = format!(
        "PANEL_USER={}\nPUBLIC_KEY={}\nCALLBACK_URL={}\n",
        posix::quote(&server.username),
        posix::quote(&server.public_key),
        posix::quote(callback_url)
    );

    [SCRIPT_START, &settings, SCRIPT_END].concat()
}

const SCRIPT_START: &str = r"#!/bin/sh
# Driolia : autorise le panel à gérer ce serveur.
set -eu

";

const SCRIPT_END: &str = r#"
if [ "$(id -un)" = "$PANEL_USER" ]; then
    HOME_DIR="$HOME"
elif [ "$(id -u)" -eq 0 ]; then
    HOME_DIR="$(getent passwd "$PANEL_USER" | cut -d: -f6)"
    if [ -z "$HOME_DIR" ]; then
        echo "Utilisateur $PANEL_USER introuvable sur ce serveur." >&2
        exit 1
    fi
else
    echo "Lance ce script en tant que $PANEL_USER (ou root)." >&2
    exit 1
fi

SSH_DIR="$HOME_DIR/.ssh"
AUTHORIZED_KEYS="$SSH_DIR/authorized_keys"

mkdir -p "$SSH_DIR"
touch "$AUTHORIZED_KEYS"
if ! grep -qxF "$PUBLIC_KEY" "$AUTHORIZED_KEYS"; then
    printf '%s\n' "$PUBLIC_KEY" >> "$AUTHORIZED_KEYS"
fi
chmod 700 "$SSH_DIR"
chmod 600 "$AUTHORIZED_KEYS"
if [ "$(id -u)" -eq 0 ]; then
    chown -R "$PANEL_USER" "$SSH_DIR"
fi

echo "Clé du panel installée pour $PANEL_USER."

if command -v curl >/dev/null 2>&1; then
    curl -fsS -m 45 -X POST --data-urlencode "hostname=$(hostname)" "$CALLBACK_URL" \
        || echo "Le panel n'a pas répondu : clique sur « Tester la connexion » dans le panel."
else
    echo "curl est absent : clique sur « Tester la connexion » dans le panel."
fi
"#;

#[cfg(test)]
mod tests {
    use super::is_reachable_from_servers;

    #[test]
    fn only_public_addresses_can_be_called_by_servers() {
        for url in [
            "https://panel.example.com",
            "http://203.0.113.10:8000",
            "https://[2606:4700::1]",
        ] {
            assert!(is_reachable_from_servers(url), "{url}");
        }

        for url in [
            "",
            "http://localhost:8000",
            "http://driolia.test",
            "http://PANEL.LOCAL",
            "http://127.0.0.1:8000",
            "http://192.168.1.10",
            "http://10.0.0.5",
            "http://169.254.0.1",
            "http://0.0.0.0",
            "http://[::1]:8000",
            "http://[fd00::1]",
        ] {
            assert!(!is_reachable_from_servers(url), "{url}");
        }
    }
}
