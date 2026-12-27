use laravel::config::Section;
use laravel::time::ExactDuration;

#[derive(Debug, Clone, Section)]
pub struct Panel {
    /// The only addresses that may have an account. Leave it empty to manage accounts from the panel:
    /// the first person to sign up becomes its owner, and every other account is added from the inside.
    #[env("PANEL_ALLOWED_EMAILS", separator = ",")]
    pub allowed_emails: Vec<String>,

    /// The timezone the dates are shown in.
    #[env("PANEL_TIMEZONE", default = "Europe/Paris")]
    pub timezone: String,

    /// The addresses of the reverse proxy in front of the panel, or "*" when only the proxy can reach it.
    /// Without it, every visitor and every new server seems to come from the proxy.
    #[env("PANEL_TRUSTED_PROXIES", separator = ",")]
    pub trusted_proxies: Vec<String>,

    #[env("PANEL_SSH_CONNECT_TIMEOUT", seconds, default = 8)]
    pub ssh_connect_timeout: ExactDuration,

    #[env("PANEL_SSH_PROBE_TIMEOUT", seconds, default = 20)]
    pub ssh_probe_timeout: ExactDuration,

    #[env("PANEL_SSH_COMMAND_TIMEOUT", seconds, default = 600)]
    pub ssh_command_timeout: ExactDuration,
}
