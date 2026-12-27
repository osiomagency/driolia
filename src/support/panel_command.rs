/// How to run a command of the panel on its machine.
pub fn panel_command(arguments: &str) -> String {
    format!("{} {arguments}", program(laravel::config().app.env.is_production()))
}

/// What starts the collection again, which the installer runs as a service.
pub fn collector_command() -> String {
    let is_installed = laravel::config().app.env.is_production();
    let arguments = if is_installed { "restart" } else { "schedule:work" };

    format!("{} {arguments}", program(is_installed))
}

/// What installs the published version. A developer has the source, and no installer.
pub fn update_command() -> &'static str {
    if laravel::config().app.env.is_production() {
        "sudo driolia update"
    } else {
        "git pull"
    }
}

/// The installer puts `driolia` on the PATH, which only root may use; a developer has the `laravel` tool.
const fn program(is_installed: bool) -> &'static str {
    if is_installed { "sudo driolia" } else { "laravel" }
}
