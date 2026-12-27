//! Runs the probe scripts in the shells of this machine, those that exist: `sh`, `dash` and the
//! one of busybox. They are only read, or run against the machine itself, without privileges.

use std::process::{Command, Output, Stdio};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use laravel::model::create;
use laravel::testing::prelude::*;

use app::models::{CustomMetric, Server};
use app::monitoring::probe_report::ProbeReport;
use app::monitoring::probe_script;
use app::services::security_audit::facts;

const SHELLS: [&[&str]; 3] = [&["sh"], &["dash"], &["busybox", "sh"]];

/// None when the machine has no such shell.
fn run(shell: &[&str], arguments: &[&str], input: &str) -> Option<Output> {
    use std::io::Write;

    let mut child = Command::new(shell[0])
        .args(&shell[1..])
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    child.stdin.take()?.write_all(input.as_bytes()).ok()?;

    child.wait_with_output().ok()
}

fn decoded(command: &str) -> String {
    let encoded = command
        .strip_prefix("echo ")
        .and_then(|rest| rest.strip_suffix(" | base64 -d | sh"))
        .expect("the script is wrapped");

    String::from_utf8(BASE64_STANDARD.decode(encoded).unwrap()).unwrap()
}

#[laravel::test]
async fn every_script_is_valid_in_every_shell(_app: Application) -> laravel::Result<()> {
    let root = Server::factory().create().await?;
    let deploy = Server::factory().without_root().create().await?;
    let custom = [create!(CustomMetric::factory() { command: "echo \"it's\" $(date) `id` | wc -l\nexit 3" }).await?];

    let scripts = [
        probe_script::metrics(true),
        probe_script::metrics(false),
        probe_script::extras(&root, &custom),
        probe_script::extras(&deploy, &custom),
        probe_script::inventory(&root),
        probe_script::inventory(&deploy),
        facts::command(),
    ];

    for shell in SHELLS {
        for script in &scripts {
            let script = decoded(script);

            if let Some(output) = run(shell, &["-n"], &script) {
                let errors = String::from_utf8_lossy(&output.stderr);

                assert!(output.status.success(), "{shell:?}: {errors}\n{script}");
            }
        }
    }

    Ok(())
}

#[laravel::test]
async fn privileged_commands_go_through_sudo_unless_the_account_is_root(_app: Application) -> laravel::Result<()> {
    let root = Server::factory().create().await?;
    let deploy = Server::factory().without_root().create().await?;

    assert!(decoded(&probe_script::extras(&root, &[])).contains("as_root=''\n"));
    assert!(decoded(&probe_script::extras(&deploy, &[])).contains("as_root='sudo -n'\n"));
    assert!(decoded(&probe_script::inventory(&deploy)).contains("as_root='sudo -n'\n"));

    Ok(())
}

/// A command that reads its input must not swallow what follows it, nor get out of its quotes.
#[laravel::test]
async fn custom_commands_cannot_disturb_the_rest_of_the_script(_app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;
    let mut custom = Vec::new();

    for command in [
        "cat; echo 1",
        "echo 2; exit 1",
        "' ; echo 99; '",
        "echo '3'\necho 4",
        "echo 5",
    ] {
        custom.push(create!(CustomMetric::factory() { command }).await?);
    }

    let script = decoded(&probe_script::extras(&server, &custom));

    for shell in SHELLS {
        let Some(output) = run(shell, &[], &script) else {
            continue;
        };
        let readings = ProbeReport::parse(&String::from_utf8_lossy(&output.stdout)).custom_readings();
        let values: Vec<_> = custom
            .iter()
            .map(|metric| readings.get(&metric.metric_key()).copied())
            .collect();

        assert_eq!(values, [Some(1.0), Some(2.0), None, Some(3.0), Some(5.0)], "{shell:?}");
    }

    Ok(())
}

#[cfg(target_os = "linux")]
#[laravel::test]
async fn the_probe_reads_this_very_machine(_app: Application) -> laravel::Result<()> {
    let server = Server::factory().create().await?;

    for shell in SHELLS {
        let Some(output) = run(shell, &[], &decoded(&probe_script::metrics(true))) else {
            continue;
        };
        let report = ProbeReport::parse(&String::from_utf8_lossy(&output.stdout))
            .ensure_linux()
            .unwrap();
        let readings = report.readings(None, laravel::now().timestamp().as_second());

        for key in ["cpu.usage", "load.1", "memory.used_percent", "system.uptime"] {
            assert!(
                readings.contains_key(key),
                "{shell:?}: {key} is missing from {readings:?}"
            );
        }

        let output = run(shell, &[], &decoded(&probe_script::inventory(&server))).unwrap();
        let inventory = ProbeReport::parse(&String::from_utf8_lossy(&output.stdout)).inventory();

        assert!(!inventory.accounts.is_empty(), "{shell:?}");
    }

    Ok(())
}
