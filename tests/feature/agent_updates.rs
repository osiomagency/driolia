use base64::prelude::*;
use laravel::model::{create, update};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;

use app::models::{PanelUpdates, Permission, Role, Server, ServerAgent, ServerGroup, User};
use app::services::agent::{RELEASE_KEY, RELEASE_SIGNATURE, VERSION, keys, release};

const PROBE_OUTPUT: &str = include_str!("../fixtures/probe-output.txt");

/// A server that only sends metrics, with an agent of an older version and its key.
async fn outdated(takes_updates: bool) -> laravel::Result<(Server, ServerAgent, String)> {
    let server = Server::factory().by_metrics_agent().create().await?;
    let mut agent = create!(ServerAgent::factory() { server_id: server.id, version: "1", takes_updates }).await?;
    let (key, key_hash) = keys::generate(agent.id);
    update!(agent { key_hash }).await?;

    Ok((server, agent, key))
}

/// Send a report as an agent of this version. The status is all it reads of the answer.
async fn report(app: &Application, key: &str, version: &str, takes_updates: &str) -> TestResponse {
    app.post("/agent/reports/metrics")
        .token(key)
        .header("x-agent-version", version)
        .header("x-agent-updates", takes_updates)
        .body(PROBE_OUTPUT)
        .await
}

async fn update_agents(app: &Application) {
    app.command("agents:update").await.assert_successful();
}

/// When it fails, the files of the agent have changed: raise `VERSION`, then run `cargo run --example sign-agent`.
#[laravel::test]
async fn the_files_of_the_agent_are_signed(_app: Application) -> laravel::Result<()> {
    let signature = BASE64_STANDARD.decode(RELEASE_SIGNATURE.trim()).unwrap();
    let signature = Signature::from_der(&signature).unwrap();
    let key = VerifyingKey::from_public_key_pem(RELEASE_KEY).unwrap();
    let release = release();

    assert!(
        key.verify(release.as_bytes(), &signature).is_ok(),
        "the files of the agent have changed since they were signed"
    );
    assert!(release.starts_with(&format!("#!/bin/sh\n# version {VERSION}\n")));
    assert!(!release.contains('\r'));

    Ok(())
}

#[laravel::test]
async fn an_agent_learns_of_its_update_and_downloads_it_once(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let (server, agent, key) = outdated(true).await?;
    let settings = format!("/servers/{}?tab=settings", server.id);
    let update = format!("/servers/{}/agent/update", server.id);

    // Nothing is offered nor given before somebody asks for it.
    report(&app, &key, "1", "yes").await.assert_no_content();
    app.post("/agent/release").token(&key).await.assert_not_found();
    app.get(&settings)
        .acting_as(&user)
        .await
        .assert_see(&format!("La version {VERSION} est disponible"));

    app.post(&update).acting_as(&user).await.assert_redirect();
    app.get(&settings)
        .acting_as(&user)
        .await
        .assert_see("Mise à jour de l'agent en cours")
        .assert_dont_see("Réessayer");
    app.get(&update).acting_as(&user).await.assert_no_content();

    report(&app, &key, "1", "yes").await.assert_status(202);
    app.post("/agent/release")
        .token(&key)
        .await
        .assert_ok()
        .assert_see(RELEASE_SIGNATURE.trim())
        .assert_see("place_files");
    app.post("/agent/release").token(&key).await.assert_not_found();
    report(&app, &key, "1", "yes").await.assert_no_content();

    // The agent comes back with the new version.
    report(&app, &key, VERSION, "yes").await.assert_no_content();
    let agent = agent.fresh().await?.unwrap();
    assert_eq!(agent.version.as_deref(), Some(VERSION));
    assert_eq!((agent.update_requested_at, agent.update_sent_at), (None, None));
    app.get(&update)
        .acting_as(&user)
        .await
        .assert_header("hx-refresh", "true");

    Ok(())
}

#[laravel::test]
async fn an_update_that_does_not_work_can_be_asked_again(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let (server, mut agent, key) = outdated(true).await?;
    let long_ago = laravel::now().timestamp() - 7.minutes();
    update!(agent {
        update_version: VERSION,
        update_requested_at: long_ago,
        update_sent_at: long_ago
    })
    .await?;

    report(&app, &key, "1", "yes").await.assert_no_content();
    app.get(format!("/servers/{}?tab=settings", server.id))
        .acting_as(&user)
        .await
        .assert_see("La mise à jour n'a pas abouti")
        .assert_see("Réessayer");

    app.post(format!("/servers/{}/agent/update", server.id))
        .acting_as(&user)
        .await
        .assert_redirect();
    report(&app, &key, "1", "yes").await.assert_status(202);

    Ok(())
}

/// The server has the last word: neither the panel nor a stale row can offer it what it refuses.
#[laravel::test]
async fn an_agent_whose_server_refuses_updates_is_never_offered_one(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let (server, agent, key) = outdated(false).await?;

    app.post(format!("/servers/{}/agent/update", server.id))
        .acting_as(&user)
        .await
        .assert_redirect();
    assert_eq!(agent.fresh().await?.unwrap().update_requested_at, None);
    report(&app, &key, "1", "no").await.assert_no_content();
    app.post("/agent/release").token(&key).await.assert_not_found();
    app.get(format!("/servers/{}?tab=settings", server.id))
        .acting_as(&user)
        .await
        .assert_see("Recréer la commande")
        .assert_see("une dernière fois");
    update_agents(&app).await;
    assert_eq!(agent.fresh().await?.unwrap().update_requested_at, None);

    Ok(())
}

#[laravel::test]
async fn one_button_updates_the_agents_within_reach_of_the_role(app: Application) -> laravel::Result<()> {
    let group = ServerGroup::factory().create().await?;
    let (mut near, near_agent, _) = outdated(true).await?;
    update!(near {
        server_group_id: group.id
    })
    .await?;
    let (_, far_agent, _) = outdated(true).await?;
    let (_, stubborn_agent, _) = outdated(false).await?;

    let viewer = User::factory().viewer().create().await?;
    app.get("/")
        .acting_as(&viewer)
        .await
        .assert_dont_see("nouvelle version");
    app.post("/agent-updates").acting_as(&viewer).await.assert_forbidden();

    let role = Role::factory()
        .allowing(&[Permission::ManageServers])
        .limited()
        .create()
        .await?;
    role.server_groups().attach(&group).await?;
    let limited = User::factory().with_role(&role).create().await?;
    app.post("/agent-updates").acting_as(&limited).await.assert_redirect();
    assert!(near_agent.fresh().await?.unwrap().update_requested_at.is_some());
    assert_eq!(far_agent.fresh().await?.unwrap().update_requested_at, None);

    let admin = User::factory().create().await?;
    app.get("/")
        .acting_as(&admin)
        .await
        .assert_see("1 agent a une nouvelle version")
        .assert_see("Mise à jour de 1 agent en cours");
    app.post("/agent-updates").acting_as(&admin).await.assert_redirect();
    assert!(far_agent.fresh().await?.unwrap().update_requested_at.is_some());
    assert_eq!(stubborn_agent.fresh().await?.unwrap().update_requested_at, None);

    Ok(())
}

#[laravel::test]
async fn agents_update_on_their_own_one_first_then_the_others(app: Application) -> laravel::Result<()> {
    let mut agents = Vec::new();
    for _ in 0..3 {
        agents.push(outdated(true).await?);
    }
    let asked = async || {
        ServerAgent::query()
            .filter(ServerAgent::update_requested_at.is_not_null())
            .count()
            .await
    };

    update_agents(&app).await;
    update_agents(&app).await;
    assert_eq!(asked().await?, 1);

    let first = ServerAgent::query()
        .filter(ServerAgent::update_requested_at.is_not_null())
        .sole()
        .await?;
    let (_, _, key) = agents.iter().find(|(_, agent, _)| agent.id == first.id).unwrap();
    report(&app, key, "1", "yes").await.assert_status(202);
    app.post("/agent/release").token(key).await.assert_ok();
    report(&app, key, VERSION, "yes").await.assert_no_content();

    update_agents(&app).await;
    assert_eq!(asked().await?, 2);

    Ok(())
}

#[laravel::test]
async fn a_version_that_keeps_failing_is_not_tried_everywhere(app: Application) -> laravel::Result<()> {
    let long_ago = laravel::now().timestamp() - 7.minutes();
    let mut failed = Vec::new();
    for _ in 0..3 {
        let (_, mut agent, _) = outdated(true).await?;
        update!(agent {
            update_version: VERSION,
            update_requested_at: long_ago,
            update_sent_at: long_ago
        })
        .await?;
        failed.push(agent);
    }
    let (_, spared, _) = outdated(true).await?;

    update_agents(&app).await;
    assert_eq!(spared.fresh().await?.unwrap().update_requested_at, None);

    // The failure of a former version says nothing about this one.
    update!(failed[0] { update_version: "2" }).await?;
    update_agents(&app).await;
    let retried = failed[0].fresh().await?.unwrap();
    let spared = spared.fresh().await?.unwrap();
    assert_eq!(
        [&retried, &spared]
            .iter()
            .filter(|agent| agent.update_version.as_deref() == Some(VERSION))
            .count(),
        1
    );

    Ok(())
}

#[laravel::test]
async fn the_setting_leaves_the_agents_as_they_are(app: Application) -> laravel::Result<()> {
    let admin = User::factory().create().await?;
    let (_, agent, _) = outdated(true).await?;

    app.put("/settings/updates")
        .form([("is_enabled", "1")])
        .acting_as(&admin)
        .await
        .assert_redirect();
    assert!(!PanelUpdates::query().sole().await?.updates_agents);
    update_agents(&app).await;
    assert_eq!(agent.fresh().await?.unwrap().update_requested_at, None);

    app.put("/settings/updates")
        .form([("updates_agents", "1")])
        .acting_as(&admin)
        .await
        .assert_redirect();
    update_agents(&app).await;
    assert!(agent.fresh().await?.unwrap().update_requested_at.is_some());

    Ok(())
}

#[laravel::test]
async fn an_agent_with_full_access_learns_of_its_update_when_it_asks_for_work(app: Application) -> laravel::Result<()> {
    let server = Server::factory().by_agent().create().await?;
    let mut agent = create!(ServerAgent::factory() { server_id: server.id, version: "1", takes_updates: true }).await?;
    let (key, key_hash) = keys::generate(agent.id);
    update!(agent { key_hash }).await?;
    update_agents(&app).await;

    app.post("/agent/jobs")
        .token(&key)
        .header("x-agent-version", "1")
        .header("x-agent-updates", "yes")
        .await
        .assert_status(202);
    app.post("/agent/release")
        .token(&key)
        .await
        .assert_ok()
        .assert_see("write_full_unit");

    Ok(())
}
