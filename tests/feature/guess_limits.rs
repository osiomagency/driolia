use laravel::auth::TwoFactorCredentials;
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};

use app::models::User;

fn sign_in(app: &Application, email: &str, password: &str) -> TestRequest {
    app.post("/login").form([("email", email), ("password", password)])
}

/// Turned away before the password or the code was even looked at.
fn is_slowed(response: &TestResponse) -> bool {
    response.session("errors").is_some_and(|errors| {
        let errors = errors.to_string();
        errors.contains("Trop de tentatives. Réessaie dans") && errors.contains("minute")
    })
}

#[laravel::test]
async fn guessing_gets_slower_whether_the_account_exists_or_not(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    app.freeze_time();

    // Never twice from the same address: only the count of the account can stop this.
    let mut answers = Vec::new();
    for email in ["noa@example.com", "inconnu@example.com"] {
        let mut seen = Vec::new();
        for try_number in 0..14_u8 {
            let response = sign_in(&app, email, "mauvais")
                .with_ip([198, 51, 100, try_number])
                .await;
            seen.push((
                response.status(),
                response.session("errors").cloned(),
                is_slowed(&response),
            ));
        }
        answers.push(seen);
    }

    assert_eq!(answers[0], answers[1]);
    let accepted = answers[0].iter().filter(|(_, _, is_slowed)| !is_slowed).count();
    assert_eq!(accepted, 10);

    let refused = sign_in(&app, "noa@example.com", "password")
        .with_ip([198, 51, 100, 200])
        .await;
    refused.assert_guest();
    assert!(is_slowed(&refused), "the right password comes too late");
    app.travel(6.minutes());
    sign_in(&app, "noa@example.com", "password")
        .with_ip([198, 51, 100, 200])
        .await
        .assert_redirect_to("/");

    Ok(())
}

#[laravel::test]
async fn a_whole_day_of_guessing_allows_few_tries(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    app.freeze_time();

    let mut tries = 0;
    for step in 0..(24 * 30_u32) {
        let [_, _, high, low] = step.to_be_bytes();
        let response = sign_in(&app, "noa@example.com", "mauvais")
            .with_ip([10, 1, high, low])
            .await;
        tries += u32::from(!is_slowed(&response));
        app.travel(2.minutes());
    }

    assert!((30..=60).contains(&tries), "{tries}");

    Ok(())
}

#[laravel::test]
async fn one_address_cannot_try_many_accounts(app: Application) -> laravel::Result<()> {
    app.freeze_time();
    let mut accepted = 0;

    for number in 0..40 {
        let response = sign_in(&app, &format!("compte{number}@example.com"), "mauvais")
            .with_ip([203, 0, 113, 7])
            .await;
        accepted += u32::from(!is_slowed(&response));
    }

    assert_eq!(accepted, 20);

    Ok(())
}

#[laravel::test]
async fn an_attacker_does_not_lock_the_owner_out(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    let known = sign_in(&app, "noa@example.com", "password").await;
    app.post("/logout").with_cookies_from(&known).await;

    // Even behind the same address.
    for _ in 0..30 {
        sign_in(&app, "noa@example.com", "mauvais").await;
        app.travel(13.seconds());
    }
    app.travel(61.seconds());
    sign_in(&app, "noa@example.com", "mauvais").await;
    assert!(is_slowed(&sign_in(&app, "noa@example.com", "password").await));

    sign_in(&app, "noa@example.com", "password")
        .with_cookies_from(&known)
        .await
        .assert_redirect_to("/");

    Ok(())
}

#[laravel::test]
async fn a_known_browser_is_slowed_down_too(app: Application) -> laravel::Result<()> {
    create!(User::factory() { email: "noa@example.com" }).await?;
    let known = sign_in(&app, "noa@example.com", "password").await;
    app.post("/logout").with_cookies_from(&known).await;
    app.freeze_time();

    let mut accepted = 0;
    for number in 0..20_u8 {
        let response = sign_in(&app, "noa@example.com", "mauvais")
            .with_cookies_from(&known)
            .with_ip([198, 51, 100, number])
            .await;
        accepted += u32::from(!is_slowed(&response));
    }

    assert_eq!(accepted, 10);

    Ok(())
}

#[laravel::test]
async fn the_codes_are_counted_over_the_day_as_well(app: Application) -> laravel::Result<()> {
    create!(User::factory() {
        email: "noa@example.com",
        two_factor: TwoFactorCredentials::generate()?,
    })
    .await?;
    app.freeze_time();
    let login = sign_in(&app, "noa@example.com", "password").await;
    login.assert_redirect_to("/two-factor-challenge");

    let mut accepted = 0;
    for _ in 0..15 {
        let response = app
            .post("/two-factor-challenge")
            .with_cookies_from(&login)
            .form([("code", "abcdef")])
            .await;
        accepted += u32::from(!is_slowed(&response));
        app.travel(15.seconds());
    }

    assert_eq!(accepted, 10);

    Ok(())
}
