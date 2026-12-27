//! « Connexion », in the account: everything it signs in with.

use laravel::auth::{Authenticated, TwoFactor};
use laravel::model::update;
use laravel::prelude::*;
use laravel::validation::InvalidInput;
use laravel::view::View;
use serde::Serialize;

use crate::models::{Passkey, SignInLevel, User};
use crate::services::identity::{self, Means, Proof};
use crate::services::passkeys::{self, Site};
use crate::services::recovery_codes;

#[laravel::input]
#[validate(authenticated)]
pub struct SignInChoice {
    #[serde(default)]
    only_passkeys: bool,
}

/// What the application of the phone needs to give its first code.
#[derive(Serialize)]
pub(super) struct TwoFactorSetup {
    qr_code: String,
    key: String,
}

impl TwoFactorSetup {
    pub(super) fn pending(two_factor: &TwoFactor<User>) -> laravel::Result<Option<Self>> {
        two_factor
            .pending()?
            .map(|setup| {
                Ok(Self {
                    qr_code: setup.qr_code_svg()?,
                    key: setup.secret().to_owned(),
                })
            })
            .transpose()
    }
}

/// How well the account is protected, and the one thing to do next.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct Protection {
    level: &'static str,
    title: &'static str,
    next: &'static str,
}

pub async fn index(
    Authenticated(user): Authenticated<User>,
    two_factor: TwoFactor<User>,
    session: Session,
    request: Request,
) -> laravel::Result<View> {
    let site = Site::current();
    let rp_id = site.as_ref().map(|site| site.rp_id.clone()).unwrap_or_default();
    let means = Means::of(&user).await?;
    let required = identity::required_level(&user).await?;
    let codes = recovery_codes::remaining(&user);
    // Only right after they were made: anyone looking at the screen could keep them.
    let shown_codes = session.has("shows_recovery_codes").then_some(codes);

    Ok(view(
        "account.sign-in",
        data! {
            email => &user.email,
            passkeys => Passkey::of(&user).await?,
            rp_id,
            origin => site.as_ref().ok().map(Site::origin),
            unavailable => site.err(),
            suggested_name => suggested_name(&user, &request).await?,
            protection => protection(&user, &means, required),
            only_passkeys => user.only_passkeys,
            can_do_without_password => means.can_do_without_password(),
            has_password => means.has_password,
            has_two_factor => means.has_application,
            two_factor_setup => TwoFactorSetup::pending(&two_factor)?,
            recovery_code_count => means.recovery_code_count,
            recovery_codes => shown_codes,
        },
    ))
}

/// Refuse the password for this account, or accept it again.
pub async fn update(
    Authenticated(user): Authenticated<User>,
    session: Session,
    Valid(form): Valid<SignInChoice>,
) -> laravel::Result<Redirect> {
    let refusal = passkeys::changing(&user, async || {
        let mut user = User::find_or_fail(user.id).await?;

        if form.only_passkeys && !Means::of(&user).await?.can_do_without_password() {
            return Ok(Some(
                "Il te faut deux clés d'accès, ou une clé et des codes de secours : un appareil perdu ne doit pas te fermer la porte.",
            ));
        }

        if form.only_passkeys && Proof::of(&session, &user).level < SignInLevel::Passkey {
            return Ok(Some(
                "Connecte-toi une fois avec une clé d'accès avant de refuser le mot de passe : tu sauras qu'elle marche.",
            ));
        }

        update!(user {
            only_passkeys: form.only_passkeys
        })
        .await?;

        Ok(None)
    })
    .await?;

    if let Some(refusal) = refusal {
        let mut errors = InvalidInput::new();
        errors.add("only_passkeys", refusal);

        return Ok(redirect!(index).with_errors(errors));
    }

    Ok(redirect!(index).with(
        "status",
        if form.only_passkeys {
            "Ton mot de passe n'ouvre plus le panel. Seules tes clés d'accès le font."
        } else {
            "Ton mot de passe ouvre de nouveau le panel."
        },
    ))
}

fn protection(user: &User, means: &Means, required: SignInLevel) -> Protection {
    let password_is_enough = required == SignInLevel::Password && !means.has_application;

    if means.passkey_count == 0 && means.has_application {
        return Protection {
            level: "ok",
            title: "Ton compte demande un mot de passe et un code",
            next: "Une clé d'accès est plus rapide, et un faux site ne peut pas te la voler.",
        };
    }

    if means.passkey_count == 0 {
        return Protection {
            level: "warn",
            title: if means.has_password {
                "Ton mot de passe est ta seule protection"
            } else {
                "Ton compte n'a aucune protection à lui"
            },
            next: "Ajoute une clé d'accès : ton empreinte, ton visage ou le code de ton appareil, que personne ne peut te voler à distance.",
        };
    }

    if !means.can_do_without_password() {
        return Protection {
            level: "warn",
            title: "Tu n'as qu'une clé d'accès",
            next: "Ajoute une deuxième clé ou crée des codes de secours, pour entrer même si tu perds cet appareil.",
        };
    }

    if password_is_enough && means.has_password {
        return Protection {
            level: "warn",
            title: "Ton mot de passe ouvre encore le panel à lui seul",
            next: "Tes clés d'accès suffisent : tu peux refuser le mot de passe.",
        };
    }

    Protection {
        level: "ok",
        title: if user.only_passkeys {
            "Seules tes clés d'accès ouvrent ton compte"
        } else {
            "Ton compte est bien protégé"
        },
        next: if means.recovery_code_count > 0 {
            "Rien à faire. Garde tes codes de secours hors de tes appareils."
        } else {
            "Rien à faire. Des codes de secours t'aideraient si tu perdais tous tes appareils."
        },
    }
}

/// A name to tell this device from the others, that its owner may change.
pub(super) async fn suggested_name(user: &User, request: &Request) -> laravel::Result<String> {
    let device = device_name(request.header("user-agent").unwrap_or_default());
    let names: Vec<_> = Passkey::of(user)
        .await?
        .into_iter()
        .map(|passkey| passkey.name)
        .collect();

    Ok((1..)
        .map(|number| match number {
            1 => device.to_owned(),
            _ => format!("{device} {number}"),
        })
        .find(|name| !names.contains(name))
        .unwrap_or_default())
}

fn device_name(user_agent: &str) -> &'static str {
    // An Android phone also says it is Linux, and an iPhone that it is like a Mac.
    [
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Téléphone Android"),
        ("Windows", "PC Windows"),
        ("Macintosh", "Mac"),
        ("CrOS", "Chromebook"),
        ("Linux", "PC Linux"),
    ]
    .into_iter()
    .find(|(needle, _)| user_agent.contains(needle))
    .map_or("Clé d'accès", |(_, name)| name)
}
