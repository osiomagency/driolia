use laravel::auth::TwoFactorCredentials;
use laravel::console::{Console, command};
use laravel::crypt::Encrypted;
use laravel::hash::Password;
use laravel::model::{create, update};
use laravel::validation::{Validate, ValidationError};

use crate::models::{Passkey, Role, SignInLevel, User};
use crate::services::identity::{self, Means};
use crate::services::{panel_access, recovery_codes};
use crate::support::panel_command::panel_command;

#[derive(Validate)]
struct Credentials {
    #[validate(email.message("L'adresse e-mail n'est pas valide."))]
    email: String,
    #[validate(
        required.message("Le mot de passe doit contenir au moins 12 caractères."),
        password.message("Le mot de passe doit contenir au moins 12 caractères."),
    )]
    password: Password,
}

/// Create an administrator, or give an existing account a new password, which is accepted again if it was refused.
#[command("panel:user")]
pub async fn manage_user(
    console: &mut Console,
    /// The address of the account.
    email: String,
    /// Also turn two-factor authentication off, when the phone and the recovery codes are lost.
    #[arg(long)]
    without_two_factor: bool,
    /// Also remove the passkeys and their recovery codes, when they are lost.
    #[arg(long)]
    without_passkeys: bool,
) -> laravel::Result<u8> {
    let email = panel_access::normalize(&email);
    let user = User::first_where(User::email.eq(&email)).await?;

    let name = match &user {
        Some(user) => user.name.clone(),
        None => {
            let default = email.split('@').next().unwrap_or_default();

            console.ask("Nom affiché").default(default).await?
        }
    };
    let password = console
        .password("Nouveau mot de passe (12 caractères au moins)")
        .await?;

    let credentials = Credentials {
        email,
        password: password.into(),
    };

    match credentials.validate().await {
        Ok(()) => {}
        Err(ValidationError::Invalid(errors)) => {
            console.error(errors.to_string());

            return Ok(1);
        }
        Err(ValidationError::Failed(error)) => return Err(error),
    }

    let Credentials { email, password } = credentials;

    if let Some(mut user) = user {
        let refused_passwords = user.only_passkeys;

        update!(user {
            password: &password,
            only_passkeys: false,
        })
        .await?;

        if without_two_factor {
            update!(user {
                two_factor: None::<Encrypted<TwoFactorCredentials>>
            })
            .await?;
        }

        if without_passkeys {
            Passkey::query().filter(Passkey::belongs_to(&user)).delete().await?;
            recovery_codes::keep(&mut user, None).await?;
        }

        console.success(format!("Compte {email} mis à jour."));

        if refused_passwords {
            console.line("Le compte n'acceptait que les clés d'accès : il accepte de nouveau le mot de passe.");
        }

        for line in what_comes_next(&user).await? {
            console.line(line);
        }
    } else {
        create!(User {
            name,
            email: &email,
            role_id: Role::ADMIN,
            password: &password
        })
        .await?;
        console.success(format!("Compte {email} créé."));
    }

    Ok(0)
}

/// What signing in will ask besides the password, and what to do when it is lost.
async fn what_comes_next(user: &User) -> laravel::Result<Vec<String>> {
    let means = Means::of(user).await?;
    let required = identity::required_level(user).await?;
    let mut lines = Vec::new();

    if means.has_application {
        lines.push(
            "La connexion demandera aussi un code de l'application. Téléphone perdu ? Relance avec --without-two-factor."
                .to_owned(),
        );
    }

    if required == SignInLevel::Password || (means.has_application && required == SignInLevel::TwoSteps) {
        return Ok(lines);
    }

    let asked = if required == SignInLevel::Passkey {
        "une clé d'accès"
    } else {
        "une clé d'accès ou un code"
    };

    lines.push(if means.reach(required) {
        format!("Le panel demandera ensuite {asked}. Clés d'accès perdues ? Relance avec --without-passkeys.")
    } else {
        format!(
            "Le panel demandera d'abord d'ajouter {asked}. Impossible ? Lance `{}`.",
            panel_command("panel:reset-sign-in")
        )
    });

    Ok(lines)
}
