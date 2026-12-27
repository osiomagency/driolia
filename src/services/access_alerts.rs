//! Warns through the notification channels when something touches the ways into the panel. The texts only hold
//! what the panel knows itself, never what a stranger typed.

use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use laravel::task;

use crate::models::{AccessEventKind, NotificationChannel, Severity, User};
use crate::monitoring::alert_message::AlertMessage;
use crate::monitoring::problem_notifier;
use crate::support::visit::Visit;

/// This many refusals in ten minutes, from anywhere, look like an attack.
const REFUSALS: u32 = 20;
/// This many wrong codes in an hour are more than a mistake.
const WRONG_CODES: u32 = 4;

/// How well the channels can carry these warnings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    Ready,
    /// The channels only take what is critical, and most of these warnings are not.
    CriticalOnly,
    NoChannel,
}

pub async fn reach() -> laravel::Result<Reach> {
    let severities: Vec<Severity> = NotificationChannel::query()
        .filter(NotificationChannel::is_enabled.eq(true))
        .get()
        .await?
        .into_iter()
        .map(|channel| channel.minimum_severity)
        .collect();

    Ok(if severities.is_empty() {
        Reach::NoChannel
    } else if severities.iter().all(|severity| *severity > Severity::Warning) {
        Reach::CriticalOnly
    } else {
        Reach::Ready
    })
}

pub(super) async fn about(
    user: &User,
    kind: AccessEventKind,
    detail: Option<&str>,
    visit: &Visit,
) -> laravel::Result<()> {
    let name = &user.name;
    let title = match kind {
        AccessEventKind::PasskeyAdded => format!("Clé d'accès ajoutée au compte de {name}"),
        AccessEventKind::PasskeyRemoved => format!("Clé d'accès supprimée du compte de {name}"),
        AccessEventKind::TwoFactorDisabled => format!("Double authentification désactivée sur le compte de {name}"),
        AccessEventKind::RulesChanged => format!("Règles de connexion changées par {name}"),
        AccessEventKind::MailChanged => format!("Serveur d'e-mails changé par {name}"),
        _ => return Ok(()),
    };
    let detail = detail.map(|detail| format!("{detail}. ")).unwrap_or_default();
    let body = format!("{detail}Depuis {}, {}.", visit.ip, visit.browser());

    send(
        &format!("{kind:?}:{}", user.id),
        Limit::per_hour(10),
        "access.changed",
        Severity::Warning,
        &title,
        &body,
    )
    .await
}

pub async fn about_a_new_device(user: &User, visit: &Visit) -> laravel::Result<()> {
    send(
        &format!("device:{}", user.id),
        Limit::per_hour(5),
        "access.new_device",
        Severity::Warning,
        &format!("Nouvel appareil sur le compte de {}", user.name),
        &format!(
            "Première connexion depuis {}, adresse {}. Si ce n'est pas toi, déconnecte cet appareil et change le mot de passe.",
            visit.browser(),
            visit.ip
        ),
    )
    .await
}

/// Counts one refusal, and warns once an hour at most when there are many.
pub(super) async fn about_refusals(visit: &Visit) -> laravel::Result<()> {
    if rate_limit::attempt("access-refusals", Limit::per(REFUSALS, 10.minutes()))
        .await?
        .is_ok()
    {
        return Ok(());
    }

    send(
        "refusals",
        Limit::per_hour(1),
        "access.many_refusals",
        Severity::Warning,
        "Beaucoup de connexions refusées",
        &format!(
            "Plus de {REFUSALS} refus en dix minutes, le dernier depuis {}. Le journal des accès donne le détail.",
            visit.ip
        ),
    )
    .await
}

/// Counts one wrong code. Whoever gets that far has already passed the first step.
pub(super) async fn about_a_wrong_code(user: &User, visit: &Visit) -> laravel::Result<()> {
    if rate_limit::attempt(&format!("access-codes:{}", user.id), Limit::per_hour(WRONG_CODES))
        .await?
        .is_ok()
    {
        return Ok(());
    }

    send(
        &format!("codes:{}", user.id),
        Limit::per_hour(1),
        "access.wrong_codes",
        Severity::Critical,
        &format!("Codes refusés sur le compte de {}", user.name),
        &format!(
            "Quelqu'un a passé la première étape puis donné plusieurs codes faux, depuis {}. Si ce n'est pas toi, change le mot de passe.",
            visit.ip
        ),
    )
    .await
}

/// The channels are called once the answer is gone: nobody waits for them, and the delay tells nothing.
async fn send(
    subject: &str,
    limit: Limit,
    event: &str,
    severity: Severity,
    title: &str,
    body: &str,
) -> laravel::Result<()> {
    if rate_limit::attempt(&format!("access-alert:{subject}"), limit)
        .await?
        .is_err()
    {
        return Ok(());
    }

    let message = AlertMessage::access(event, severity, title, body)?;

    task::background(async move { problem_notifier::broadcast(&message).await.map(|_| ()) })
}
