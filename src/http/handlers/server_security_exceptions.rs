//! The weak points that somebody knows about and leaves as they are.

use laravel::auth::Authenticated;
use laravel::model::create;
use laravel::prelude::*;
use laravel::validation::ValidationError;
use laravel::view::View;

use crate::http::pages::security_report;
use crate::models::{SecurityCheck, SecurityException, Server, User};
use crate::services::security_audit;

#[laravel::input]
#[validate(authenticated)]
pub struct AcceptRisk {
    #[validate(required, max_length(100))]
    point: String,
    /// The check that the person was reading, in Unix time.
    checked_at: i64,
    #[validate(
        required.message("Donne une raison : elle servira à celui qui relira ce contrôle."),
        max_length(500).message("La raison ne peut pas dépasser 500 caractères."),
    )]
    reason: String,
}

#[laravel::query]
pub struct RefuseRisk {
    exception: i64,
}

pub async fn store(
    server: Server,
    Authenticated(user): Authenticated<User>,
    request: Request,
) -> laravel::Result<View> {
    let input = match request.validate::<AcceptRisk>().await {
        Ok(input) => input,
        Err(ValidationError::Invalid(errors)) => {
            let message = errors
                .errors()
                .get("reason")
                .and_then(|messages| messages.first().cloned())
                .unwrap_or_else(|| "Ce point n'a pas pu être accepté.".to_owned());

            return security_report::panel(&server, None, Some(message)).await;
        }
        Err(ValidationError::Failed(error)) => return Err(error),
    };
    let check = SecurityCheck::first_where(SecurityCheck::server_id.eq(server.id)).await?;
    // Only what was on the screen is accepted: a check since then may have found more behind the same title.
    let finding = check
        .filter(|check| {
            check
                .checked_at
                .is_some_and(|checked_at| checked_at.as_second() == input.checked_at)
        })
        .and_then(|check| security_audit::verdict(&server, &check, &[]))
        .and_then(|verdict| {
            verdict
                .findings
                .into_iter()
                .find(|finding| finding.point == input.point)
        });
    let Some(finding) = finding else {
        let failure = "Un nouveau contrôle a eu lieu entre-temps. Relis ce point avant de l'accepter.".to_owned();

        return security_report::panel(&server, None, Some(failure)).await;
    };

    SecurityException::update_or_create(
        SecurityException::server_id.eq(server.id) & SecurityException::point.eq(&finding.point),
        create!(SecurityException {
            server_id: server.id,
            point: &finding.point,
            title: &finding.title,
            subjects: finding.subjects,
            severity: finding.severity,
            reason: input.reason,
            user_id: user.id,
        }),
    )
    .await?;

    let notice = format!("« {} » est accepté et ne compte plus dans la note.", finding.title);

    security_report::panel(&server, Some(notice), None).await
}

pub async fn destroy(server: Server, Query(query): Query<RefuseRisk>) -> laravel::Result<View> {
    let exception = SecurityException::query()
        .filter(SecurityException::id.eq(query.exception))
        .filter(SecurityException::server_id.eq(server.id))
        .first()
        .await?;

    if let Some(exception) = exception {
        exception.delete().await?;
    }

    security_report::panel(&server, None, None).await
}
