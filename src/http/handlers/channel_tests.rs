use laravel::prelude::*;
use laravel::validation::InvalidInput;

use crate::models::NotificationChannel;
use crate::monitoring::alert_message::AlertMessage;
use crate::monitoring::problem_notifier;

pub async fn store(request: Request) -> laravel::Result<Redirect> {
    let mut channel: NotificationChannel = request.model("channel").await?;

    if problem_notifier::send(&mut channel, &AlertMessage::test()?).await? {
        return Ok(Redirect::back().with("status", format!("Test envoyé à « {} ».", channel.name)));
    }

    let mut errors = InvalidInput::new();
    errors.add(
        "connection",
        format!(
            "« {} » : {}",
            channel.name,
            channel.last_error.as_deref().unwrap_or_default()
        ),
    );

    Ok(Redirect::back().with_errors(errors))
}
