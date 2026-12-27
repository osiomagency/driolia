use laravel::mail::Mailable;

use crate::monitoring::alert_message::AlertMessage;

#[derive(Mailable)]
#[mail(subject = "{title}", view = "mail.alert")]
pub struct AlertMail {
    pub title: String,
    pub body: String,
    pub url: String,
}

impl From<&AlertMessage> for AlertMail {
    fn from(message: &AlertMessage) -> Self {
        Self {
            title: message.title.clone(),
            body: message.body.clone(),
            url: message.url.clone(),
        }
    }
}
