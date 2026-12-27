//! Why a connection failed, in words.

use std::error::Error;
use std::io;

use tokio_rustls::rustls::{self, CertificateError};

/// The root cause of a failed connection, without the technical noise around it.
pub fn describe(error: &(dyn Error + 'static)) -> String {
    let mut cause = error;

    loop {
        if let Some(reason) = known_reason(cause) {
            return reason.to_owned();
        }

        // An I/O error does not count the error it wraps among its sources.
        let wrapped = cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .map(|wrapped| wrapped as &(dyn Error + 'static));

        match wrapped.or_else(|| cause.source()) {
            Some(source) => cause = source,
            None => return cause.to_string(),
        }
    }
}

fn known_reason(error: &(dyn Error + 'static)) -> Option<&'static str> {
    if let Some(rustls::Error::InvalidCertificate(problem)) = error.downcast_ref() {
        return Some(match problem {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => "le certificat a expiré",
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "le certificat n'est pas encore valable"
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "le certificat est celui d'un autre site"
            }
            CertificateError::Revoked => "le certificat a été révoqué",
            _ => "le certificat n'est pas reconnu",
        });
    }

    match error.downcast_ref::<io::Error>()?.kind() {
        io::ErrorKind::ConnectionRefused => Some("connexion refusée"),
        io::ErrorKind::ConnectionReset => Some("connexion interrompue"),
        io::ErrorKind::TimedOut => Some("délai dépassé"),
        _ => None,
    }
}
