//! Calls a monitored site or port the way a visitor would.

use std::error::Error;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use laravel::http::client::{self, StreamedResponse, reqwest::redirect};
use laravel::model::update;
use laravel::str::Str;
use laravel::stream::TryStreamExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{self, CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use url::Url;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::models::{Monitor, MonitorType, Readings, ServerStatus};
use crate::monitoring::{problem_detector, sample_recorder};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 5;

/// The expected text is only looked for in the first bytes of a page.
const MAX_BODY_BYTES: usize = 5 * 1024 * 1024;

const MAX_ERROR_LENGTH: usize = 500;

/// What a call revealed: how long the answer took in milliseconds, or why it does not count as one.
struct Call {
    latency: Result<f64, String>,
    certificate_days: Option<f64>,
}

/// Returns whether the target answered as expected.
pub async fn check(monitor: &mut Monitor) -> laravel::Result<bool> {
    let call = match monitor.kind {
        MonitorType::Http => call_site(monitor).await,
        MonitorType::Tcp => Call {
            latency: open_port(&monitor.target).await,
            certificate_days: None,
        },
    };

    let is_up = call.latency.is_ok();
    let mut readings = Readings::from([("probe.up".to_owned(), if is_up { 1.0 } else { 0.0 })]);

    if let Ok(latency) = call.latency {
        readings.insert("probe.latency".to_owned(), latency);
    }

    if let Some(days) = call.certificate_days {
        readings.insert("probe.certificate_days".to_owned(), days);
    }

    let now = laravel::now().timestamp();

    update!(monitor {
        status: if is_up {
            ServerStatus::Online
        } else {
            ServerStatus::Offline
        },
        metrics: readings.clone(),
        last_error: call.latency.err().map(|error| error.limit(MAX_ERROR_LENGTH)),
        last_checked_at: now,
    })
    .await?;

    sample_recorder::record((&*monitor).into(), &readings, now).await?;
    problem_detector::evaluate((&*monitor).into(), &readings).await?;

    Ok(is_up)
}

async fn call_site(monitor: &Monitor) -> Call {
    let expects_redirect = matches!(monitor.expected_status, Some(300..=399));
    // A faked request never builds its transport: tests must not read the certificate of a real site.
    let is_real = Arc::new(AtomicBool::new(false));
    let request = client::get(&monitor.target)
        .user_agent(format!("{} (surveillance)", laravel::config().app.name))
        .configure_transport({
            let is_real = Arc::clone(&is_real);

            move |transport| {
                is_real.store(true, Ordering::Relaxed);

                transport
                    .connect_timeout(CONNECT_TIMEOUT)
                    .redirect(if expects_redirect {
                        redirect::Policy::none()
                    } else {
                        redirect::Policy::limited(MAX_REDIRECTS)
                    })
            }
        });

    let started_at = Instant::now();
    let answer = timeout(RESPONSE_TIMEOUT, async {
        let response = request.stream().await?;
        let (status, url) = (response.status().as_u16(), response.url().to_owned());

        Ok::<_, client::Error>((status, url, read_body(response).await?))
    })
    .await;
    let latency = milliseconds_since(started_at);

    let (latency, site) = match answer {
        Ok(Ok((status, url, body))) => (judge(monitor, status, &body).map(|()| latency), Some(url)),
        Ok(Err(error)) if !error.is_timeout() => (
            Err(format!("Pas de réponse : {}", describe(&error))),
            Some(monitor.target.clone()),
        ),
        Ok(Err(_)) | Err(_) => (Err("Pas de réponse : délai dépassé".to_owned()), None),
    };

    let certificate_days = match site {
        Some(site) if is_real.load(Ordering::Relaxed) => certificate_days(&site).await,
        _ => None,
    };

    Call {
        latency,
        certificate_days,
    }
}

async fn read_body(response: StreamedResponse) -> Result<Vec<u8>, client::Error> {
    let mut chunks = response.chunks();
    let mut body = Vec::new();

    while body.len() < MAX_BODY_BYTES
        && let Some(chunk) = chunks.try_next().await?
    {
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Whether this answer is the expected one, and what is wrong with it otherwise.
fn judge(monitor: &Monitor, status: u16, body: &[u8]) -> Result<(), String> {
    match monitor.expected_status {
        None if !(200..300).contains(&status) => return Err(format!("Le site a répondu {status}.")),
        Some(expected) if expected != i64::from(status) => {
            return Err(format!("Le site a répondu {status} au lieu de {expected}."));
        }
        _ => {}
    }

    match &monitor.expected_text {
        Some(text) if !String::from_utf8_lossy(body).contains(text) => {
            Err(format!("La page ne contient pas « {text} »."))
        }
        _ => Ok(()),
    }
}

async fn open_port(target: &str) -> Result<f64, String> {
    let started_at = Instant::now();

    match timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
        Ok(Ok(_)) => Ok(milliseconds_since(started_at)),
        Ok(Err(error)) => Err(format!("Port fermé ou injoignable : {}", describe(&error))),
        Err(_) => Err("Port fermé ou injoignable : délai dépassé".to_owned()),
    }
}

fn milliseconds_since(start: Instant) -> f64 {
    (start.elapsed().as_secs_f64() * 1000.0).round()
}

/// The root cause of a failed connection, without the technical noise around it.
fn describe(error: &(dyn Error + 'static)) -> String {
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

/// Days before the certificate of a site expires, negative once it has, whether or not it can be trusted.
async fn certificate_days(site: &str) -> Option<f64> {
    let url = Url::parse(site).ok().filter(|url| url.scheme() == "https")?;
    let host = url.host_str()?.trim_matches(['[', ']']).to_owned();
    let port = url.port_or_known_default()?;

    let expires_at = timeout(CONNECT_TIMEOUT, certificate_expiry(host, port)).await.ok()??;
    let seconds_left = expires_at - laravel::now().timestamp().as_second();

    Some(seconds_left.div_euclid(86_400) as f64)
}

async fn certificate_expiry(host: String, port: u16) -> Option<i64> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate(provider)))
        .with_no_client_auth();

    let socket = TcpStream::connect((host.as_str(), port)).await.ok()?;
    let name = ServerName::try_from(host).ok()?;
    let connection = TlsConnector::from(Arc::new(config)).connect(name, socket).await.ok()?;
    let certificate = connection.get_ref().1.peer_certificates()?.first()?;
    let (_, certificate) = X509Certificate::from_der(certificate).ok()?;

    Some(certificate.validity().not_after.timestamp())
}

/// Lets a handshake finish so the certificate can be read. Nothing is ever sent over such a connection.
#[derive(Debug)]
struct AcceptAnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
