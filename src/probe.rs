use anyhow::{anyhow, bail, Context, Result};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ProtocolVersion};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

#[derive(Clone, Copy)]
pub struct ProbeOptions {
    pub timeout: Duration,
    pub expiry_warning_days: u64,
}

#[derive(Debug, Serialize)]
pub struct AuditResult {
    pub target: String,
    pub tcp_reachable: bool,
    pub tls_handshake_ok: bool,
    pub protocol_version: Option<String>,
    pub weak_protocol: bool,
    pub certificate_chain: Vec<CertificateInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub subject_alt_names: Vec<String>,
    pub expires_at_unix: i64,
    pub days_until_expiration: i64,
    pub expired: bool,
    pub expires_within_warning_window: bool,
}

pub fn audit_target(
    target: &str,
    config: &Arc<ClientConfig>,
    options: ProbeOptions,
) -> AuditResult {
    let mut result = AuditResult {
        target: target.to_owned(),
        tcp_reachable: false,
        tls_handshake_ok: false,
        protocol_version: None,
        weak_protocol: false,
        certificate_chain: Vec::new(),
        error: None,
    };

    let outcome = probe(target, config, options, &mut result);
    if let Err(error) = outcome {
        result.error = Some(format!("{error:#}"));
    }
    result
}

fn probe(
    target: &str,
    config: &Arc<ClientConfig>,
    options: ProbeOptions,
    result: &mut AuditResult,
) -> Result<()> {
    let (host, port) = split_target(target)?;
    let server_name = server_name(&host)?;
    let addresses = (host.as_str(), port)
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve target {target}"))?
        .collect::<Vec<_>>();
    let deadline = Instant::now() + options.timeout;
    let mut stream = connect_to_addresses(&addresses, deadline, target)?;
    result.tcp_reachable = true;

    let mut connection = ClientConnection::new(Arc::clone(config), server_name)
        .context("failed to create TLS client connection")?;
    while connection.is_handshaking() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("TLS handshake timed out for {target}");
        }

        if connection.wants_write() {
            stream.set_write_timeout(Some(remaining))?;
            connection
                .write_tls(&mut stream)
                .with_context(|| format!("TLS handshake write failed for {target}"))?;
        }

        if connection.wants_read() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("TLS handshake timed out for {target}");
            }
            stream.set_read_timeout(Some(remaining))?;
            let bytes_read = connection
                .read_tls(&mut stream)
                .with_context(|| format!("TLS handshake read failed for {target}"))?;
            if bytes_read == 0 {
                bail!("TLS peer closed the connection during handshake for {target}");
            }
            connection
                .process_new_packets()
                .with_context(|| format!("TLS handshake failed for {target}"))?;
        }
    }

    result.tls_handshake_ok = true;
    if let Some(version) = connection.protocol_version() {
        result.protocol_version = Some(format!("{version:?}"));
        result.weak_protocol =
            matches!(version, ProtocolVersion::TLSv1_0 | ProtocolVersion::TLSv1_1);
    }

    let certificates = connection
        .peer_certificates()
        .ok_or_else(|| anyhow!("TLS peer did not provide a certificate chain"))?;
    for certificate in certificates {
        result.certificate_chain.push(parse_certificate(
            certificate.as_ref(),
            options.expiry_warning_days,
        )?);
    }
    if result.certificate_chain.is_empty() {
        bail!("TLS peer provided an empty certificate chain");
    }
    Ok(())
}

fn connect_to_addresses(
    addresses: &[SocketAddr],
    deadline: Instant,
    target: &str,
) -> Result<TcpStream> {
    let mut last_error = None;
    for (index, address) in addresses.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("connection timed out for {target}");
        }
        let attempts_remaining = (addresses.len() - index).min(u32::MAX as usize) as u32;
        let address_timeout = (remaining / attempts_remaining).max(Duration::from_millis(1));
        match TcpStream::connect_timeout(address, address_timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                last_error = Some(error);
            }
        }
    }

    match last_error {
        Some(error) => Err(error).with_context(|| format!("TCP connect failed for {target}")),
        None => bail!("DNS resolution returned no addresses for {target}"),
    }
}

fn split_target(target: &str) -> Result<(String, u16)> {
    if let Some(bracketed) = target.strip_prefix('[') {
        let (host, port) = bracketed
            .split_once("]:")
            .ok_or_else(|| anyhow!("invalid bracketed target {target:?}; expected [IPv6]:port"))?;
        if host.parse::<IpAddr>().is_err() {
            bail!("invalid IP address in target {target:?}");
        }
        let port = port
            .parse::<u16>()
            .with_context(|| format!("invalid port in target {target:?}"))?;
        return Ok((host.to_owned(), port));
    }

    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("invalid target {target:?}; expected host:port"))?;
    if host.is_empty() || host.contains(':') {
        bail!("IPv6 targets must use [address]:port form");
    }
    let port = port
        .parse::<u16>()
        .with_context(|| format!("invalid port in target {target:?}"))?;
    Ok((host.to_owned(), port))
}

fn server_name(host: &str) -> Result<ServerName<'static>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(address.into()));
    }
    ServerName::try_from(host.to_owned()).context("invalid TLS server name")
}

fn parse_certificate(der: &[u8], expiry_warning_days: u64) -> Result<CertificateInfo> {
    let (_, certificate) = parse_x509_certificate(der)
        .map_err(|error| anyhow!("invalid X.509 certificate: {error}"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs() as i64;
    let expires_at_unix = certificate.validity().not_after.timestamp();
    let days_until_expiration = (expires_at_unix - now).div_euclid(86_400);
    let expired = expires_at_unix <= now;
    let expires_within_warning_window = !expired
        && days_until_expiration >= 0
        && days_until_expiration as u64 <= expiry_warning_days;
    let subject_alt_names = certificate
        .subject_alternative_name()
        .context("failed to parse certificate subject alternative names")?
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(format_general_name)
                .collect()
        })
        .unwrap_or_default();

    Ok(CertificateInfo {
        subject: certificate.subject().to_string(),
        issuer: certificate.issuer().to_string(),
        subject_alt_names,
        expires_at_unix,
        days_until_expiration,
        expired,
        expires_within_warning_window,
    })
}

fn format_general_name(name: &GeneralName<'_>) -> Option<String> {
    match name {
        GeneralName::DNSName(name) => Some(format!("DNS:{name}")),
        GeneralName::IPAddress(address) => {
            let ip = match address.len() {
                4 => IpAddr::from(<[u8; 4]>::try_from(*address).ok()?),
                16 => IpAddr::from(<[u8; 16]>::try_from(*address).ok()?),
                _ => return None,
            };
            Some(format!("IP:{ip}"))
        }
        GeneralName::RFC822Name(name) => Some(format!("email:{name}")),
        GeneralName::URI(name) => Some(format!("URI:{name}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{connect_to_addresses, parse_certificate, split_target};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    #[test]
    fn parses_dns_target_and_port() {
        assert_eq!(
            split_target("example.com:443").unwrap(),
            ("example.com".to_owned(), 443)
        );
    }

    #[test]
    fn parses_bracketed_ipv6_target() {
        assert_eq!(
            split_target("[::1]:8443").unwrap(),
            ("::1".to_owned(), 8443)
        );
    }

    #[test]
    fn rejects_targets_without_a_valid_host_port_pair() {
        assert!(split_target("example.com").is_err());
        assert!(split_target("::1:443").is_err());
    }

    #[test]
    fn connects_to_a_later_resolved_address_when_an_earlier_one_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let working_address = listener.local_addr().unwrap();
        let unavailable_address = "127.0.0.1:0".parse().unwrap();

        let stream = connect_to_addresses(
            &[unavailable_address, working_address],
            Instant::now() + Duration::from_secs(2),
            "localhost:443",
        )
        .unwrap();

        assert_eq!(stream.peer_addr().unwrap(), working_address);
    }

    #[test]
    fn parses_san_and_expiration_from_local_certificate_fixture() {
        let fixture = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let parsed = parse_certificate(fixture.cert.der(), 30).unwrap();

        assert!(parsed
            .subject_alt_names
            .iter()
            .any(|name| name == "DNS:localhost"));
        assert!(parsed.expires_at_unix > 0);
        assert!(!parsed.expired);
        assert!(!parsed.expires_within_warning_window);
    }
}
