use crate::probe::AuditResult;
use anyhow::Result;
use std::process::ExitCode;

pub fn print_results(results: &[AuditResult], as_json: bool) -> Result<ExitCode> {
    let failures = results.iter().filter(|result| is_finding(result)).count();

    if as_json {
        println!("{}", serde_json::to_string_pretty(results)?);
    } else {
        for result in results {
            let status = if is_finding(result) { "FAIL" } else { "PASS" };
            let expiry = result
                .certificate_chain
                .first()
                .map(|certificate| {
                    format!(
                        " expires_in_days={} expired={} expires_soon={}",
                        certificate.days_until_expiration,
                        certificate.expired,
                        certificate.expires_within_warning_window
                    )
                })
                .unwrap_or_default();
            println!(
                "{status} target={} tcp={} tls={} protocol={:?} weak_protocol={}{} error={:?}",
                result.target,
                result.tcp_reachable,
                result.tls_handshake_ok,
                result.protocol_version,
                result.weak_protocol,
                expiry,
                result.error
            );
            for (index, certificate) in result.certificate_chain.iter().enumerate() {
                let finding = if certificate.expired {
                    "expired"
                } else if certificate.expires_within_warning_window {
                    "expires_soon"
                } else {
                    "none"
                };
                println!(
                    "  certificate[{index}] finding={finding} subject={:?} issuer={:?} sans={:?}",
                    certificate.subject, certificate.issuer, certificate.subject_alt_names
                );
            }
        }
        println!(
            "summary targets={} passed={} failed={}",
            results.len(),
            results.len() - failures,
            failures
        );
    }

    if failures == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn is_finding(result: &AuditResult) -> bool {
    !result.tcp_reachable
        || !result.tls_handshake_ok
        || result.weak_protocol
        || result.error.is_some()
        || result
            .certificate_chain
            .iter()
            .any(|certificate| certificate.expired || certificate.expires_within_warning_window)
}

#[cfg(test)]
mod tests {
    use super::is_finding;
    use crate::probe::{AuditResult, CertificateInfo};

    #[test]
    fn flags_certificates_within_expiry_warning_window() {
        let mut result = AuditResult {
            target: "localhost:443".to_owned(),
            tcp_reachable: true,
            tls_handshake_ok: true,
            protocol_version: Some("TLSv1_3".to_owned()),
            weak_protocol: false,
            certificate_chain: vec![CertificateInfo {
                subject: "CN=localhost".to_owned(),
                issuer: "CN=localhost".to_owned(),
                subject_alt_names: vec!["DNS:localhost".to_owned()],
                expires_at_unix: 0,
                days_until_expiration: 14,
                expired: false,
                expires_within_warning_window: true,
            }],
            error: None,
        };

        assert!(is_finding(&result));
        result.certificate_chain[0].expires_within_warning_window = false;
        assert!(!is_finding(&result));

        result.certificate_chain[0].expired = true;
        result.certificate_chain[0].days_until_expiration = -1;
        assert!(is_finding(&result));
    }
}
