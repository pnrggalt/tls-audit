mod probe;
mod report;

use anyhow::{bail, Context, Result};
use clap::Parser;
use probe::{audit_target, AuditResult, ProbeOptions};
use rustls::{ClientConfig, RootCertStore};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "tls-audit",
    version,
    about = "Audit TLS certificates and endpoint posture"
)]
struct Args {
    /// One target in host:port form
    #[arg(
        value_name = "TARGET",
        required_unless_present = "targets",
        conflicts_with = "targets"
    )]
    target: Option<String>,

    /// Read targets from a file (one host:port per line; blank lines and # comments are ignored)
    #[arg(long, value_name = "FILE")]
    targets: Option<PathBuf>,

    /// Write a JSON report
    #[arg(long)]
    json: bool,

    /// Maximum number of simultaneous probes
    #[arg(long, default_value_t = 8)]
    concurrency: usize,

    /// Connection and TLS handshake timeout after DNS resolution, in seconds
    #[arg(long, default_value_t = 5)]
    timeout_seconds: u64,

    /// Warn when a certificate expires within this many days
    #[arg(long, default_value_t = 30)]
    expiry_warning_days: u64,
}

fn main() -> Result<ExitCode> {
    let args = Args::parse();
    if args.concurrency == 0 {
        bail!("--concurrency must be greater than zero");
    }
    if args.timeout_seconds == 0 {
        bail!("--timeout-seconds must be greater than zero");
    }
    let targets = load_targets(&args)?;
    if targets.is_empty() {
        bail!("no targets were provided");
    }

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    );
    let options = ProbeOptions {
        timeout: Duration::from_secs(args.timeout_seconds),
        expiry_warning_days: args.expiry_warning_days,
    };
    let results = audit_targets(targets, config, options, args.concurrency);
    report::print_results(&results, args.json)
}

fn load_targets(args: &Args) -> Result<Vec<String>> {
    if let Some(path) = &args.targets {
        let contents = fs::read_to_string(path)
            .with_context(|| format!("failed to read targets file {}", path.display()))?;
        Ok(contents
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect())
    } else {
        Ok(vec![args
            .target
            .as_ref()
            .context("a target or --targets file is required")?
            .clone()])
    }
}

fn audit_targets(
    targets: Vec<String>,
    config: Arc<ClientConfig>,
    options: ProbeOptions,
    concurrency: usize,
) -> Vec<AuditResult> {
    let next_index = AtomicUsize::new(0);
    let results = Mutex::new(
        std::iter::repeat_with(|| None)
            .take(targets.len())
            .collect::<Vec<Option<AuditResult>>>(),
    );
    let worker_count = concurrency.min(targets.len());

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let config = Arc::clone(&config);
            let next_index = &next_index;
            let results = &results;
            let targets = &targets;
            scope.spawn(move || loop {
                let index = next_index.fetch_add(1, Ordering::Relaxed);
                let Some(target) = targets.get(index) else {
                    break;
                };
                let result = audit_target(target, &config, options);
                results.lock().expect("result mutex poisoned")[index] = Some(result);
            });
        }
    });

    results
        .into_inner()
        .expect("result mutex poisoned")
        .into_iter()
        .map(|result| result.expect("every target is assigned to a worker"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{load_targets, Args};
    use std::fs;

    #[test]
    fn load_targets_ignores_blank_lines_and_comments() {
        let path =
            std::env::temp_dir().join(format!("tls-audit-targets-{}.txt", std::process::id()));
        fs::write(
            &path,
            "\n  # ignored comment\nexample.com:443\n \n[::1]:8443\n",
        )
        .unwrap();

        let args = Args {
            target: None,
            targets: Some(path.clone()),
            json: false,
            concurrency: 8,
            timeout_seconds: 5,
            expiry_warning_days: 30,
        };
        let targets = load_targets(&args).unwrap();
        fs::remove_file(path).unwrap();

        assert_eq!(targets, vec!["example.com:443", "[::1]:8443"]);
    }
}
