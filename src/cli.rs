use clap::{Parser, Subcommand, ValueEnum};
use colored::Colorize;
use std::path::PathBuf;

use crate::{
    analyzer::AnomalyDetector,
    config::Config,
    models::{Alert, AlertSeverity, LogEntry, LogLevel},
    parser,
};

// ─────────────────────────────────────────────────────────────────────────────
//  CLI definition
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name    = "rustguard",
    version = env!("CARGO_PKG_VERSION"),
    about   = "⚡ High-performance log parser & real-time anomaly detector",
    long_about = "RustGuard parses Nginx, Syslog, and JSON logs, detects anomalies\n\
                  (high error rates, brute-force, SQLi, path traversal, and more),\n\
                  streams alerts to Kafka, and exposes a REST API for log ingestion.",
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    /// Suppress all output except errors
    #[arg(long, global = true)]
    pub quiet: bool,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Parse a log file and display structured entries
    Parse {
        /// Path to log file
        #[arg(short, long)]
        file: PathBuf,

        /// Log format (nginx | syslog | json | auto)
        #[arg(short = 'F', long, default_value = "auto")]
        format: String,

        /// Output format
        #[arg(short, long, value_enum, default_value = "table")]
        output: OutputFormat,

        /// Only show entries with this minimum level
        #[arg(short, long, value_enum)]
        level: Option<LevelFilter>,

        /// Max entries to display (0 = unlimited)
        #[arg(short, long, default_value = "50")]
        limit: usize,
    },

    /// Parse and analyze logs for anomalies
    Analyze {
        /// Path to log file
        #[arg(short, long)]
        file: PathBuf,

        /// Log format
        #[arg(short = 'F', long, default_value = "auto")]
        format: String,

        /// Output format
        #[arg(short, long, value_enum, default_value = "table")]
        output: OutputFormat,

        /// Publish detected alerts to Kafka
        #[arg(long)]
        kafka: bool,
    },

    /// Start the REST API server
    Serve {
        /// Port to listen on
        #[arg(short, long, default_value = "8080", env = "SERVER_PORT")]
        port: u16,

        /// Number of worker threads
        #[arg(short, long, default_value = "4", env = "SERVER_WORKERS")]
        workers: usize,
    },

    /// Watch a log file in real-time and alert on anomalies
    Watch {
        /// Path to log file to tail
        #[arg(short, long)]
        file: PathBuf,

        /// Log format
        #[arg(short = 'F', long, default_value = "auto")]
        format: String,

        /// Publish alerts to Kafka
        #[arg(long)]
        kafka: bool,
    },
}

#[derive(Debug, Clone, ValueEnum)]
pub enum OutputFormat {
    Table,
    Json,
    Pretty,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum LevelFilter {
    Debug,
    Info,
    Warning,
    Error,
    Critical,
}

// ─────────────────────────────────────────────────────────────────────────────
//  parse  command
// ─────────────────────────────────────────────────────────────────────────────

pub async fn run_parse(
    file:   PathBuf,
    format: String,
    output: OutputFormat,
    level:  Option<LevelFilter>,
    limit:  usize,
) -> anyhow::Result<()> {
    let pb = indicatif_bar("Parsing");
    let mut entries = parser::parse_file(&file, &format)?;
    pb.finish_and_clear();

    // Filter by level if requested
    if let Some(min_level) = level {
        entries.retain(|e| level_ord(&e.level) >= level_filter_ord(&min_level));
    }

    let total = entries.len();
    let shown = if limit > 0 { entries.len().min(limit) } else { entries.len() };

    println!(
        "\n{} {} — showing {}/{} entries\n",
        "✔".green().bold(),
        file.display().to_string().cyan(),
        shown,
        total
    );

    match output {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&entries[..shown])?);
        }
        _ => print_entries_table(&entries[..shown]),
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  analyze  command
// ─────────────────────────────────────────────────────────────────────────────

pub async fn run_analyze(
    file:   PathBuf,
    format: String,
    output: OutputFormat,
    kafka:  bool,
    config: &Config,
) -> anyhow::Result<()> {
    // Parse
    let pb      = indicatif_bar("Parsing");
    let entries = parser::parse_file(&file, &format)?;
    pb.finish_and_clear();

    println!(
        "\n{} Parsed {} entries from {}\n",
        "✔".green().bold(),
        entries.len(),
        file.display().to_string().cyan()
    );

    // Analyze
    let pb      = indicatif_bar("Analyzing");
    let detector = AnomalyDetector::new(config.clone());
    let alerts   = detector.analyze(&entries);
    pb.finish_and_clear();

    if alerts.is_empty() {
        println!("{} No anomalies detected.", "✔".green().bold());
        return Ok(());
    }

    println!(
        "\n{} {} alert(s) detected:\n",
        "⚠".yellow().bold(),
        alerts.len()
    );

    match output {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&alerts)?);
        }
        _ => print_alerts_table(&alerts),
    }

    // Optionally publish to Kafka
    if kafka {
        let producer = crate::kafka::producer::KafkaProducer::new(
            &config.kafka_brokers,
            &config.kafka_alert_topic,
        )?;
        for alert in &alerts {
            producer.send_alert(alert).await?;
        }
        println!("\n{} {} alert(s) published to Kafka.", "↑".blue().bold(), alerts.len());
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  watch  command  (real-time tail + analysis)
// ─────────────────────────────────────────────────────────────────────────────

pub async fn run_watch(
    file:   PathBuf,
    format: String,
    kafka:  bool,
    config: &Config,
) -> anyhow::Result<()> {
    use notify::{EventKind, RecursiveMode, Watcher, event::ModifyKind};
    use std::io::{BufRead, BufReader, Seek, SeekFrom};
    use std::sync::mpsc;

    println!(
        "{} Watching {} for changes…  (Ctrl-C to quit)\n",
        "👁".cyan(),
        file.display().to_string().cyan().bold()
    );

    let kafka_producer = if kafka {
        Some(crate::kafka::producer::KafkaProducer::new(
            &config.kafka_brokers,
            &config.kafka_alert_topic,
        )?)
    } else {
        None
    };

    let detector = AnomalyDetector::new(config.clone());
    let (tx, rx) = mpsc::channel();

    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })?;

    watcher.watch(&file, RecursiveMode::NonRecursive)?;

    let f     = std::fs::File::open(&file)?;
    let mut reader = BufReader::new(f);
    // Seek to end — only process new lines
    reader.seek(SeekFrom::End(0))?;

    let mut window: Vec<crate::models::LogEntry> = Vec::new();
    let win_size = config.window_size;
    let fmt_str  = format.clone();

    for event in rx {
        match event {
            Ok(ev) if matches!(ev.kind, EventKind::Modify(ModifyKind::Data(_))) => {
                let mut line = String::new();
                while reader.read_line(&mut line)? > 0 {
                    let trimmed = line.trim().to_string();
                    if trimmed.is_empty() {
                        line.clear();
                        continue;
                    }

                    let parser = crate::parser::build_parser(&fmt_str, &trimmed);
                    if let Ok(entry) = parser.parse_line(&trimmed) {
                        print_entry_inline(&entry);
                        window.push(entry);
                        if window.len() > win_size * 2 {
                            window.drain(..win_size);
                        }

                        let alerts = detector.analyze(&window);
                        for alert in alerts {
                            print_alert_inline(&alert);
                            if let Some(ref p) = kafka_producer {
                                let _ = p.send_alert(&alert).await;
                            }
                        }
                    }

                    line.clear();
                }
            }
            Err(e) => tracing::error!("Watch error: {:?}", e),
            _ => {}
        }
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  Pretty-print helpers
// ─────────────────────────────────────────────────────────────────────────────

fn print_entries_table(entries: &[LogEntry]) {
    println!(
        "{:<36}  {:<8}  {:<15}  {:<7}  {:<50}",
        "ID".bold(),
        "LEVEL".bold(),
        "IP".bold(),
        "STATUS".bold(),
        "PATH".bold()
    );
    println!("{}", "─".repeat(120).dimmed());

    for e in entries {
        let level_str = level_colored(&e.level);
        let ip        = e.ip.as_deref().unwrap_or("-");
        let status    = e.status_code.map(|s| s.to_string()).unwrap_or("-".into());
        let path      = e.path.as_deref().unwrap_or(&e.message);
        let path_trim = if path.len() > 50 { &path[..47] } else { path };

        println!(
            "{:<36}  {:<8}  {:<15}  {:<7}  {:<50}",
            e.id.to_string().dimmed(),
            level_str,
            ip,
            status,
            path_trim
        );
    }
}

fn print_alerts_table(alerts: &[Alert]) {
    for alert in alerts {
        let sev = severity_colored(&alert.severity);
        println!(
            "  {} [{}]  {}  IPs: {}",
            sev,
            alert.alert_type.yellow(),
            alert.description,
            alert.affected_ips.join(", ").dimmed()
        );
    }
}

fn print_entry_inline(e: &LogEntry) {
    let ts     = e.timestamp.format("%H:%M:%S").to_string();
    let level  = level_colored(&e.level);
    let ip     = e.ip.as_deref().unwrap_or("-");
    let status = e.status_code.map(|s| s.to_string()).unwrap_or("-".into());
    let path   = e.path.as_deref().unwrap_or(&e.message);
    println!("[{}] {} {:<15}  {}  {}", ts.dimmed(), level, ip, status, path);
}

fn print_alert_inline(a: &Alert) {
    let sev = severity_colored(&a.severity);
    println!(
        "\n  {} [{}] {}\n",
        sev,
        a.alert_type.yellow().bold(),
        a.description
    );
}

fn level_colored(l: &LogLevel) -> colored::ColoredString {
    match l {
        LogLevel::Critical => "CRITICAL".red().bold(),
        LogLevel::Error    => "ERROR   ".red(),
        LogLevel::Warning  => "WARNING ".yellow(),
        LogLevel::Debug    => "DEBUG   ".dimmed(),
        LogLevel::Info     => "INFO    ".green(),
    }
}

fn severity_colored(s: &AlertSeverity) -> colored::ColoredString {
    match s {
        AlertSeverity::Critical => "🔴 CRITICAL".red().bold(),
        AlertSeverity::High     => "🟠 HIGH    ".red(),
        AlertSeverity::Medium   => "🟡 MEDIUM  ".yellow(),
        AlertSeverity::Low      => "🟢 LOW     ".green(),
    }
}

fn level_ord(l: &LogLevel) -> u8 {
    match l {
        LogLevel::Debug    => 0,
        LogLevel::Info     => 1,
        LogLevel::Warning  => 2,
        LogLevel::Error    => 3,
        LogLevel::Critical => 4,
    }
}

fn level_filter_ord(l: &LevelFilter) -> u8 {
    match l {
        LevelFilter::Debug    => 0,
        LevelFilter::Info     => 1,
        LevelFilter::Warning  => 2,
        LevelFilter::Error    => 3,
        LevelFilter::Critical => 4,
    }
}

fn indicatif_bar(msg: &str) -> indicatif::ProgressBar {
    let pb = indicatif::ProgressBar::new_spinner();
    pb.set_style(
        indicatif::ProgressStyle::default_spinner()
            .template("{spinner:.cyan} {msg}")
            .unwrap(),
    );
    pb.set_message(msg.to_string());
    pb.enable_steady_tick(std::time::Duration::from_millis(80));
    pb
}
