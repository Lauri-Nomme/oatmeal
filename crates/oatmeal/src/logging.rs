use std::fs::OpenOptions;

use anyhow::Context;
use oatmeal_core::config::{Config, LogFormat, LogSink};
use tracing_subscriber::fmt::writer::MakeWriterExt;
use tracing_subscriber::prelude::*;
use tracing_subscriber::EnvFilter;

pub struct LogGuard {
    _file_guard: Option<tracing_appender::non_blocking::WorkerGuard>,
}

pub fn init_logging_single(cfg: &Config) -> anyhow::Result<LogGuard> {
    let filter = EnvFilter::try_new(&cfg.log_level).context("invalid OATMEAL_LOG_LEVEL")?;
    match cfg.log_sink {
        LogSink::Stdout => {
            let layer = tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_target(false);
            if cfg.log_format == LogFormat::Json {
                tracing_subscriber::registry()
                    .with(filter)
                    .with(layer.json().flatten_event(true))
                    .try_init()?;
            } else {
                tracing_subscriber::registry()
                    .with(filter)
                    .with(layer)
                    .try_init()?;
            }
            Ok(LogGuard { _file_guard: None })
        }
        LogSink::Stderr => {
            let layer = tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr.with_max_level(tracing::Level::TRACE))
                .with_ansi(false)
                .with_target(false);
            if cfg.log_format == LogFormat::Json {
                tracing_subscriber::registry()
                    .with(filter)
                    .with(layer.json().flatten_event(true))
                    .try_init()?;
            } else {
                tracing_subscriber::registry()
                    .with(filter)
                    .with(layer)
                    .try_init()?;
            }
            Ok(LogGuard { _file_guard: None })
        }
        LogSink::File => {
            let path = cfg
                .log_file
                .as_ref()
                .context("OATMEAL_LOG_FILE missing for file sink")?;
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("open log file {}", path.display()))?;
            let (nb, guard) = tracing_appender::non_blocking(file);
            let layer = tracing_subscriber::fmt::layer()
                .with_writer(nb)
                .with_ansi(false)
                .with_target(false);
            if cfg.log_format == LogFormat::Json {
                tracing_subscriber::registry()
                    .with(filter)
                    .with(layer.json().flatten_event(true))
                    .try_init()?;
            } else {
                tracing_subscriber::registry()
                    .with(filter)
                    .with(layer)
                    .try_init()?;
            }
            Ok(LogGuard {
                _file_guard: Some(guard),
            })
        }
    }
}
