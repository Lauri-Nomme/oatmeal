use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oatmeal_core::collectd::{network_packet, putval_line, MetricValue};
use oatmeal_core::config::{CollectdMode, CollectdTransport, Config};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
}

struct Inner {
    counters: BTreeMap<String, u64>,
    gauges: BTreeMap<String, f64>,
}

pub struct Metrics {
    enabled: bool,
    inner: Mutex<Inner>,
    duration_sum_us: AtomicU64,
    duration_count: AtomicU64,
    duration_max_us: AtomicU64,
    compile_sum_us: AtomicU64,
    compile_count: AtomicU64,
    compile_max_us: AtomicU64,
    workers_busy: AtomicU64,
    last_send_ok: AtomicBool,
    has_sent: AtomicBool,
    send_errors: AtomicU64,
    dropped: AtomicU64,
}

impl Metrics {
    pub fn new(cfg: &Config) -> Arc<Self> {
        let m = Arc::new(Self {
            enabled: cfg.metrics_enabled,
            inner: Mutex::new(Inner {
                counters: BTreeMap::new(),
                gauges: BTreeMap::new(),
            }),
            duration_sum_us: AtomicU64::new(0),
            duration_count: AtomicU64::new(0),
            duration_max_us: AtomicU64::new(0),
            compile_sum_us: AtomicU64::new(0),
            compile_count: AtomicU64::new(0),
            compile_max_us: AtomicU64::new(0),
            workers_busy: AtomicU64::new(0),
            last_send_ok: AtomicBool::new(true),
            has_sent: AtomicBool::new(false),
            send_errors: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        });
        if cfg.metrics_enabled {
            if cfg.roles.worker {
                m.set_gauge("workers.capacity", cfg.worker_concurrency as f64);
            }
            m.set_gauge("workers.busy", 0.0);
        }
        m
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn inc(&self, name: &str) {
        self.add(name, 1);
    }

    pub fn add(&self, name: &str, n: u64) {
        if !self.enabled {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        *inner.counters.entry(name.to_string()).or_insert(0) += n;
    }

    pub fn set_gauge(&self, name: &str, value: f64) {
        if !self.enabled || !value.is_finite() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.gauges.insert(name.to_string(), value);
    }

    pub fn observe_request_ms(&self, ms: f64) {
        if !self.enabled || !ms.is_finite() || ms < 0.0 {
            return;
        }
        let us = (ms * 1000.0) as u64;
        self.duration_sum_us.fetch_add(us, Ordering::Relaxed);
        self.duration_count.fetch_add(1, Ordering::Relaxed);
        self.duration_max_us.fetch_max(us, Ordering::Relaxed);
    }

    pub fn observe_compile_ms(&self, ms: f64) {
        if !self.enabled || !ms.is_finite() || ms < 0.0 {
            return;
        }
        let us = (ms * 1000.0) as u64;
        self.compile_sum_us.fetch_add(us, Ordering::Relaxed);
        self.compile_count.fetch_add(1, Ordering::Relaxed);
        self.compile_max_us.fetch_max(us, Ordering::Relaxed);
    }

    pub fn worker_started(&self) {
        if self.enabled {
            self.workers_busy.fetch_add(1, Ordering::Relaxed);
            self.set_gauge(
                "workers.busy",
                self.workers_busy.load(Ordering::Relaxed) as f64,
            );
        }
    }

    pub fn worker_stopped(&self) {
        if self.enabled {
            let prev = self.workers_busy.fetch_sub(1, Ordering::Relaxed).max(1);
            self.set_gauge("workers.busy", (prev - 1) as f64);
        }
    }

    pub fn health_json(&self, cfg: &Config) -> Value {
        if !self.enabled {
            return json!({"ok": true, "enabled": false});
        }
        let ok = self.last_send_ok.load(Ordering::Relaxed);
        let sent = self.has_sent.load(Ordering::Relaxed);
        json!({
            "ok": ok || !sent,
            "enabled": true,
            "mode": format!("{:?}", cfg.collectd_mode).to_lowercase(),
            "send_errors": self.send_errors.load(Ordering::Relaxed),
            "dropped": self.dropped.load(Ordering::Relaxed),
        })
    }

    fn snapshot(
        &self,
        cfg: &Config,
        pool_stats: Option<(u32, u32)>,
        queue_stats: Option<(i64, i64, f64)>,
    ) -> Vec<(String, Kind, MetricValue)> {
        let mut out: Vec<(String, Kind, MetricValue)> = Vec::new();
        {
            let inner = self.inner.lock().unwrap();
            for (k, v) in &inner.counters {
                out.push((k.clone(), Kind::Counter, MetricValue::Counter(*v)));
            }
            for (k, v) in &inner.gauges {
                out.push((k.clone(), Kind::Gauge, MetricValue::Gauge(*v)));
            }
        }
        // Interval request duration stats (average and max) as gauges.
        let count = self.duration_count.swap(0, Ordering::Relaxed);
        let sum_us = self.duration_sum_us.swap(0, Ordering::Relaxed);
        let max_us = self.duration_max_us.swap(0, Ordering::Relaxed);
        if count > 0 {
            out.push((
                "http.request_duration_ms-avg".into(),
                Kind::Gauge,
                MetricValue::Gauge((sum_us as f64 / count as f64) / 1000.0),
            ));
            out.push((
                "http.request_duration_ms-max".into(),
                Kind::Gauge,
                MetricValue::Gauge(max_us as f64 / 1000.0),
            ));
        }
        let ccount = self.compile_count.swap(0, Ordering::Relaxed);
        let csum_us = self.compile_sum_us.swap(0, Ordering::Relaxed);
        let cmax_us = self.compile_max_us.swap(0, Ordering::Relaxed);
        if ccount > 0 {
            out.push((
                "jobs.compile_duration_ms-avg".into(),
                Kind::Gauge,
                MetricValue::Gauge((csum_us as f64 / ccount as f64) / 1000.0),
            ));
            out.push((
                "jobs.compile_duration_ms-max".into(),
                Kind::Gauge,
                MetricValue::Gauge(cmax_us as f64 / 1000.0),
            ));
        }
        if let Some((size, idle)) = pool_stats {
            out.push((
                "db.pool_size".into(),
                Kind::Gauge,
                MetricValue::Gauge(size as f64),
            ));
            out.push((
                "db.pool_in_use".into(),
                Kind::Gauge,
                MetricValue::Gauge(size.saturating_sub(idle) as f64),
            ));
        }
        if let Some((queued, running, oldest_ms)) = queue_stats {
            out.push((
                "jobs.queued".into(),
                Kind::Gauge,
                MetricValue::Gauge(queued as f64),
            ));
            out.push((
                "jobs.running".into(),
                Kind::Gauge,
                MetricValue::Gauge(running as f64),
            ));
            out.push((
                "jobs.oldest_queued_age_ms".into(),
                Kind::Gauge,
                MetricValue::Gauge(oldest_ms.max(0.0)),
            ));
        }
        out.push((
            "collectd.dropped".into(),
            Kind::Counter,
            MetricValue::Counter(self.dropped.load(Ordering::Relaxed)),
        ));
        out.push((
            "collectd.send_errors".into(),
            Kind::Counter,
            MetricValue::Counter(self.send_errors.load(Ordering::Relaxed)),
        ));
        let _ = cfg;
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

fn metric_parts(key: &str) -> (&str, &str) {
    match key.split_once('.') {
        Some((g, n)) => (g, n),
        None => ("oatmeal", key),
    }
}

fn sample_ident(cfg: &Config, key: &str) -> (String, String) {
    let (group, name) = metric_parts(key);
    let plugin_instance =
        if !cfg.metrics_prefix.is_empty() && cfg.metrics_prefix != cfg.metrics_plugin {
            format!("{}-{group}", cfg.metrics_prefix)
        } else {
            group.to_string()
        };
    (plugin_instance, name.to_string())
}

async fn send_samples(cfg: &Config, samples: &[(String, Kind, MetricValue)]) -> anyhow::Result<()> {
    let now = chrono::Utc::now().timestamp();
    let now_u = now.max(0) as u64;
    let interval_secs = (cfg.collectd_interval_ms / 1000).max(1);
    match cfg.collectd_mode {
        CollectdMode::None => Ok(()),
        CollectdMode::Unixsock => {
            let mut lines = Vec::new();
            for (key, kind, val) in samples {
                let (pi, ti) = sample_ident(cfg, key);
                let line = putval_line(
                    &cfg.metrics_hostname,
                    &cfg.metrics_plugin,
                    &pi,
                    &ti,
                    *val,
                    interval_secs,
                    now,
                )?;
                lines.push(line);
                let _ = kind;
            }
            let timeout = Duration::from_millis(cfg.collectd_timeout_ms.max(1));
            let mut stream = tokio::time::timeout(
                timeout,
                tokio::net::UnixStream::connect(&cfg.collectd_socket),
            )
            .await
            .map_err(|_| anyhow::anyhow!("collectd unixsock connect timeout"))?
            .map_err(|e| anyhow::anyhow!("collectd unixsock connect failed: {e}"))?;
            for line in &lines {
                let fut = stream.write_all(line.as_bytes());
                tokio::time::timeout(timeout, fut)
                    .await
                    .map_err(|_| anyhow::anyhow!("collectd unixsock write timeout"))?
                    .map_err(|e| anyhow::anyhow!("collectd unixsock write failed: {e}"))?;
            }
            let _ = tokio::time::timeout(timeout, stream.flush()).await;
            let mut reader = BufReader::new(stream);
            let mut resp = String::new();
            for _ in 0..lines.len() {
                resp.clear();
                let fut = reader.read_line(&mut resp);
                match tokio::time::timeout(timeout, fut).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(_)) => {
                        if !resp.trim_start().starts_with('0') && !resp.trim().is_empty() {
                            return Err(anyhow::anyhow!(
                                "collectd rejected sample: {}",
                                resp.trim()
                            ));
                        }
                    }
                    Ok(Err(e)) => {
                        return Err(anyhow::anyhow!("collectd read response failed: {e}"))
                    }
                    Err(_) => return Err(anyhow::anyhow!("collectd read response timeout")),
                }
            }
            Ok(())
        }
        CollectdMode::Network => {
            let timeout = Duration::from_millis(cfg.collectd_timeout_ms.max(1));
            let addr = format!("{}:{}", cfg.collectd_host, cfg.collectd_port);
            let mut packets = Vec::new();
            for (key, kind, val) in samples {
                let (pi, ti) = sample_ident(cfg, key);
                let pkt = network_packet(
                    &cfg.metrics_hostname,
                    &cfg.metrics_plugin,
                    &pi,
                    &ti,
                    *val,
                    interval_secs,
                    now_u,
                )?;
                packets.push(pkt);
                let _ = kind;
            }
            match cfg.collectd_transport {
                CollectdTransport::Udp => {
                    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
                        .await
                        .map_err(|e| anyhow::anyhow!("bind udp socket failed: {e}"))?;
                    for pkt in packets {
                        let fut = sock.send_to(&pkt, &addr);
                        tokio::time::timeout(timeout, fut)
                            .await
                            .map_err(|_| anyhow::anyhow!("collectd udp send timeout"))?
                            .map_err(|e| anyhow::anyhow!("collectd udp send failed: {e}"))?;
                    }
                    Ok(())
                }
                CollectdTransport::Tcp => {
                    let mut stream =
                        tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&addr))
                            .await
                            .map_err(|_| anyhow::anyhow!("collectd tcp connect timeout"))?
                            .map_err(|e| anyhow::anyhow!("collectd tcp connect failed: {e}"))?;
                    for pkt in packets {
                        let fut = stream.write_all(&pkt);
                        tokio::time::timeout(timeout, fut)
                            .await
                            .map_err(|_| anyhow::anyhow!("collectd tcp write timeout"))?
                            .map_err(|e| anyhow::anyhow!("collectd tcp write failed: {e}"))?;
                    }
                    let _ = tokio::time::timeout(timeout, stream.flush()).await;
                    Ok(())
                }
            }
        }
    }
}

async fn collect_db_gauges(
    pool: &PgPool,
    metrics: &Metrics,
) -> (Option<(u32, u32)>, Option<(i64, i64, f64)>) {
    let pool_stats = Some((pool.size() as u32, pool.num_idle() as u32));
    let q: Result<(i64, i64, f64), sqlx::Error> = sqlx::query_as(
        "SELECT
             count(*) FILTER (WHERE state='queued')::bigint,
             count(*) FILTER (WHERE state IN ('leased','running'))::bigint,
             COALESCE(EXTRACT(EPOCH FROM (clock_timestamp() - min(created_at) FILTER (WHERE state='queued'))) * 1000.0, 0.0)::double precision
         FROM compile_jobs",
    )
    .fetch_one(pool)
    .await;
    match q {
        Ok(v) => {
            metrics.set_gauge("jobs.queued", v.0 as f64);
            metrics.set_gauge("jobs.running", v.1 as f64);
            metrics.set_gauge("jobs.oldest_queued_age_ms", v.2);
            (pool_stats, Some(v))
        }
        Err(e) => {
            metrics.inc("db.errors");
            tracing::warn!(error = %e, "metrics queue gauge query failed");
            (pool_stats, None)
        }
    }
}

pub fn spawn_exporter(
    cfg: Arc<Config>,
    pool: PgPool,
    metrics: Arc<Metrics>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if !metrics.enabled() {
            return;
        }
        let interval = Duration::from_millis(cfg.collectd_interval_ms.max(1));
        let mut last_warn: Option<Instant> = None;
        loop {
            let (pool_stats, queue_stats) = collect_db_gauges(&pool, &metrics).await;
            let mut samples = metrics.snapshot(&cfg, pool_stats, queue_stats);
            let cap = cfg.collectd_queue_capacity.max(1);
            if samples.len() > cap {
                let drop_n = samples.len() - cap;
                // Drop oldest non-gauge samples first (counters), keeping gauges as latest snapshot.
                let mut dropped = 0;
                let mut kept: Vec<(String, Kind, MetricValue)> = Vec::with_capacity(cap);
                for (idx, item) in samples.into_iter().enumerate() {
                    if dropped < drop_n && idx < drop_n {
                        dropped += 1;
                    } else {
                        kept.push(item);
                    }
                }
                metrics.dropped.fetch_add(dropped as u64, Ordering::Relaxed);
                samples = kept;
            }
            metrics.set_gauge("collectd.queue_depth", samples.len() as f64);
            let res = send_samples(&cfg, &samples).await;
            match res {
                Ok(()) => {
                    metrics.last_send_ok.store(true, Ordering::Relaxed);
                    metrics.has_sent.store(true, Ordering::Relaxed);
                }
                Err(e) => {
                    metrics.send_errors.fetch_add(1, Ordering::Relaxed);
                    metrics.last_send_ok.store(false, Ordering::Relaxed);
                    metrics.has_sent.store(true, Ordering::Relaxed);
                    let now = Instant::now();
                    let warn_every = interval * 5;
                    if last_warn
                        .map(|t| now.duration_since(t) >= warn_every)
                        .unwrap_or(true)
                    {
                        tracing::warn!(error = %e, "collectd metrics flush failed; continuing");
                        last_warn = Some(now);
                    }
                }
            }
            tokio::time::sleep(interval).await;
        }
    })
}
