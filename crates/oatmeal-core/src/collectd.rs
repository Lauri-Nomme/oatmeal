use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CollectdError {
    #[error("invalid collectd identifier: {0}")]
    InvalidIdentifier(String),
    #[error("invalid metric value")]
    InvalidValue,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MetricValue {
    Counter(u64),
    Gauge(f64),
}

fn valid_ident_part(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && !s.contains('"')
        && !s.contains('\\')
        && !s.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Encodes one collectd unixsock `PUTVAL` command line using standard `gauge`/`counter` types.
pub fn putval_line(
    hostname: &str,
    plugin: &str,
    plugin_instance: &str,
    type_instance: &str,
    kind: MetricValue,
    interval_seconds: u64,
    timestamp: i64,
) -> Result<String, CollectdError> {
    if !valid_ident_part(hostname) {
        return Err(CollectdError::InvalidIdentifier(hostname.into()));
    }
    if !valid_ident_part(plugin)
        || !valid_ident_part(plugin_instance)
        || !valid_ident_part(type_instance)
    {
        return Err(CollectdError::InvalidIdentifier("plugin/instance".into()));
    }
    let (type_name, value) = match kind {
        MetricValue::Counter(v) => ("counter", format!("{v}")),
        MetricValue::Gauge(v) => {
            if !v.is_finite() {
                return Err(CollectdError::InvalidValue);
            }
            ("gauge", format!("{v}"))
        }
    };
    let ident = format!("{hostname}/{plugin}-{plugin_instance}/{type_name}-{type_instance}");
    if !valid_ident(&ident) {
        return Err(CollectdError::InvalidIdentifier(ident));
    }
    Ok(format!(
        "PUTVAL \"{ident}\" {interval_seconds}:{timestamp}:{value}\n"
    ))
}

/// Encodes a collectd network-protocol VALUES packet containing one value for one metric
/// (version 5 binary protocol). Standard types only (`counter` = 0, `gauge` = 1).
pub fn network_packet(
    hostname: &str,
    plugin: &str,
    plugin_instance: &str,
    type_instance: &str,
    kind: MetricValue,
    interval_seconds: u64,
    timestamp: u64,
) -> Result<Vec<u8>, CollectdError> {
    fn part(typ: u16, data: &[u8], out: &mut Vec<u8>) {
        if data.len() + 4 > u16::MAX as usize {
            return;
        }
        out.extend_from_slice(&typ.to_be_bytes());
        out.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    fn string_part(typ: u16, s: &str, out: &mut Vec<u8>) {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        part(typ, &b, out);
    }
    if !valid_ident_part(hostname)
        || !valid_ident_part(plugin)
        || !valid_ident_part(plugin_instance)
        || !valid_ident_part(type_instance)
    {
        return Err(CollectdError::InvalidIdentifier(
            "collectd metric name".into(),
        ));
    }
    let mut out = Vec::new();
    string_part(0x0000, hostname, &mut out);
    string_part(0x0002, plugin, &mut out);
    string_part(0x0003, plugin_instance, &mut out);
    let type_name = match kind {
        MetricValue::Counter(_) => "counter",
        MetricValue::Gauge(_) => "gauge",
    };
    string_part(0x0004, type_name, &mut out);
    string_part(0x0005, type_instance, &mut out);
    part(0x0007, &interval_seconds.to_be_bytes(), &mut out);
    part(0x0001, &timestamp.to_be_bytes(), &mut out);
    let mut vals = Vec::with_capacity(3 + 8);
    vals.extend_from_slice(&1u16.to_be_bytes());
    match kind {
        MetricValue::Counter(v) => {
            vals.push(0u8);
            vals.extend_from_slice(&v.to_be_bytes());
        }
        MetricValue::Gauge(v) => {
            if !v.is_finite() {
                return Err(CollectdError::InvalidValue);
            }
            vals.push(1u8);
            vals.extend_from_slice(&v.to_be_bytes());
        }
    }
    part(0x0006, &vals, &mut out);
    Ok(out)
}
