//! Qolsys IQ Panel (2 / 2+ / 4) over its local "Control4" interface: JSON
//! over TLS on port 12345 (src/drivers/qolsys.ts, qolsys/client.ts and
//! qolsys/protocol.ts). A gateway driver. Same behaviour, same messages,
//! the same request bytes.
//!
//! The panel's certificate is self-signed: with a pinned fingerprint
//! anything else is refused before the token is sent. Alarm codes arrive as
//! a command's CODE parameter, go to the panel, and are never stored or logged.
use anyhow::{anyhow, bail};
use async_trait::async_trait;
use hc_driver_sdk::Driver;
use hc_driver_sdk::ctx::Ctx;
use hc_driver_sdk::protocol::{Json, Status, js_string};
use hc_driver_sdk::tls;
use indexmap::IndexMap;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

// ---- protocol (qolsys/protocol.ts) ------------------------------------------

fn base(token: &str) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("nonce".into(), json!("qolsys"));
    m.insert("source".into(), json!("C4"));
    m.insert("version".into(), json!(0));
    m.insert("token".into(), json!(token));
    m
}

pub fn summary_request(token: &str) -> String {
    let mut m = base(token);
    m.insert("action".into(), json!("INFO"));
    m.insert("info_type".into(), json!("SUMMARY"));
    Value::Object(m).to_string()
}

pub fn arming_request(
    token: &str,
    kind: &str,
    partition_id: i64,
    code: Option<&str>,
    delay: Option<f64>,
    bypass: Option<bool>,
) -> String {
    let mut m = base(token);
    m.insert("action".into(), json!("ARMING"));
    m.insert("arming_type".into(), json!(kind));
    m.insert("partition_id".into(), json!(partition_id));
    if let Some(c) = code.filter(|c| !c.is_empty()) {
        m.insert("usercode".into(), json!(c));
    }
    if kind != "DISARM" {
        if let Some(d) = delay.filter(|d| *d >= 0.0) {
            m.insert(
                "delay".into(),
                hc_driver_sdk::protocol::num((d + 0.5).floor()),
            );
        }
        if let Some(b) = bypass {
            m.insert("bypass".into(), json!(if b { "true" } else { "false" }));
        }
    }
    Value::Object(m).to_string()
}

pub fn alarm_request(token: &str, kind: &str, partition_id: i64) -> String {
    let mut m = base(token);
    m.insert("action".into(), json!("ALARM"));
    m.insert("alarm_type".into(), json!(kind));
    m.insert("partition_id".into(), json!(partition_id));
    Value::Object(m).to_string()
}

/// For logs: the same JSON with the token and any user code masked.
pub fn redact(json: &str) -> String {
    let mut out = json.to_string();
    for key in ["token", "usercode"] {
        let pat = format!("\"{key}\":\"");
        let mut from = 0;
        while let Some(rel) = out[from..].find(&pat) {
            let start = from + rel + pat.len();
            let Some(end) = out[start..].find('"') else {
                break;
            };
            out.replace_range(start..start + end, "<redacted>");
            from = start + "<redacted>".len();
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct Zone {
    pub zone_id: i64,
    pub id: Option<String>,
    pub name: String,
    pub kind: String,
    pub status: String,
    pub partition_id: i64,
    /// Every other plain field the panel sent, as given, in its order.
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone)]
pub struct Partition {
    pub partition_id: i64,
    pub name: String,
    pub status: String,
    pub secure_arm: bool,
    pub zones: Vec<Zone>,
}

#[derive(Debug)]
pub enum Event {
    Summary(Vec<Partition>),
    SecureArm {
        partition_id: i64,
        value: bool,
    },
    ZoneActive {
        zone_id: i64,
        status: String,
    },
    ZoneUpdate {
        zone: Zone,
        added: bool,
    },
    Arming {
        partition_id: i64,
        arming_type: String,
        delay: Option<i64>,
    },
    Alarm {
        partition_id: i64,
        alarm_type: String,
    },
    Error {
        partition_id: Option<i64>,
        error_type: String,
        description: String,
    },
    Ack,
    Unknown,
}

fn num_or(v: Option<&Value>, d: i64) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().map(|f| f as i64).unwrap_or(d),
        Some(Value::String(s)) => {
            let t = s.strip_prefix('-').unwrap_or(s);
            if !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit()) {
                s.parse().unwrap_or(d)
            } else {
                d
            }
        }
        _ => d,
    }
}
fn str_or(v: Option<&Value>, d: &str) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(_)) => js_string(v),
        _ => d.to_string(),
    }
}
fn bool_of(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Bool(true)))
        || v.and_then(Value::as_str) == Some("true")
        || v.and_then(Value::as_f64) == Some(1.0)
}

pub fn parse_zone(z: &serde_json::Map<String, Value>, partition_id: Option<i64>) -> Zone {
    let zone_id = num_or(z.get("zone_id"), 0);
    let extra = z
        .iter()
        .filter(|(k, v)| {
            !["zone_id", "id", "name", "type", "status", "partition_id"].contains(&k.as_str())
                && matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_))
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    Zone {
        zone_id,
        id: z.get("id").map(|v| str_or(Some(v), "")),
        name: str_or(z.get("name"), &format!("Zone {zone_id}")),
        kind: str_or(
            z.get("type")
                .filter(|v| !v.is_null())
                .or_else(|| z.get("zone_physical_type")),
            "",
        ),
        status: str_or(z.get("status"), ""),
        partition_id: num_or(z.get("partition_id"), partition_id.unwrap_or(0)),
        extra,
    }
}

/// One line from the panel.
pub fn parse_line(line: &str) -> anyhow::Result<Event> {
    let t = line.trim();
    if t == "ACK" {
        return Ok(Event::Ack);
    }
    let m: Value = serde_json::from_str(t)?;
    let Value::Object(m) = m else {
        bail!("panel sent a non-object")
    };
    let s = |k: &str| str_or(m.get(k), "");
    Ok(match m.get("event").and_then(Value::as_str) {
        Some("INFO") => match (
            m.get("info_type").and_then(Value::as_str),
            m.get("partition_list"),
        ) {
            (Some("SUMMARY"), Some(Value::Array(list))) => Event::Summary(
                list.iter()
                    .filter_map(Value::as_object)
                    .map(|p| {
                        let pid = num_or(p.get("partition_id"), 0);
                        Partition {
                            partition_id: pid,
                            name: str_or(p.get("name"), &format!("Partition {pid}")),
                            status: str_or(p.get("status"), ""),
                            secure_arm: bool_of(p.get("secure_arm")),
                            zones: p
                                .get("zone_list")
                                .and_then(Value::as_array)
                                .map(|zs| {
                                    zs.iter()
                                        .filter_map(Value::as_object)
                                        .map(|z| parse_zone(z, Some(pid)))
                                        .collect()
                                })
                                .unwrap_or_default(),
                        }
                    })
                    .collect(),
            ),
            (Some("SECURE_ARM"), _) => Event::SecureArm {
                partition_id: num_or(m.get("partition_id"), 0),
                value: bool_of(m.get("value")),
            },
            _ => Event::Unknown,
        },
        Some("ZONE_EVENT") => {
            let empty = serde_json::Map::new();
            let z = m.get("zone").and_then(Value::as_object).unwrap_or(&empty);
            match s("zone_event_type").as_str() {
                "ZONE_ACTIVE" => Event::ZoneActive {
                    zone_id: num_or(z.get("zone_id"), 0),
                    status: str_or(z.get("status"), ""),
                },
                t @ ("ZONE_UPDATE" | "ZONE_ADD") => Event::ZoneUpdate {
                    zone: parse_zone(z, None),
                    added: t == "ZONE_ADD",
                },
                _ => Event::Unknown,
            }
        }
        Some("ARMING") => Event::Arming {
            partition_id: num_or(m.get("partition_id"), 0),
            arming_type: s("arming_type"),
            delay: m.get("delay").map(|d| num_or(Some(d), 0)),
        },
        Some("ALARM") => Event::Alarm {
            partition_id: num_or(m.get("partition_id"), 0),
            alarm_type: s("alarm_type"),
        },
        Some("ERROR") => Event::Error {
            partition_id: m.get("partition_id").map(|p| num_or(Some(p), 0)),
            error_type: s("error_type"),
            description: s("description"),
        },
        _ => Event::Unknown,
    })
}

/// Panel status / arming_type words → armState. Unknown words keep `prev`.
pub fn arm_state_of(word: &str, prev: &'static str) -> &'static str {
    let w = word.to_uppercase().replace('-', "_");
    match w.as_str() {
        "DISARM" | "DISARMED" => "disarmed",
        "ARM_STAY" | "ARMED_STAY" => "armed_stay",
        "ARM_AWAY" | "ARMED_AWAY" => "armed_away",
        _ if w.contains("EXIT_DELAY") => "exit_delay",
        _ if w.contains("ENTRY_DELAY") => "entry_delay",
        _ if w.starts_with("ALARM") => "alarm",
        _ => prev,
    }
}

pub fn zone_open(status: &str) -> bool {
    matches!(
        status.to_lowercase().as_str(),
        "open" | "active" | "tamper" | "alarmed"
    )
}

pub fn zone_kind(kind: &str) -> &'static str {
    let t = kind.to_lowercase();
    if t.contains("motion") {
        "motion"
    } else if t.contains("door") || t.contains("window") {
        "door"
    } else {
        "other"
    }
}

#[derive(Debug, Clone)]
pub struct Sensor {
    pub id: u32,
    pub name: String,
    #[allow(dead_code)]
    pub device_id: u32,
    pub zone: Option<i64>,
}

/// Match panel zones to sensors: a known zone number wins, then names by
/// shared words (each sensor used once, best matches first).
pub fn match_zones(zones: &[Zone], sensors: &[Sensor]) -> IndexMap<i64, usize> {
    let mut out: IndexMap<i64, usize> = IndexMap::new();
    let mut used: Vec<u32> = vec![];
    for z in zones {
        if let Some(i) = sensors
            .iter()
            .position(|x| x.zone == Some(z.zone_id) && !used.contains(&x.id))
        {
            out.insert(z.zone_id, i);
            used.push(sensors[i].id);
        }
    }
    let words = |s: &str| -> Vec<String> {
        let cleaned: String = s
            .to_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() || c.is_ascii_digit() || c == ' ' {
                    c
                } else {
                    ' '
                }
            })
            .collect();
        let mut v: Vec<String> = vec![];
        for w in cleaned.split_whitespace() {
            if !["sensor", "contact", "zone", "the"].contains(&w) && !v.iter().any(|x| x == w) {
                v.push(w.to_string());
            }
        }
        v
    };
    let score = |a: &[String], b: &[String]| -> f64 {
        let shared = a.iter().filter(|w| b.contains(w)).count();
        if shared == 0 {
            0.0
        } else {
            shared as f64 / a.len().max(b.len()) as f64
        }
    };
    let mut pairs: Vec<(i64, usize, f64)> = vec![];
    for z in zones {
        if out.contains_key(&z.zone_id) {
            continue;
        }
        let zw = words(&z.name);
        for (i, sensor) in sensors.iter().enumerate() {
            if used.contains(&sensor.id) || sensor.zone.is_some() {
                continue;
            }
            let s = score(&zw, &words(&sensor.name));
            if s >= 0.5 {
                pairs.push((z.zone_id, i, s));
            }
        }
    }
    // Stable, like Array.prototype.sort.
    pairs.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    for (zone, i, _) in pairs {
        if out.contains_key(&zone) || used.contains(&sensors[i].id) {
            continue;
        }
        out.insert(zone, i);
        used.push(sensors[i].id);
    }
    out
}

/// `new Date(ms).toISOString()`.
fn iso(ms: u128) -> String {
    let secs = (ms / 1000) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        ms % 1000
    )
}
fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

// ---- the driver ---------------------------------------------------------------

struct Part {
    p: Partition,
    arm_state: &'static str,
    alarm: Option<String>,
    delay: Option<i64>,
    delay_until: Option<String>,
    last_error: Option<String>,
    last_error_at: Option<String>,
}

#[derive(Default)]
struct St {
    partitions: IndexMap<i64, Part>,
    zones: IndexMap<i64, Zone>,
    zone_to_sensor: IndexMap<i64, usize>,
    last_error: Option<String>,
    last_fingerprint: Option<String>,
}

type Writer = WriteHalf<TlsStream<TcpStream>>;

pub struct Qolsys {
    me: OnceLock<Weak<Qolsys>>,
    ctx: Ctx,
    /// Every child's proxies, in order (all go offline together).
    all: Vec<u32>,
    panel: Option<u32>,
    partition_proxies: Vec<u32>,
    sensors: Vec<Sensor>,
    st: Mutex<St>,
    writer: tokio::sync::Mutex<Option<Writer>>,
    connected: AtomicBool,
    running: AtomicBool,
    generation: AtomicU64,
}

fn obj(v: Value) -> Json {
    match v {
        Value::Object(m) => m,
        _ => Json::new(),
    }
}

impl Qolsys {
    pub fn new(ctx: Ctx) -> Self {
        let mut all = vec![];
        let mut sensors = vec![];
        let mut partition_proxies = vec![];
        let mut panel = None;
        for d in ctx.children() {
            let zone = d
                .properties
                .get("Zone")
                .and_then(|z| z.trim().parse::<f64>().ok())
                .filter(|z| *z != 0.0 && z.is_finite())
                .map(|z| z as i64);
            for x in &d.proxies {
                all.push(x.proxy_id);
                match x.kind.as_str() {
                    "securitypanel" if panel.is_none() => panel = Some(x.proxy_id),
                    "security" => partition_proxies.push(x.proxy_id),
                    "contact_sensor" => sensors.push(Sensor {
                        id: x.proxy_id,
                        name: x.name.clone(),
                        device_id: d.device_id,
                        zone,
                    }),
                    _ => {}
                }
            }
        }
        partition_proxies.sort_unstable();
        Qolsys {
            me: OnceLock::new(),
            ctx,
            all,
            panel,
            partition_proxies,
            sensors,
            st: Mutex::new(St::default()),
            writer: tokio::sync::Mutex::new(None),
            connected: AtomicBool::new(false),
            running: AtomicBool::new(false),
            generation: AtomicU64::new(0),
        }
    }

    fn me(&self) -> Arc<Qolsys> {
        self.me.get().and_then(Weak::upgrade).expect("started")
    }
    fn proxy_for(&self, partition: i64) -> Option<u32> {
        usize::try_from(partition)
            .ok()
            .and_then(|i| self.partition_proxies.get(i).copied())
    }

    fn panel_state(&self, st: &St) -> Json {
        let partitions: Vec<Value> = st
            .partitions
            .values()
            .map(|x| json!({ "partitionId": x.p.partition_id, "name": x.p.name, "armState": x.arm_state, "proxyId": self.proxy_for(x.p.partition_id) }))
            .collect();
        let mut zones: Vec<&Zone> = st.zones.values().collect();
        zones.sort_by_key(|z| z.zone_id);
        let zones: Vec<Value> = zones
            .iter()
            .map(|z| {
                json!({
                    "zoneId": z.zone_id,
                    "name": z.name,
                    "type": z.kind,
                    "kind": zone_kind(&z.kind),
                    "status": z.status,
                    "open": zone_open(&z.status),
                    "partitionId": z.partition_id,
                    "sensorProxyId": st.zone_to_sensor.get(&z.zone_id).map(|i| self.sensors[*i].id),
                })
            })
            .collect();
        let matched: Vec<usize> = st.zone_to_sensor.values().copied().collect();
        let unmatched: Vec<&str> = self
            .sensors
            .iter()
            .enumerate()
            .filter(|(i, _)| !matched.contains(i))
            .map(|(_, s)| s.name.as_str())
            .collect();
        obj(json!({
            "partitions": partitions,
            "zones": zones,
            "unmatchedSensors": unmatched,
            "lastError": st.last_error,
            "fingerprint": st.last_fingerprint,
        }))
    }

    fn push_panel(&self) {
        if let Some(p) = self.panel {
            let s = self.panel_state(&self.st.lock().unwrap());
            self.ctx.update_proxy(p, s);
        }
    }

    fn push_partition(&self, id: i64, event: Option<(&str, Option<Json>)>) {
        let patch = {
            let st = self.st.lock().unwrap();
            let Some(part) = st.partitions.get(&id) else {
                return;
            };
            if self.proxy_for(id).is_none() {
                return;
            }
            obj(json!({
                "online": true,
                "armState": part.arm_state,
                "alarm": part.alarm,
                "delay": part.delay,
                "delayUntil": part.delay_until,
                "lastError": part.last_error,
                "lastErrorAt": part.last_error_at,
                "partitionId": id,
                "partitionName": part.p.name,
                "secureArm": part.p.secure_arm,
            }))
        };
        let px = self.proxy_for(id).expect("checked");
        self.ctx.update_proxy(px, patch);
        if let Some((name, data)) = event {
            self.ctx.emit_proxy(px, name, data);
        }
    }

    fn push_zone(&self, z: &Zone, announce: bool) {
        let Some(i) = self
            .st
            .lock()
            .unwrap()
            .zone_to_sensor
            .get(&z.zone_id)
            .copied()
        else {
            return;
        };
        let s = &self.sensors[i];
        let open = zone_open(&z.status);
        self.ctx.update_proxy(
            s.id,
            obj(json!({ "online": true, "open": open, "status": z.status, "zoneId": z.zone_id, "zoneName": z.name, "kind": zone_kind(&z.kind), "panel": z.extra })),
        );
        if announce {
            self.ctx.emit_proxy(
                s.id,
                if open { "OPENED" } else { "CLOSED" },
                Some(obj(json!({ "zone": z.zone_id }))),
            );
        }
    }

    fn rematch(&self) {
        let zones: Vec<Zone> = {
            let mut st = self.st.lock().unwrap();
            let zs: Vec<Zone> = st.zones.values().cloned().collect();
            st.zone_to_sensor = match_zones(&zs, &self.sensors);
            zs
        };
        for z in &zones {
            self.push_zone(z, false);
        }
    }

    fn on_event(&self, ev: Event) {
        const ARM_EVENT: &[(&str, &str)] = &[
            ("disarmed", "DISARMED"),
            ("armed_stay", "ARMED_STAY"),
            ("armed_away", "ARMED_AWAY"),
            ("exit_delay", "EXIT_DELAY"),
            ("entry_delay", "ENTRY_DELAY"),
            ("alarm", "ALARM"),
        ];
        match ev {
            Event::Summary(parts) => {
                let count = parts.len();
                let ids: Vec<i64> = {
                    let mut st = self.st.lock().unwrap();
                    st.partitions.clear();
                    st.zones.clear();
                    for part in parts {
                        for z in &part.zones {
                            st.zones.insert(z.zone_id, z.clone());
                        }
                        let arm = arm_state_of(&part.status, "disarmed");
                        st.partitions.insert(
                            part.partition_id,
                            Part {
                                p: part,
                                arm_state: arm,
                                alarm: None,
                                delay: None,
                                delay_until: None,
                                last_error: None,
                                last_error_at: None,
                            },
                        );
                    }
                    st.partitions.keys().copied().collect()
                };
                self.rematch();
                for id in &ids {
                    self.push_partition(*id, None);
                }
                // Partitions Control4 offered that this panel doesn't have.
                for (i, px) in self.partition_proxies.iter().enumerate() {
                    if !ids.contains(&(i as i64)) {
                        self.ctx
                            .update_proxy(*px, obj(json!({ "online": false, "onPanel": false })));
                    }
                }
                self.push_panel();
                let (zones, matched, first) = {
                    let st = self.st.lock().unwrap();
                    (
                        st.zones.len(),
                        st.zone_to_sensor.len(),
                        st.zones
                            .values()
                            .next()
                            .map(|z| Value::Object(z.extra.clone()).to_string()),
                    )
                };
                self.ctx.info(format!("panel summary: {count} partition(s), {zones} zone(s), {matched}/{} sensors matched", self.sensors.len()));
                if let Some(f) = first {
                    self.ctx.info(format!("zone fields from the panel: {f}"));
                }
            }
            Event::SecureArm {
                partition_id,
                value,
            } => {
                let has = self
                    .st
                    .lock()
                    .unwrap()
                    .partitions
                    .get_mut(&partition_id)
                    .map(|p| p.p.secure_arm = value)
                    .is_some();
                if has {
                    self.push_partition(partition_id, None);
                }
            }
            Event::Arming {
                partition_id,
                arming_type,
                delay,
            } => {
                let next = {
                    let mut st = self.st.lock().unwrap();
                    let Some(part) = st.partitions.get_mut(&partition_id) else {
                        return;
                    };
                    let next = arm_state_of(&arming_type, part.arm_state);
                    part.arm_state = next;
                    part.delay = if next == "exit_delay" || next == "entry_delay" {
                        delay
                    } else {
                        None
                    };
                    part.delay_until = part
                        .delay
                        .map(|d| iso(now_ms() + (d.max(0) as u128) * 1000));
                    if next != "alarm" {
                        part.alarm = None;
                    }
                    // The panel accepted a change: an earlier refusal no longer applies.
                    part.last_error = None;
                    part.last_error_at = None;
                    (next, part.delay)
                };
                let name = ARM_EVENT
                    .iter()
                    .find(|(k, _)| *k == next.0)
                    .map(|(_, v)| *v)
                    .unwrap_or("DISARMED");
                self.push_partition(
                    partition_id,
                    Some((name, next.1.map(|d| obj(json!({ "delay": d }))))),
                );
                self.push_panel();
            }
            Event::Alarm {
                partition_id,
                alarm_type,
            } => {
                let alarm = {
                    let mut st = self.st.lock().unwrap();
                    let Some(part) = st.partitions.get_mut(&partition_id) else {
                        return;
                    };
                    part.arm_state = "alarm";
                    let a = if alarm_type.is_empty() {
                        "POLICE".to_string()
                    } else {
                        alarm_type
                    };
                    part.alarm = Some(a.clone());
                    a
                };
                self.push_partition(
                    partition_id,
                    Some(("ALARM", Some(obj(json!({ "type": alarm }))))),
                );
                self.push_panel();
            }
            Event::ZoneActive { zone_id, status } => {
                let z = {
                    let mut st = self.st.lock().unwrap();
                    let Some(z) = st.zones.get_mut(&zone_id) else {
                        return;
                    };
                    let was = zone_open(&z.status);
                    z.status = status;
                    (z.clone(), was)
                };
                self.push_zone(&z.0, zone_open(&z.0.status) != z.1);
                self.push_panel();
            }
            Event::ZoneUpdate { zone, added } => {
                let prev = self
                    .st
                    .lock()
                    .unwrap()
                    .zones
                    .insert(zone.zone_id, zone.clone());
                match prev {
                    Some(p) if !added && p.name == zone.name => {
                        self.push_zone(&zone, zone_open(&p.status) != zone_open(&zone.status))
                    }
                    _ => self.rematch(),
                }
                self.push_panel();
            }
            Event::Error {
                partition_id,
                error_type,
                description,
            } => {
                let msg = if description.is_empty() {
                    error_type.clone()
                } else {
                    format!("{error_type}: {description}")
                };
                self.st.lock().unwrap().last_error = Some(msg.clone());
                self.ctx.warn(format!("panel error: {msg}"));
                let has = partition_id.is_some_and(|id| {
                    let mut st = self.st.lock().unwrap();
                    match st.partitions.get_mut(&id) {
                        Some(part) => {
                            part.last_error = Some(if description.is_empty() {
                                error_type.clone()
                            } else {
                                description.clone()
                            });
                            part.last_error_at = Some(iso(now_ms()));
                            true
                        }
                        None => false,
                    }
                });
                if has {
                    self.push_partition(partition_id.unwrap(), None);
                }
                if let Some(px) = partition_id.and_then(|id| self.proxy_for(id)) {
                    self.ctx
                        .emit_proxy(px, "ERROR", Some(obj(json!({ "message": msg }))));
                }
                if let Some(p) = self.panel {
                    self.ctx
                        .emit_proxy(p, "PANEL_ERROR", Some(obj(json!({ "message": msg }))));
                }
                self.push_panel();
            }
            Event::Ack | Event::Unknown => {}
        }
    }

    fn on_connected(&self, fp: &str) {
        self.ctx.set_status_of(None, Status::Online, None);
        let host = self.ctx.prop("Host");
        let pinned = !self.ctx.prop("Certificate Fingerprint").is_empty();
        self.ctx.info(format!(
            "connected to the alarm panel at {host}{}",
            if pinned {
                " (certificate pinned)".to_string()
            } else {
                format!("; certificate fingerprint {fp} (pin it on the Integrations page)")
            }
        ));
        if let Some(p) = self.panel {
            self.ctx
                .update_proxy(p, obj(json!({ "online": true, "fingerprint": fp })));
        }
    }

    fn on_disconnected(&self, why: &str) {
        self.ctx
            .set_status_of(None, Status::Offline, Some(why.into()));
        for x in &self.all {
            self.ctx.update_proxy(*x, obj(json!({ "online": false })));
        }
    }

    /// The session's end: the reason it reports, if it had connected.
    fn closed(&self, generation: u64, reason: &str) -> bool {
        if self.generation.load(Ordering::SeqCst) != generation {
            return false;
        }
        let was = self.connected.swap(false, Ordering::SeqCst);
        if was {
            self.on_disconnected(reason);
        }
        was
    }

    /// One TLS session, until it ends. True if it connected (passed the pin).
    async fn session(&self, generation: u64) -> bool {
        let host = self.ctx.prop("Host");
        let port: u16 = self
            .ctx
            .prop("Port")
            .trim()
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .unwrap_or(12345);
        let token = self.ctx.prop("Token");
        let pin: String = self
            .ctx
            .prop("Certificate Fingerprint")
            .chars()
            .filter(char::is_ascii_hexdigit)
            .collect::<String>()
            .to_uppercase();
        let (stream, fp) = match tls::connect(&host, port, Duration::from_secs(15), false).await {
            Ok(v) => v,
            Err(e) => {
                let m = format!("{e:#}");
                self.ctx.warn(format!(
                    "panel connection: {}",
                    if m == "timed out" {
                        "connect timeout".into()
                    } else {
                        m
                    }
                ));
                return false;
            }
        };
        self.st.lock().unwrap().last_fingerprint = Some(fp.clone());
        if !pin.is_empty() && pin != fp {
            self.ctx.warn(format!("panel certificate doesn't match the pinned fingerprint (got {fp}); not sending the token"));
            return false;
        }
        let (mut rd, wr) = tokio::io::split(stream);
        *self.writer.lock().await = Some(wr);
        self.connected.store(true, Ordering::SeqCst);
        self.on_connected(&fp);
        let _ = self.write(&summary_request(&token)).await;
        // The panel drops idle clients after ~5 minutes: a bare newline now and then.
        let me = self.me();
        let keep = tokio::spawn(async move {
            let mut t = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(240),
                Duration::from_secs(240),
            );
            loop {
                t.tick().await;
                let _ = me.write("\n").await;
            }
        });
        let mut buf = String::new();
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            let n = match rd.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
            while let Some(i) = buf.find('\n') {
                let line = buf[..i].trim_end_matches('\r').to_string();
                buf.drain(..=i);
                self.handle_line(&line);
            }
            // A bare "ACK" may arrive without a newline.
            if buf.trim() == "ACK" {
                buf.clear();
            }
            if buf.len() > 1_000_000 {
                self.ctx
                    .warn("panel sent an oversized message; dropping it");
                buf.clear();
            }
        }
        keep.abort();
        *self.writer.lock().await = None;
        self.closed(generation, "connection closed by the panel");
        true
    }

    fn handle_line(&self, line: &str) {
        if line.trim().is_empty() {
            return;
        }
        match parse_line(line) {
            Ok(ev) => self.on_event(ev),
            Err(e) => {
                let r: String = redact(line).chars().take(200).collect();
                self.ctx
                    .warn(format!("unreadable panel message ({e}): {r}"));
            }
        }
    }

    async fn write(&self, s: &str) -> anyhow::Result<()> {
        let mut w = self.writer.lock().await;
        let w = w
            .as_mut()
            .ok_or_else(|| anyhow!("the alarm panel isn't connected"))?;
        w.write_all(s.as_bytes()).await?;
        Ok(())
    }

    async fn send(&self, s: &str) -> anyhow::Result<()> {
        if !self.connected.load(Ordering::SeqCst) {
            bail!("the alarm panel isn't connected");
        }
        self.write(s).await
    }

    fn partition_of(&self, proxy_id: u32) -> anyhow::Result<i64> {
        let i = self
            .partition_proxies
            .iter()
            .position(|p| *p == proxy_id)
            .ok_or_else(|| anyhow!("not an alarm partition"))? as i64;
        let st = self.st.lock().unwrap();
        if !st.partitions.is_empty() && !st.partitions.contains_key(&i) {
            bail!("the panel has no partition {i}");
        }
        Ok(i)
    }
}

#[async_trait]
impl Driver for Qolsys {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let _ = self.me.set(Arc::downgrade(&self));
        if self.ctx.prop("Host").is_empty() || self.ctx.prop("Token").is_empty() {
            self.ctx.set_status_of(
                None,
                Status::Error,
                Some("enter the panel address and token on the Integrations page".into()),
            );
            return Ok(());
        }
        self.ctx.set_status_of(None, Status::Starting, None);
        self.running.store(true, Ordering::SeqCst);
        let me = self.clone();
        self.ctx.spawn(async move {
            // 1 s, doubling to a minute; a session that connected starts it over.
            let mut backoff: u64 = 0;
            while me.running.load(Ordering::SeqCst) {
                let generation = me.generation.load(Ordering::SeqCst);
                if me.session(generation).await {
                    backoff = 0;
                }
                if !me.running.load(Ordering::SeqCst) {
                    return;
                }
                backoff = if backoff == 0 {
                    1000
                } else {
                    (backoff * 2).min(60_000)
                };
                tokio::time::sleep(Duration::from_millis(backoff)).await;
            }
        });
        Ok(())
    }

    async fn command(&self, proxy_id: u32, command: &str, p: &Json) -> anyhow::Result<()> {
        let partition = self.partition_of(proxy_id)?;
        let code = p
            .get("CODE")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty());
        let token = self.ctx.prop("Token");
        match command {
            "ARM_STAY" | "ARM_AWAY" => {
                let delay = p.get("DELAY").and_then(Value::as_f64);
                let bypass = p.get("BYPASS").and_then(Value::as_bool);
                self.send(&arming_request(
                    &token, command, partition, code, delay, bypass,
                ))
                .await?;
                self.ctx.info(format!(
                    "{} sent for partition {partition}",
                    if command == "ARM_STAY" {
                        "arm stay"
                    } else {
                        "arm away"
                    }
                ));
                Ok(())
            }
            "DISARM" => {
                let code = code.ok_or_else(|| anyhow!("disarming needs the alarm code"))?;
                self.send(&arming_request(
                    &token,
                    "DISARM",
                    partition,
                    Some(code),
                    None,
                    None,
                ))
                .await?;
                self.ctx
                    .info(format!("disarm sent for partition {partition}"));
                Ok(())
            }
            "TRIGGER_ALARM" => {
                let kind = js_string(p.get("TYPE"));
                self.send(&alarm_request(&token, &kind, partition)).await?;
                self.ctx.warn(format!(
                    "{kind} alarm triggered from HomeControl on partition {partition}"
                ));
                Ok(())
            }
            other => Err(anyhow!("unsupported command {other}")),
        }
    }

    async fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        // As the worker's client: "stopped" is reported if it was connected.
        self.generation.fetch_add(1, Ordering::SeqCst);
        if self.connected.swap(false, Ordering::SeqCst) {
            self.on_disconnected("stopped");
        }
        if let Some(mut w) = self.writer.lock().await.take() {
            let _ = w.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_match_the_typescript_bytes() {
        assert_eq!(
            summary_request("T"),
            r#"{"nonce":"qolsys","source":"C4","version":0,"token":"T","action":"INFO","info_type":"SUMMARY"}"#
        );
        assert_eq!(
            arming_request("T", "ARM_AWAY", 0, Some("1234"), Some(30.4), Some(true)),
            r#"{"nonce":"qolsys","source":"C4","version":0,"token":"T","action":"ARMING","arming_type":"ARM_AWAY","partition_id":0,"usercode":"1234","delay":30,"bypass":"true"}"#
        );
        assert_eq!(
            arming_request("T", "DISARM", 1, Some("1234"), Some(30.0), Some(false)),
            r#"{"nonce":"qolsys","source":"C4","version":0,"token":"T","action":"ARMING","arming_type":"DISARM","partition_id":1,"usercode":"1234"}"#
        );
        assert_eq!(
            alarm_request("T", "FIRE", 0),
            r#"{"nonce":"qolsys","source":"C4","version":0,"token":"T","action":"ALARM","alarm_type":"FIRE","partition_id":0}"#
        );
        let masked = redact(&arming_request(
            "T0K",
            "DISARM",
            0,
            Some("4321"),
            None,
            None,
        ));
        assert!(
            !masked.contains("4321") && !masked.contains("T0K"),
            "{masked}"
        );
    }

    #[test]
    fn states_zones_and_times() {
        assert_eq!(
            arm_state_of("EXIT_DELAY_NO_SOUND", "disarmed"),
            "exit_delay"
        );
        assert_eq!(arm_state_of("ARM-STAY", "disarmed"), "armed_stay");
        assert_eq!(arm_state_of("whatever", "armed_away"), "armed_away");
        assert!(zone_open("Tamper") && !zone_open("Idle"));
        assert_eq!(zone_kind("Door_Window"), "door");
        assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
        // Expected values from JavaScript's Date.prototype.toISOString.
        assert_eq!(iso(1_795_968_975_281), "2026-11-29T16:16:15.281Z");
        assert_eq!(iso(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(iso(4_102_444_800_999), "2100-01-01T00:00:00.999Z");
        let zones = vec![
            parse_zone(json!({ "zone_id": 1, "name": "Front Door", "type": "Door_Window", "status": "Closed" }).as_object().unwrap(), Some(0)),
            parse_zone(json!({ "zone_id": 3, "name": "Hallway Motion", "type": "Motion", "status": "Idle", "battery": "Normal" }).as_object().unwrap(), Some(0)),
        ];
        assert_eq!(zones[1].extra.get("battery"), Some(&json!("Normal")));
        let sensors = vec![
            Sensor {
                id: 701,
                name: "Front Door Sensor".into(),
                device_id: 700,
                zone: None,
            },
            Sensor {
                id: 711,
                name: "Hallway Motion Sensor".into(),
                device_id: 710,
                zone: None,
            },
        ];
        let m = match_zones(&zones, &sensors);
        assert_eq!((m.get(&1).copied(), m.get(&3).copied()), (Some(0), Some(1)));
    }
}
