//! Мониторинг VPN-интерфейсов: multi-target ICMP + HTTPS пробы,
//! EWMA-сглаживание, FastScore, selector с hysteresis/cooldown.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Deserialize;
use tokio::process::Command;
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};

use crate::config::{probe_host, Config};
use crate::util::command_output_with_timeout;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct MonitoringConfig {
    pub enabled: bool,
    pub health_targets: Vec<String>,
    pub health_interval: u64,
    pub health_timeout: u64,
    pub health_probe_count: u8,
    pub https_enabled: bool,
    pub https_targets: Vec<String>,
    pub https_interval: u64,
    pub https_timeout: u64,
    pub ewma_alpha: f64,
    pub history_size: usize,
    #[serde(default)]
    pub scoring: ScoringConfig,
    #[serde(default)]
    pub selector: SelectorConfig,
    #[serde(default)]
    pub prometheus_enabled: bool,
    #[serde(default = "default_prometheus_port")]
    pub prometheus_port: u16,
    #[serde(default)]
    pub quality_enabled: bool,
    #[serde(default = "default_quality_url")]
    pub quality_url: String,
    #[serde(default = "default_quality_interval")]
    pub quality_interval: u64,
    #[serde(default = "default_quality_timeout")]
    pub quality_timeout: u64,
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            health_targets: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            health_interval: 15,
            health_timeout: 2,
            health_probe_count: 5,
            https_enabled: true,
            https_targets: vec!["https://1.1.1.1".to_string()],
            https_interval: 60,
            https_timeout: 10,
            ewma_alpha: 0.2,
            history_size: 1000,
            scoring: ScoringConfig::default(),
            selector: SelectorConfig::default(),
            prometheus_enabled: false,
            prometheus_port: default_prometheus_port(),
            quality_enabled: false,
            quality_url: default_quality_url(),
            quality_interval: default_quality_interval(),
            quality_timeout: default_quality_timeout(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ScoringConfig {
    pub availability_weight: f64,
    pub latency_weight: f64,
    pub loss_weight: f64,
    pub jitter_weight: f64,
    pub http_weight: f64,
    pub latency_max_ms: f64,
    pub jitter_max_ms: f64,
    pub healthy_threshold: f64,
    pub degraded_threshold: f64,
    pub fast_weight: f64,
    pub historical_weight: f64,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            availability_weight: 0.35,
            latency_weight: 0.25,
            loss_weight: 0.15,
            jitter_weight: 0.15,
            http_weight: 0.10,
            latency_max_ms: 500.0,
            jitter_max_ms: 20.0,
            healthy_threshold: 75.0,
            degraded_threshold: 40.0,
            fast_weight: 0.90,
            historical_weight: 0.10,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SelectorConfig {
    pub enabled: bool,
    pub minimum_advantage: f64,
    pub consecutive_wins: u32,
    pub minimum_hold_secs: u64,
    pub cooldown_secs: u64,
}

impl Default for SelectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            minimum_advantage: 0.10,
            consecutive_wins: 3,
            minimum_hold_secs: 180,
            cooldown_secs: 300,
        }
    }
}

fn default_prometheus_port() -> u16 {
    9099
}
fn default_quality_url() -> String {
    "https://speed.cloudflare.com/__down?bytes=5000000".to_string()
}
fn default_quality_interval() -> u64 {
    300
}
fn default_quality_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VpnState {
    #[default]
    Unknown,
    Healthy,
    Degraded,
    Unhealthy,
}

impl std::fmt::Display for VpnState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => write!(f, "UNKNOWN"),
            Self::Healthy => write!(f, "HEALTHY"),
            Self::Degraded => write!(f, "DEGRADED"),
            Self::Unhealthy => write!(f, "UNHEALTHY"),
        }
    }
}

fn determine_state(total: usize, failed: usize) -> VpnState {
    if total == 0 {
        return VpnState::Unknown;
    }
    if failed == 0 || (failed == 1 && total > 1) {
        VpnState::Healthy
    } else if failed >= total {
        VpnState::Unhealthy
    } else {
        VpnState::Degraded
    }
}

#[derive(Debug, Clone)]
pub struct SwitchDecision {
    pub from: usize,
    pub to: usize,
    pub from_name: String,
    pub to_name: String,
    pub from_score: f64,
    pub to_score: f64,
    pub reason: SwitchReason,
}

#[derive(Debug, Clone)]
pub enum SwitchReason {
    QualityAdvantage {
        consecutive_wins: u32,
        advantage_pct: f64,
    },
    EmergencyFailover,
}

#[derive(Debug, Clone, Default)]
pub struct VpnSnapshot {
    pub name: String,
    pub reachable: Option<bool>,
    pub probed_at: Option<Instant>,
    pub score: Option<f64>,
    pub ewma_rtt: Option<f64>,
    pub ewma_loss: Option<f64>,
    pub ewma_jitter: Option<f64>,

    pub https_success_ratio: Option<f64>,
    pub quality_mbps: Option<f64>,
    pub selected: bool,
}

#[derive(Default)]
pub struct MetricsSnapshot {
    pub vpns: Vec<VpnSnapshot>,
    pub direct_fallback: bool,
}
pub type SharedMetrics = Arc<Mutex<MetricsSnapshot>>;

pub(crate) struct HealthProbeOutcome {
    vpn_index: usize,
    results: Vec<(Instant, Result<IcmpResult>)>,
}

struct IcmpResult {
    success: bool,
    rtts_ms: Vec<f64>,
    loss_pct: f64,
    jitter_ms: f64,
}

impl IcmpResult {
    fn mean_rtt(&self) -> Option<f64> {
        if self.rtts_ms.is_empty() {
            None
        } else {
            Some(self.rtts_ms.iter().sum::<f64>() / self.rtts_ms.len() as f64)
        }
    }
}

pub(crate) struct HttpsResult {
    pub(crate) success: bool,
    pub(crate) error: Option<String>,
}

pub(crate) struct HttpsProbeOutcome {
    vpn_index: usize,
    target: String,
    timestamp: Instant,
    result: Result<HttpsResult>,
}

pub(crate) struct QualityResult {
    pub(crate) success: bool,
    pub(crate) mbps: f64,
}

struct HealthSample {
    timestamp: Instant,
    success: bool,
    rtt_ms: Option<f64>,
    loss_pct: Option<f64>,
    jitter_ms: Option<f64>,
}

struct HttpsSample {
    timestamp: Instant,
    success: bool,
}

pub(crate) struct VpnMetrics {
    interface: String,
    name: String,
    health_samples: VecDeque<HealthSample>,
    https_samples: VecDeque<HttpsSample>,
    ewma_rtt: Option<f64>,
    ewma_loss: Option<f64>,
    ewma_jitter: Option<f64>,
    ewma_score: Option<f64>,
    quality_mbps: Option<f64>,
    state: VpnState,
    consecutive_failures: u32,
    probed_at: Option<Instant>,
    reachable: Option<bool>,
    last_https_failed: Option<usize>,
    prev_state: VpnState,
}

impl VpnMetrics {
    fn new(interface: &str, name: &str, history_size: usize) -> Self {
        Self {
            interface: interface.to_string(),
            name: name.to_string(),
            health_samples: VecDeque::with_capacity(history_size.min(1024)),
            https_samples: VecDeque::with_capacity(history_size.min(1024)),
            ewma_rtt: None,
            ewma_loss: None,
            ewma_jitter: None,
            ewma_score: None,
            quality_mbps: None,
            state: VpnState::Unknown,
            consecutive_failures: 0,
            probed_at: None,
            reachable: None,
            last_https_failed: None,
            prev_state: VpnState::Unknown,
        }
    }

    fn add_health_sample(&mut self, sample: HealthSample, alpha: f64, history_size: usize) {
        if sample.success {
            if let Some(rtt) = sample.rtt_ms {
                self.ewma_rtt = Some(match self.ewma_rtt {
                    Some(prev) => rtt * alpha + prev * (1.0 - alpha),
                    None => rtt,
                });
            }
            if let Some(loss) = sample.loss_pct {
                self.ewma_loss = Some(match self.ewma_loss {
                    Some(prev) => loss * alpha + prev * (1.0 - alpha),
                    None => loss,
                });
            }
            if let Some(jitter) = sample.jitter_ms {
                self.ewma_jitter = Some(match self.ewma_jitter {
                    Some(prev) => jitter * alpha + prev * (1.0 - alpha),
                    None => jitter,
                });
            }
        } else {
            self.ewma_loss = Some(match self.ewma_loss {
                Some(prev) => 100.0 * alpha + prev * (1.0 - alpha),
                None => 100.0,
            });
        }

        self.health_samples.push_back(sample);
        while self.health_samples.len() > history_size {
            self.health_samples.pop_front();
        }
    }

    fn add_https_sample(&mut self, sample: HttpsSample, history_size: usize) {
        self.https_samples.push_back(sample);
        while self.https_samples.len() > history_size {
            self.https_samples.pop_front();
        }
    }

    fn availability(&self, window_secs: u64) -> f64 {
        let cutoff = Instant::now() - Duration::from_secs(window_secs);
        let recent: Vec<_> = self
            .health_samples
            .iter()
            .filter(|s| s.timestamp >= cutoff)
            .collect();
        if recent.is_empty() {
            return 0.0;
        }
        let successes = recent.iter().filter(|s| s.success).count();
        successes as f64 / recent.len() as f64
    }

    fn update_state(&mut self, total_targets: usize, failed_targets: usize, sc: &ScoringConfig) {
        self.prev_state = self.state;
        self.probed_at = Some(Instant::now());
        self.reachable = Some(failed_targets < total_targets);
        self.consecutive_failures = if failed_targets >= total_targets {
            self.consecutive_failures.saturating_add(1)
        } else {
            0
        };
        if total_targets > 0 && failed_targets >= total_targets {
            self.state = VpnState::Unhealthy;
            return;
        }
        if let Some(score) = self.ewma_score {
            self.state = if score >= sc.healthy_threshold {
                VpnState::Healthy
            } else if score >= sc.degraded_threshold {
                VpnState::Degraded
            } else {
                VpnState::Unhealthy
            };
        } else {
            self.state = determine_state(total_targets, failed_targets);
        }
    }

    fn state_changed(&self) -> bool {
        self.state != self.prev_state
    }

    fn compute_final_score(&self, sc: &ScoringConfig) -> Option<f64> {
        if self.reachable == Some(false) {
            return Some(0.0);
        }
        let fast = self.ewma_score?;
        let avail = self.availability(1800);
        Some(
            (fast * sc.fast_weight + (avail * 100.0) * sc.historical_weight)
                / (sc.fast_weight + sc.historical_weight),
        )
    }

    fn compute_score(&self, sc: &ScoringConfig) -> Option<f64> {
        if self.health_samples.is_empty() {
            return None;
        }
        let avail_5m = self.availability(300);
        let availability_score = avail_5m * 100.0;

        let latency_score = self
            .ewma_rtt
            .map(|rtt| (100.0 * (1.0 - rtt / sc.latency_max_ms)).clamp(0.0, 100.0))
            .unwrap_or(0.0);

        let loss_score = self
            .ewma_loss
            .map(|loss| (100.0 - loss).clamp(0.0, 100.0))
            .unwrap_or(0.0);

        let jitter_score = self
            .ewma_jitter
            .map(|jitter| (100.0 * (1.0 - jitter / sc.jitter_max_ms)).clamp(0.0, 100.0))
            .unwrap_or(0.0);

        let http = https_ratio(self);
        let http_weight = if http.is_some() { sc.http_weight } else { 0.0 };
        let weight = sc.availability_weight
            + sc.latency_weight
            + sc.loss_weight
            + sc.jitter_weight
            + http_weight;
        if weight == 0.0 {
            return None;
        }
        Some(
            ((availability_score * sc.availability_weight
                + latency_score * sc.latency_weight
                + loss_score * sc.loss_weight
                + jitter_score * sc.jitter_weight
                + http.unwrap_or(0.0) * 100.0 * http_weight)
                / weight)
                .clamp(0.0, 100.0),
        )
    }
}

fn parse_ping_output(stdout: &str) -> IcmpResult {
    let mut rtts: Vec<f64> = Vec::new();
    for part in stdout.split_whitespace() {
        if let Some(value) = part
            .strip_prefix("time=")
            .or_else(|| part.strip_prefix("time<"))
        {
            if let Ok(ms) = value.trim_end_matches("ms").parse::<f64>() {
                if ms.is_finite() && ms >= 0.0 {
                    rtts.push(ms);
                }
            }
        }
    }

    let mut loss_pct = if rtts.is_empty() { 100.0 } else { 0.0 };
    for line in stdout.lines() {
        if let Some((before, _)) = line.split_once("% packet loss") {
            if let Some(pct) = before
                .split_whitespace()
                .last()
                .and_then(|v| v.parse::<f64>().ok())
            {
                if (0.0..=100.0).contains(&pct) {
                    loss_pct = pct;
                }
            }
        }
    }

    let mut jitter_ms = 0.0;
    for line in stdout.lines() {
        if line.contains("mdev") || line.contains("round-trip") {
            if let Some(eq_pos) = line.find("= ") {
                let rest = &line[eq_pos + 2..];
                if let Some(ms_pos) = rest.find(" ms") {
                    let parts: Vec<&str> = rest[..ms_pos].split('/').collect();
                    if parts.len() >= 4 {
                        if let Ok(j) = parts[3].parse::<f64>() {
                            jitter_ms = j;
                        }
                    }
                }
            }
        }
    }

    let success = !rtts.is_empty() && loss_pct < 100.0;
    IcmpResult {
        success,
        rtts_ms: rtts,
        loss_pct,
        jitter_ms,
    }
}

async fn icmp_probe(
    interface: &str,
    target: &str,
    count: u8,
    timeout_secs: u64,
) -> Result<IcmpResult> {
    let count_str = count.to_string();
    let timeout_str = timeout_secs.to_string();
    // Учитываем время отправки пакетов с интервалом 200 мс и завершение ping.
    let deadline = Duration::from_secs(timeout_secs.saturating_add(1)).saturating_add(
        Duration::from_millis(u64::from(count.saturating_sub(1)) * 200),
    );
    let output = command_output_with_timeout(
        Command::new("ping").args([
            "-I",
            interface,
            "-c",
            &count_str,
            "-i",
            "0.2",
            "-W",
            &timeout_str,
            target,
        ]),
        None,
        deadline,
    )
    .await
    .with_context(|| format!("ping -I {interface} -c {count_str} {target}"))?;
    // В iputils статус 1 означает отсутствие ответов. Ошибка самой утилиты
    // должна оставаться видимой даже при пустом stdout.
    anyhow::ensure!(
        output.status.success() || output.status.code() == Some(1),
        "ping: {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(parse_ping_output(&String::from_utf8_lossy(&output.stdout)))
}

pub(crate) async fn https_probe(
    interface: &str,
    url: &str,
    timeout_secs: u64,
) -> Result<HttpsResult> {
    let timeout_str = timeout_secs.to_string();
    let output = command_output_with_timeout(
        Command::new("curl").args([
            "--disable",
            "--globoff",
            "--ipv4",
            "--noproxy",
            "*",
            "--interface",
            &format!("if!{interface}"),
            "--head",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            &timeout_str,
            url,
        ]),
        None,
        Duration::from_secs(timeout_secs.saturating_add(1)),
    )
    .await
    .with_context(|| format!("curl https probe via {interface}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let status_code = stdout.trim().parse::<u16>().ok();
    // 4xx подтверждает, что DNS, TLS и маршрут до сервиса работают. Такие ответы
    // типичны для URL, требующих браузерной сессии (например, ChatGPT), и не
    // означают недоступность VPN.
    let success =
        output.status.success() && status_code.is_some_and(|code| (200..500).contains(&code));
    let error = (!success).then(|| {
        if output.status.success() {
            status_code.map_or_else(
                || "некорректный HTTP-код".into(),
                |code| format!("HTTP {code}"),
            )
        } else {
            curl_failure(output.status)
        }
    });
    Ok(HttpsResult { success, error })
}

// stderr curl может содержать URL с паролем, токеном или подписанным путём.
fn curl_failure(status: std::process::ExitStatus) -> String {
    let reason = match status.code() {
        Some(6) => "ошибка DNS",
        Some(7) => "не удалось установить соединение",
        Some(22) => "ошибка HTTP",
        Some(28) => "таймаут",
        Some(35 | 60) => "ошибка TLS",
        Some(45) => "ошибка привязки интерфейса",
        _ => "ошибка запроса",
    };
    format!("curl завершился с {status}, {reason}")
}

pub(crate) async fn quality_probe(
    interface: &str,
    url: &str,
    timeout_secs: u64,
) -> Result<QualityResult> {
    let timeout_str = timeout_secs.to_string();
    let output = command_output_with_timeout(
        Command::new("curl").args([
            "--disable",
            "--globoff",
            "--ipv4",
            "--noproxy",
            "*",
            "--interface",
            &format!("if!{interface}"),
            "--fail",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}\n%{size_download}\n%{speed_download}\n%{content_type}\n%{remote_ip}\n%{time_namelookup}\n%{time_connect}\n%{time_appconnect}\n%{time_starttransfer}\n%{time_total}",
            "--max-time",
            &timeout_str,
            url,
        ]),
        None,
        Duration::from_secs(timeout_secs.saturating_add(1)),
    )
    .await
    .with_context(|| format!("quality probe via {interface}"))?;
    let summary = String::from_utf8_lossy(&output.stdout);
    let fields: Vec<_> = summary.lines().collect();
    let field = |index| fields.get(index).copied().unwrap_or("");
    info!(interface, host = probe_host(url), measurement = "single_connection_download",
        http_code = field(0), bytes = field(1), bytes_per_sec = field(2),
        content_type = field(3), remote_ip = field(4), dns_secs = field(5),
        connect_secs = field(6), tls_secs = field(7), first_byte_secs = field(8),
        total_secs = field(9), exit_status = %output.status,
        "download probe diagnostics");
    anyhow::ensure!(output.status.success(), curl_failure(output.status));
    parse_quality_output(&summary)
}

fn parse_quality_output(output: &str) -> Result<QualityResult> {
    let mut fields = output.lines();
    let code: u16 = fields.next().context("missing HTTP status")?.parse()?;
    let bytes: u64 = fields.next().context("missing download size")?.parse()?;
    let speed: f64 = fields.next().context("missing download speed")?.parse()?;
    let content_type = fields.next().unwrap_or("").to_ascii_lowercase();
    anyhow::ensure!(code == 200, "download probe: expected HTTP 200, got {code}");
    anyhow::ensure!(
        bytes >= 100_000,
        "download probe: response too small ({bytes} bytes)"
    );
    anyhow::ensure!(
        !content_type.starts_with("text/")
            && !content_type.contains("json")
            && !content_type.contains("xml"),
        "download probe: unexpected content type {content_type}"
    );
    anyhow::ensure!(
        speed.is_finite() && speed > 0.0,
        "некорректная скорость загрузки"
    );
    Ok(QualityResult {
        success: true,
        mbps: speed * 8.0 / 1_000_000.0,
    })
}

pub(crate) struct Selector {
    config: SelectorConfig,
    active: Option<usize>,
    active_since: Option<Instant>,
    last_switch: Option<Instant>,
    candidate: Option<usize>,
    candidate_wins: u32,
}

impl Selector {
    pub(crate) fn new(config: SelectorConfig) -> Self {
        Self {
            config,
            active: None,
            active_since: None,
            last_switch: None,
            candidate: None,
            candidate_wins: 0,
        }
    }

    pub(crate) fn clear_active(&mut self) {
        self.active = None;
        self.active_since = None;
        self.reset_candidate();
    }

    fn reset_candidate(&mut self) {
        self.candidate = None;
        self.candidate_wins = 0;
    }

    pub(crate) fn set_active(&mut self, idx: usize) {
        if self.active != Some(idx) {
            if self.active.is_some() {
                self.last_switch = Some(Instant::now());
            }
            self.active = Some(idx);
            self.active_since = Some(Instant::now());
        }
        self.reset_candidate();
    }

    pub(crate) fn evaluate(
        &mut self,
        scores: &[(usize, &str, f64, VpnState)],
    ) -> Option<SwitchDecision> {
        if !self.config.enabled {
            debug!(
                event = "selector_blocked",
                reason = "disabled",
                "selector: переключение пропущено"
            );
            return None;
        }
        if scores.is_empty() {
            self.reset_candidate();
            debug!(
                event = "selector_blocked",
                reason = "no_measurements",
                "selector: переключение пропущено"
            );
            return None;
        }

        if self.active.is_none() {
            if let Some(&(best_i, best_name, best_score, _)) = scores
                .iter()
                .filter(|(_, _, _, s)| *s != VpnState::Unhealthy)
                .max_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
            {
                self.active = Some(best_i);
                self.active_since = Some(Instant::now());
                info!(
                    selected = best_name,
                    score = format!("{:.1}", best_score),
                    "selector: начальный выбор"
                );
            }
            return None;
        }

        let active_idx = self.active?;
        let Some(&(_, active_name, active_score, state)) =
            scores.iter().find(|(i, _, _, _)| *i == active_idx)
        else {
            self.reset_candidate();
            return None;
        };

        if state == VpnState::Unhealthy {
            self.reset_candidate();
            if let Some(&(best_i, best_name, best_score, _)) = scores
                .iter()
                .filter(|(i, _, _, s)| *i != active_idx && *s != VpnState::Unhealthy)
                .max_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
            {
                let decision = SwitchDecision {
                    from: active_idx,
                    to: best_i,
                    from_name: active_name.to_string(),
                    to_name: best_name.to_string(),
                    from_score: active_score,
                    to_score: best_score,
                    reason: SwitchReason::EmergencyFailover,
                };
                return Some(decision);
            } else {
                info!(
                    event = "selector_blocked",
                    reason = "no_healthy_candidates",
                    current = active_name,
                    "selector: нет здоровых кандидатов для failover"
                );
                return None;
            }
        }

        if let Some(last) = self.last_switch {
            let elapsed = last.elapsed().as_secs();
            if elapsed < self.config.cooldown_secs {
                debug!(
                    event = "selector_blocked",
                    reason = "cooldown",
                    current = active_name,
                    remaining_secs = self.config.cooldown_secs - elapsed,
                    "selector: переключение пропущено"
                );
                return None;
            }
        }
        if let Some(since) = self.active_since {
            let elapsed = since.elapsed().as_secs();
            if elapsed < self.config.minimum_hold_secs {
                debug!(
                    event = "selector_blocked",
                    reason = "minimum_hold",
                    current = active_name,
                    remaining_secs = self.config.minimum_hold_secs - elapsed,
                    "selector: переключение пропущено"
                );
                return None;
            }
        }

        let candidate = scores
            .iter()
            .filter(|(i, _, _, s)| *i != active_idx && *s != VpnState::Unhealthy)
            .max_by(|a, b| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
            .copied();

        let Some((cand_i, cand_name, cand_score, _)) = candidate else {
            debug!(
                event = "selector_blocked",
                reason = "no_healthy_candidates",
                current = active_name,
                "selector: переключение пропущено"
            );
            self.reset_candidate();
            return None;
        };

        let required = active_score + active_score * self.config.minimum_advantage;
        if cand_score <= active_score || cand_score < required {
            debug!(
                event = "selector_blocked",
                reason = "insufficient_advantage",
                current = active_name,
                current_score = active_score,
                candidate = cand_name,
                candidate_score = cand_score,
                required_score = required,
                minimum_advantage = self.config.minimum_advantage,
                "selector: переключение пропущено"
            );
            self.reset_candidate();
            return None;
        }

        if self.candidate == Some(cand_i) {
            self.candidate_wins = self.candidate_wins.saturating_add(1);
        } else {
            self.candidate = Some(cand_i);
            self.candidate_wins = 1;
        }

        if self.candidate_wins >= self.config.consecutive_wins {
            let advantage_pct = if active_score > 0.0 {
                (cand_score / active_score - 1.0) * 100.0
            } else {
                100.0
            };
            let decision = SwitchDecision {
                from: active_idx,
                to: cand_i,
                from_name: active_name.to_string(),
                to_name: cand_name.to_string(),
                from_score: active_score,
                to_score: cand_score,
                reason: SwitchReason::QualityAdvantage {
                    consecutive_wins: self.candidate_wins,
                    advantage_pct,
                },
            };
            // Даже при отказе preflight следующая попытка требует новой серии побед.
            self.reset_candidate();
            Some(decision)
        } else {
            info!(
                event = "selector_waiting",
                current = active_name,
                current_score = format!("{:.1}", active_score),
                candidate = cand_name,
                candidate_score = format!("{:.1}", cand_score),
                wins = self.candidate_wins,
                required_wins = self.config.consecutive_wins,
                "selector: кандидат побеждает (ожидание consecutive wins)"
            );
            None
        }
    }
}

pub(crate) struct Monitor {
    config: MonitoringConfig,
    scoring_config: ScoringConfig,
    metrics: Vec<VpnMetrics>,
    selector: Selector,
    backups_unreachable: bool,
}

impl Monitor {
    pub(crate) fn new(config: &Config) -> Self {
        let metrics = config
            .upstream
            .iter()
            .filter(|u| u.enabled)
            .map(|u| VpnMetrics::new(&u.interface, &u.name, config.monitoring.history_size))
            .collect();
        Self {
            config: MonitoringConfig {
                quality_enabled: config.monitoring.quality_enabled && !config.speed_test.enabled,
                ..config.monitoring.clone()
            },
            scoring_config: config.monitoring.scoring.clone(),
            metrics,
            selector: Selector::new(config.monitoring.selector.clone()),
            backups_unreachable: false,
        }
    }

    pub(crate) fn set_selector_active(&mut self, idx: usize) {
        self.selector.set_active(idx);
    }
    pub(crate) fn clear_selector_active(&mut self) {
        self.selector.clear_active();
    }
    pub(crate) fn record_speed(&mut self, index: usize, speed: Option<f64>) {
        self.metrics[index].quality_mbps = speed;
    }
    pub(crate) fn prometheus_port(&self) -> u16 {
        self.config.prometheus_port
    }
    pub(crate) fn prometheus_enabled(&self) -> bool {
        self.config.prometheus_enabled
    }
    pub(crate) fn health_interval_secs(&self) -> u64 {
        self.config.health_interval
    }
    pub(crate) fn has_health_results(&self) -> bool {
        self.metrics.iter().all(|m| m.probed_at.is_some())
    }

    pub(crate) fn is_unhealthy(&self, index: usize) -> bool {
        self.metrics
            .get(index)
            .is_some_and(|metric| metric.state == VpnState::Unhealthy)
    }

    pub(crate) fn snapshot(&self, active_idx: Option<usize>) -> Vec<VpnSnapshot> {
        self.metrics
            .iter()
            .enumerate()
            .map(|(i, m)| VpnSnapshot {
                name: m.name.clone(),
                reachable: m.reachable,
                probed_at: m.probed_at,
                score: if self.config.selector.enabled {
                    m.compute_final_score(&self.scoring_config)
                } else {
                    None
                },
                ewma_rtt: m.ewma_rtt.filter(|_| m.reachable == Some(true)),
                ewma_loss: m.ewma_loss,
                ewma_jitter: m.ewma_jitter.filter(|_| m.reachable == Some(true)),
                https_success_ratio: https_ratio(m),
                quality_mbps: m.quality_mbps,
                selected: Some(i) == active_idx,
            })
            .collect()
    }

    pub(crate) fn https_enabled(&self) -> bool {
        self.config.https_enabled
    }

    pub(crate) fn https_interval_secs(&self) -> u64 {
        self.config.https_interval
    }

    pub(crate) fn start_health_probes(
        &self,
        active_idx: Option<usize>,
    ) -> JoinHandle<Vec<HealthProbeOutcome>> {
        let mut interfaces: Vec<_> = self
            .metrics
            .iter()
            .map(|m| m.interface.clone())
            .enumerate()
            .collect();
        // Результаты поступят вместе. Проверяем активный канал последним,
        // чтобы его оценка не устаревала за время ожидания резервов.
        interfaces.sort_by_key(|(index, _)| Some(*index) == active_idx);
        let targets = self.config.health_targets.clone();
        let count = self.config.health_probe_count;
        let timeout = self.config.health_timeout;
        tokio::spawn(async move {
            let mut outcomes = Vec::new();
            for (vpn_index, interface) in interfaces {
                let mut results = Vec::new();
                for target in &targets {
                    let result = icmp_probe(&interface, target, count, timeout).await;
                    results.push((Instant::now(), result));
                }
                outcomes.push(HealthProbeOutcome { vpn_index, results });
            }
            outcomes
        })
    }

    pub(crate) fn apply_health_probes(
        &mut self,
        outcomes: Vec<HealthProbeOutcome>,
        active_idx: Option<usize>,
    ) -> Option<SwitchDecision> {
        let targets = self.config.health_targets.clone();
        let alpha = self.config.ewma_alpha;
        let history_size = self.config.history_size;
        let sc = self.scoring_config.clone();

        for outcome in outcomes {
            let index = outcome.vpn_index;
            let vpn = &mut self.metrics[index];
            let completed_at = outcome.results.last().map(|(at, _)| *at);
            let mut failed_targets = 0;
            for (target, (timestamp, result)) in targets.iter().zip(outcome.results) {
                match result {
                    Ok(result) => {
                        let sample = HealthSample {
                            timestamp,
                            success: result.success,
                            rtt_ms: result.mean_rtt(),
                            loss_pct: Some(result.loss_pct),
                            jitter_ms: Some(result.jitter_ms),
                        };
                        if !result.success || result.loss_pct > 5.0 {
                            debug!(vpn = %vpn.name, interface = %vpn.interface, target = target,
                                  success = result.success, loss_pct = format!("{:.1}", result.loss_pct),
                                  rtt_ms = ?result.mean_rtt(), jitter_ms = result.jitter_ms,
                                  "health probe anomaly");
                        }
                        vpn.add_health_sample(sample, alpha, history_size);
                        if !result.success {
                            failed_targets += 1;
                        }
                    }
                    Err(e) => {
                        debug!(vpn = %vpn.name, interface = %vpn.interface, target = target, error = %format!("{e:#}"), "health probe error");
                        failed_targets += 1;
                        vpn.add_health_sample(
                            HealthSample {
                                timestamp,
                                success: false,
                                rtt_ms: None,
                                loss_pct: Some(100.0),
                                jitter_ms: None,
                            },
                            alpha,
                            history_size,
                        );
                    }
                }
            }

            let score = vpn.compute_score(&sc);
            if let Some(s) = score {
                vpn.ewma_score = Some(match vpn.ewma_score {
                    Some(prev) => s * alpha + prev * (1.0 - alpha),
                    None => s,
                });
            }
            vpn.update_state(targets.len(), failed_targets, &sc);
            vpn.probed_at = completed_at;

            debug!(event = "upstream_score", vpn = %vpn.name, interface = %vpn.interface,
                   selected = active_idx == Some(index), state = %vpn.state,
                   reachable = ?vpn.reachable, failed_targets, total_targets = targets.len(),
                   raw_score = ?score, ewma_score = ?vpn.ewma_score,
                   final_score = ?vpn.compute_final_score(&sc),
                   availability_5m = vpn.availability(300), availability_30m = vpn.availability(1800),
                   ewma_rtt_ms = ?vpn.ewma_rtt, ewma_loss_pct = ?vpn.ewma_loss,
                   ewma_jitter_ms = ?vpn.ewma_jitter, https_success_ratio = ?https_ratio(vpn),
                   download_mbps = ?vpn.quality_mbps,
                   health_probe_age_secs = ?completed_at.map(|at| at.elapsed().as_secs_f64()),
                   https_probe_age_secs = ?vpn.https_samples.back().map(|s| s.timestamp.elapsed().as_secs_f64()),
                   "метрики и компоненты score upstream");

            if vpn.state_changed() {
                if vpn.state == VpnState::Unhealthy {
                    warn!(event = "upstream_unhealthy", vpn = %vpn.name, reachable = vpn.reachable,
                          failed_targets, total_targets = targets.len(), "VPN-пробы: upstream недоступен или качество ниже порога");
                } else {
                    info!(event = "upstream_state_changed", vpn = %vpn.name,
                          old_state = %vpn.prev_state, new_state = %vpn.state, "состояние upstream изменилось");
                }
            }
        }
        self.report_backup_reachability(active_idx);

        let scores: Vec<(usize, &str, f64, VpnState)> = self
            .metrics
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let score = m
                    .compute_final_score(&self.scoring_config)
                    .unwrap_or(m.ewma_score.unwrap_or(0.0));
                (i, m.name.as_str(), score, m.state)
            })
            .collect();
        let summary = scores
            .iter()
            .map(|(_, name, score, state)| format!("{name}={score:.1}({state})"))
            .collect::<Vec<_>>()
            .join(", ");
        debug!(scores = %summary, "score upstream-ов за цикл мониторинга");
        // Пока нет подтверждённого VPN, выходом управляет только восстановление.
        active_idx?;
        tracing::info_span!("selector", source = "health_score")
            .in_scope(|| self.selector.evaluate(&scores))
    }

    fn report_backup_reachability(&mut self, active_idx: Option<usize>) {
        let Some(active) = active_idx.filter(|_| self.metrics.len() > 1) else {
            return;
        };
        let mut backups = self
            .metrics
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != active);
        if self.backups_unreachable {
            if backups.any(|(_, vpn)| vpn.reachable == Some(true)) {
                self.backups_unreachable = false;
                info!(event = "vpn_backup_reachable", active = %self.metrics[active].name,
                      "хотя бы один резервный upstream снова отвечает на ICMP");
            }
        } else if self.metrics[active].reachable == Some(true)
            && backups.all(|(_, vpn)| vpn.consecutive_failures >= 2)
        {
            self.backups_unreachable = true;
            warn!(event = "vpn_backups_unreachable", active = %self.metrics[active].name,
                  backups = self.metrics.len() - 1,
                  "ни один резервный upstream не отвечает на ICMP два цикла подряд");
        }
    }

    pub(crate) fn start_https_probes(&self, ready: &[bool]) -> JoinHandle<Vec<HttpsProbeOutcome>> {
        const MAX_PARALLEL: usize = 16;
        let targets = self.config.https_targets.clone();
        let timeout = self.config.https_timeout;
        let requests = self
            .metrics
            .iter()
            .enumerate()
            .filter(|(index, _)| ready[*index])
            .flat_map(|(vpn_index, vpn)| {
                targets
                    .iter()
                    .cloned()
                    .map(move |target| (vpn_index, vpn.interface.clone(), target))
            })
            .collect::<Vec<_>>();

        tokio::spawn(async move {
            let mut probes = JoinSet::new();
            let mut results = Vec::with_capacity(requests.len());
            let mut requests = requests.into_iter();
            loop {
                for (vpn_index, interface, target) in
                    requests.by_ref().take(MAX_PARALLEL - probes.len())
                {
                    probes.spawn(async move {
                        let result = https_probe(&interface, &target, timeout).await;
                        HttpsProbeOutcome {
                            vpn_index,
                            target,
                            timestamp: Instant::now(),
                            result,
                        }
                    });
                }
                match probes.join_next().await {
                    Some(Ok(outcome)) => results.push(outcome),
                    Some(Err(error)) => warn!(%error, "задача HTTPS-пробы завершилась с ошибкой"),
                    None => break,
                }
            }
            results
        })
    }

    pub(crate) fn apply_https_probes(&mut self, outcomes: Vec<HttpsProbeOutcome>) {
        let history_size = self.config.history_size;
        let mut failed = vec![0; self.metrics.len()];
        let mut completed = vec![0; self.metrics.len()];
        for outcome in outcomes {
            let vpn = &mut self.metrics[outcome.vpn_index];
            completed[outcome.vpn_index] += 1;
            match outcome.result {
                Ok(result) => {
                    if !result.success {
                        failed[outcome.vpn_index] += 1;
                        debug!(vpn = %vpn.name, interface = %vpn.interface, host = probe_host(&outcome.target), error = ?result.error, "https probe failed");
                    }
                    vpn.add_https_sample(
                        HttpsSample {
                            timestamp: outcome.timestamp,
                            success: result.success,
                        },
                        history_size,
                    );
                }
                Err(e) => {
                    failed[outcome.vpn_index] += 1;
                    debug!(vpn = %vpn.name, interface = %vpn.interface, host = probe_host(&outcome.target), error = %format!("{e:#}"), "https probe error");
                    vpn.add_https_sample(
                        HttpsSample {
                            timestamp: outcome.timestamp,
                            success: false,
                        },
                        history_size,
                    );
                }
            }
        }
        for ((vpn, failed), completed) in self.metrics.iter_mut().zip(failed).zip(completed) {
            // Пропуск проб на ещё не поднятом интерфейсе не означает восстановление.
            if completed != self.config.https_targets.len() {
                continue;
            }
            if vpn.last_https_failed != Some(failed) {
                if failed > 0 {
                    warn!(event = "https_probe_failed", vpn = %vpn.name, failed_targets = failed, total_targets = completed, "есть неуспешные HTTPS-пробы");
                } else if vpn.last_https_failed.is_some() {
                    info!(event = "https_probe_restored", vpn = %vpn.name, "HTTPS-доступ через upstream восстановлен");
                }
            }
            vpn.last_https_failed = Some(failed);
        }
    }
}

fn https_ratio(m: &VpnMetrics) -> Option<f64> {
    let cutoff = Instant::now() - Duration::from_secs(300);
    let recent: Vec<_> = m
        .https_samples
        .iter()
        .filter(|s| s.timestamp >= cutoff)
        .collect();
    if recent.is_empty() {
        return None;
    }
    Some(recent.iter().filter(|s| s.success).count() as f64 / recent.len() as f64)
}

pub async fn serve_prometheus(shared: SharedMetrics, port: u16) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let listener = match TcpListener::bind(format!("0.0.0.0:{port}")).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, port, "не удалось запустить Prometheus server");
            return;
        }
    };
    tracing::info!(port, "Prometheus metrics server запущен");
    let mut connections = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => continue,
            result = listener.accept(), if connections.len() < 32 => result,
        };
        let (mut socket, _) = match accepted {
            Ok(c) => c,
            Err(error) => {
                warn!(%error, "ошибка приёма соединения Prometheus");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        let shared = shared.clone();
        connections.spawn(async move {
            let mut buf = [0u8; 1024];
            if !matches!(tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf)).await, Ok(Ok(n)) if n > 0)
            {
                return;
            }
            let body = format_prometheus(&shared);
            let _ = tokio::time::timeout(Duration::from_secs(5), socket.write_all(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(), body
            ).as_bytes())).await;
        });
    }
}

fn format_prometheus(shared: &SharedMetrics) -> String {
    let snapshots = shared.lock().unwrap();
    let mut out = format!("# HELP vpn_direct_fallback Client routing uses the main interface without VPN\n# TYPE vpn_direct_fallback gauge\nvpn_direct_fallback {}\n\n", u8::from(snapshots.direct_fallback));
    for (name, help, mtype, fmt) in METRIC_DEFS {
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {mtype}\n"));
        for s in &snapshots.vpns {
            if let Some(val) = fmt(s) {
                out.push_str(&format!(
                    "{name}{{vpn=\"{}\"}} {val}\n",
                    s.name
                        .replace('\\', "\\\\")
                        .replace('"', "\\\"")
                        .replace('\n', "\\n")
                ));
            }
        }
        out.push('\n');
    }
    out
}

type MetricFmt = fn(&VpnSnapshot) -> Option<String>;

const METRIC_DEFS: &[(&str, &str, &str, MetricFmt)] = &[
    (
        "vpn_up",
        "At least one ICMP target replied in the latest probe cycle",
        "gauge",
        |s| s.reachable.map(|up| u8::from(up).to_string()),
    ),
    (
        "vpn_probe_age_seconds",
        "Age of the last completed ICMP probe cycle",
        "gauge",
        |s| {
            s.probed_at
                .map(|t| format!("{:.1}", t.elapsed().as_secs_f64()))
        },
    ),
    (
        "vpn_score",
        "Selector score combining current and historical quality (0-100)",
        "gauge",
        |s| s.score.map(|v| format!("{:.1}", v)),
    ),
    ("vpn_latency_ms", "EWMA latency in ms", "gauge", |s| {
        s.ewma_rtt.map(|v| format!("{:.1}", v))
    }),
    (
        "vpn_rtt_stddev_ms",
        "EWMA of within-probe RTT standard deviation in ms",
        "gauge",
        |s| s.ewma_jitter.map(|v| format!("{:.2}", v)),
    ),
    (
        "vpn_packet_loss_ratio",
        "EWMA packet loss ratio (0-1)",
        "gauge",
        |s| s.ewma_loss.map(|v| format!("{:.4}", v / 100.0)),
    ),
    (
        "vpn_http_success_ratio",
        "HTTPS success ratio last 5 min (0-1)",
        "gauge",
        |s| s.https_success_ratio.map(|v| format!("{:.3}", v)),
    ),
    (
        "vpn_download_mbps",
        "Last successful configured download probe throughput in Mbps",
        "gauge",
        |s| s.quality_mbps.map(|v| format!("{:.2}", v)),
    ),
    (
        "vpn_selected",
        "Currently selected VPN (1) or not (0)",
        "gauge",
        |s| Some(if s.selected { "1".into() } else { "0".into() }),
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_response_must_be_a_real_payload() {
        let valid = "200\n1000000\n1250000\napplication/octet-stream";
        assert_eq!(parse_quality_output(valid).unwrap().mbps, 10.0);
        for invalid in [
            "302\n1000000\n1250000\napplication/octet-stream",
            "204\n0\n0\n",
            "200\n0\n100\n",
            "200\n99999\n100\n",
            "200\n1000000\nNaN\n",
            "200\n1000000\n0\n",
            "200\n1000000\n100\ntext/html",
            "200\n1000000\n100\napplication/json",
        ] {
            assert!(parse_quality_output(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn metrics_are_measurements_not_quality_guesses() {
        let parsed = parse_ping_output("time=10 ms time=100 ms time=10 ms");
        assert_eq!(parsed.mean_rtt(), Some(40.0));
        let shared = Arc::new(Mutex::new(MetricsSnapshot {
            vpns: vec![VpnSnapshot {
                name: "test".into(),
                reachable: Some(true),
                score: Some(12.0),
                ewma_loss: Some(25.0),
                probed_at: Some(Instant::now() - Duration::from_secs(30)),
                ..Default::default()
            }],
            direct_fallback: true,
        }));
        let output = format_prometheus(&shared);
        assert!(output.contains("vpn_up{vpn=\"test\"} 1"));
        assert!(output.contains("vpn_packet_loss_ratio{vpn=\"test\"} 0.2500"));
        assert!(output.contains("vpn_probe_age_seconds{vpn=\"test\"} 30."));
        assert!(output.contains("vpn_direct_fallback 1"));
        assert!(!output.contains("vpn_latency_p95"));
        assert!(!output.contains("vpn_consecutive_failures"));
    }

    #[test]
    fn disabled_upstreams_and_duplicate_downloads_are_excluded() {
        let mut config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        config.upstream[1].enabled = false;
        config.monitoring.quality_enabled = true;
        config.speed_test.enabled = true;
        let monitor = Monitor::new(&config);
        assert_eq!(monitor.snapshot(None).len(), 1);
        assert_eq!(monitor.snapshot(None)[0].name, "primary-awg");
        assert!(!monitor.config.quality_enabled); // speed_test already downloads
        assert!(monitor.snapshot(None)[0].score.is_none()); // selector disabled
    }

    #[test]
    fn skipped_https_probes_do_not_restore_access_or_refresh_old_samples() {
        let config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        let mut monitor = Monitor::new(&config);
        monitor.config.https_targets = vec!["https://test.invalid".into()];
        let sample = |timestamp, success| HttpsProbeOutcome {
            vpn_index: 0,
            timestamp,
            target: "https://test.invalid".into(),
            result: Ok(HttpsResult {
                success,
                error: None,
            }),
        };
        let old = Instant::now() - Duration::from_secs(301);
        monitor.apply_https_probes(vec![sample(old, false)]);
        monitor.apply_https_probes(Vec::new());
        assert_eq!(monitor.metrics[0].last_https_failed, Some(1));
        assert_eq!(monitor.metrics[1].last_https_failed, None);
        assert_eq!(https_ratio(&monitor.metrics[0]), None);
        monitor.apply_https_probes(vec![sample(Instant::now(), true)]);
        assert_eq!(monitor.metrics[0].last_https_failed, Some(0));
        assert_eq!(https_ratio(&monitor.metrics[0]), Some(1.0));
    }

    #[test]
    fn failed_cycles_override_historical_score() {
        let mut metrics = VpnMetrics::new("wg1", "test", 10);
        metrics.ewma_score = Some(99.0);
        metrics.update_state(2, 1, &ScoringConfig::default());
        assert_eq!(metrics.reachable, Some(true));
        assert_eq!(metrics.consecutive_failures, 0);
        metrics.update_state(2, 2, &ScoringConfig::default());
        assert_eq!(metrics.consecutive_failures, 1);
        assert_eq!(
            metrics.compute_final_score(&ScoringConfig::default()),
            Some(0.0)
        );
    }

    #[test]
    fn backup_warning_requires_two_failed_cycles_and_rearms_on_reachability() {
        let config: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        let mut monitor = Monitor::new(&config);
        monitor.metrics[0].reachable = Some(true);
        monitor.report_backup_reachability(Some(0));
        assert!(!monitor.backups_unreachable);

        for (failed_targets, expected_warning) in [(2, false), (2, true), (2, true), (1, false)] {
            monitor.metrics[1].update_state(2, failed_targets, &monitor.scoring_config);
            monitor.report_backup_reachability(Some(0));
            assert_eq!(monitor.backups_unreachable, expected_warning);
        }

        monitor.metrics.truncate(1);
        monitor.report_backup_reachability(Some(0));
        assert!(!monitor.backups_unreachable);
    }

    #[test]
    fn state_uses_configured_thresholds() {
        let mut metrics = VpnMetrics::new("wg1", "test", 10);
        metrics.ewma_score = Some(65.0);
        let scoring = ScoringConfig {
            healthy_threshold: 60.0,
            degraded_threshold: 30.0,
            ..Default::default()
        };
        metrics.update_state(2, 0, &scoring);
        assert_eq!(metrics.state, VpnState::Healthy);
        metrics.update_state(2, 2, &scoring);
        assert_eq!(metrics.state, VpnState::Unhealthy);
    }

    #[test]
    fn selector_handles_noncontiguous_indices() {
        let mut selector = Selector::new(SelectorConfig {
            enabled: true,
            ..Default::default()
        });
        selector.set_active(7);
        let decision = selector
            .evaluate(&[
                (7, "a", 0.0, VpnState::Unhealthy),
                (9, "b", 80.0, VpnState::Healthy),
            ])
            .unwrap();
        assert_eq!((decision.from, decision.to), (7, 9));
        assert_eq!(decision.from_name, "a");
    }

    #[test]
    fn ping_parses_submillisecond_replies_and_error_summary() {
        let parsed = parse_ping_output("64 bytes from 1.1.1.1: time<1 ms\n5 packets transmitted, 1 received, +1 errors, 80% packet loss");
        assert!(parsed.success);
        assert_eq!(parsed.loss_pct, 80.0);
    }

    #[test]
    fn prometheus_escapes_labels_and_unknown_is_not_up() {
        let shared = Arc::new(Mutex::new(MetricsSnapshot {
            vpns: vec![VpnSnapshot {
                name: "a\"b\\c\nd".into(),
                ..Default::default()
            }],
            direct_fallback: true,
        }));
        let text = format_prometheus(&shared);
        assert!(
            text.contains("vpn_selected{vpn=\"a\\\"b\\\\c\\nd\"} 0\n"),
            "{text}"
        );
    }

    #[test]
    fn parse_ping_success() {
        let output = "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n\
64 bytes from 1.1.1.1: icmp_seq=1 ttl=58 time=15.2 ms\n\
64 bytes from 1.1.1.1: icmp_seq=2 ttl=58 time=14.8 ms\n\
64 bytes from 1.1.1.1: icmp_seq=3 ttl=58 time=15.5 ms\n\
64 bytes from 1.1.1.1: icmp_seq=4 ttl=58 time=15.1 ms\n\
64 bytes from 1.1.1.1: icmp_seq=5 ttl=58 time=14.9 ms\n\n\
--- 1.1.1.1 ping statistics ---\n\
5 packets transmitted, 5 received, 0% packet loss\n\
rtt min/avg/max/mdev = 14.8/15.1/15.5/0.243 ms\n";
        let r = parse_ping_output(output);
        assert!(r.success);
        assert_eq!(r.rtts_ms.len(), 5);
        assert!((r.loss_pct - 0.0).abs() < 0.01);
        assert!((r.jitter_ms - 0.243).abs() < 0.001);
    }

    #[test]
    fn parse_ping_all_failed() {
        let output = "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n\n\
--- 1.1.1.1 ping statistics ---\n\
5 packets transmitted, 0 received, 100% packet loss\n";
        let r = parse_ping_output(output);
        assert!(!r.success);
        assert!(r.rtts_ms.is_empty());
        assert!((r.loss_pct - 100.0).abs() < 0.01);
    }

    #[test]
    fn parse_ping_partial_loss() {
        let output = "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n\
64 bytes from 1.1.1.1: icmp_seq=1 ttl=58 time=15.2 ms\n\
64 bytes from 1.1.1.1: icmp_seq=3 ttl=58 time=15.5 ms\n\n\
--- 1.1.1.1 ping statistics ---\n\
5 packets transmitted, 2 received, 60% packet loss\n\
rtt min/avg/max/mdev = 15.2/15.35/15.5/0.150 ms\n";
        let r = parse_ping_output(output);
        assert!(r.success);
        assert_eq!(r.rtts_ms.len(), 2);
        assert!((r.loss_pct - 60.0).abs() < 0.01);
    }

    #[test]
    fn state_determination() {
        assert_eq!(determine_state(3, 0), VpnState::Healthy);
        assert_eq!(determine_state(3, 1), VpnState::Healthy);
        assert_eq!(determine_state(3, 2), VpnState::Degraded);
        assert_eq!(determine_state(3, 3), VpnState::Unhealthy);
        assert_eq!(determine_state(0, 0), VpnState::Unknown);
    }

    #[test]
    fn ewma_smoothing() {
        let mut m = VpnMetrics::new("wg0", "test", 100);
        let alpha = 0.2;
        m.add_health_sample(
            HealthSample {
                timestamp: Instant::now(),
                success: true,
                rtt_ms: Some(10.0),
                loss_pct: Some(0.0),
                jitter_ms: Some(1.0),
            },
            alpha,
            100,
        );
        assert!((m.ewma_rtt.unwrap() - 10.0).abs() < 0.01);
        m.add_health_sample(
            HealthSample {
                timestamp: Instant::now(),
                success: true,
                rtt_ms: Some(20.0),
                loss_pct: Some(0.0),
                jitter_ms: Some(2.0),
            },
            alpha,
            100,
        );
        assert!((m.ewma_rtt.unwrap() - 12.0).abs() < 0.01);
    }

    #[test]
    fn score_healthy_vpn() {
        let mut m = VpnMetrics::new("wg0", "test", 100);
        for _ in 0..10 {
            m.add_health_sample(
                HealthSample {
                    timestamp: Instant::now(),
                    success: true,
                    rtt_ms: Some(15.0),
                    loss_pct: Some(0.0),
                    jitter_ms: Some(1.0),
                },
                0.2,
                100,
            );
        }
        let sc = ScoringConfig::default();
        let score = m.compute_score(&sc).unwrap();
        assert!(score > 95.0, "expected score > 95, got {score}");
    }

    #[test]
    fn score_degraded_vpn() {
        let mut m = VpnMetrics::new("wg1", "test", 100);
        for _ in 0..10 {
            m.add_health_sample(
                HealthSample {
                    timestamp: Instant::now(),
                    success: true,
                    rtt_ms: Some(300.0),
                    loss_pct: Some(20.0),
                    jitter_ms: Some(10.0),
                },
                0.2,
                100,
            );
        }
        let sc = ScoringConfig::default();
        let score = m.compute_score(&sc).unwrap();
        assert!(score < 80.0, "got {score}");
        assert!(score > 60.0, "got {score}");
    }

    #[test]
    fn score_unhealthy_vpn() {
        let mut m = VpnMetrics::new("wg2", "test", 100);
        for _ in 0..10 {
            m.add_health_sample(
                HealthSample {
                    timestamp: Instant::now(),
                    success: false,
                    rtt_ms: None,
                    loss_pct: Some(100.0),
                    jitter_ms: None,
                },
                0.2,
                100,
            );
        }
        let sc = ScoringConfig::default();
        let score = m.compute_score(&sc).unwrap();
        assert!(score < 20.0, "got {score}");
    }

    #[test]
    fn selector_requires_fresh_wins_after_a_rejected_decision_or_interruption() {
        let mut selector = Selector::new(SelectorConfig {
            enabled: true,
            minimum_advantage: 0.0,
            consecutive_wins: 2,
            minimum_hold_secs: 0,
            cooldown_secs: 0,
        });
        selector.set_active(0);
        let wins = [
            (0, "a", 70.0, VpnState::Healthy),
            (1, "b", 90.0, VpnState::Healthy),
        ];
        let tied = [wins[0], (1, "b", 70.0, VpnState::Healthy)];
        let down = [
            (0, "a", 0.0, VpnState::Unhealthy),
            (1, "b", 0.0, VpnState::Unhealthy),
        ];
        for interrupted in [&tied[..], &down, &[], &wins[1..]] {
            assert!(selector.evaluate(&wins).is_none());
            assert!(selector.evaluate(interrupted).is_none());
        }
        assert!(selector.evaluate(&wins).is_none());
        assert_eq!(selector.evaluate(&wins).unwrap().to, 1);
        assert!(selector.evaluate(&wins).is_none());
        assert_eq!(selector.evaluate(&wins).unwrap().to, 1);
    }

    #[test]
    fn history_limit_does_not_preallocate_unbounded_memory() {
        let vpn = VpnMetrics::new("wg1", "test", usize::MAX);
        assert!(vpn.health_samples.capacity() <= 1024);
        assert!(vpn.https_samples.capacity() <= 1024);
    }

    #[test]
    fn selector_initial_pick() {
        let mut sel = Selector::new(SelectorConfig {
            enabled: true,
            minimum_advantage: 0.10,
            consecutive_wins: 3,
            minimum_hold_secs: 0,
            cooldown_secs: 0,
        });
        let scores = vec![
            (0usize, "wg0", 70.0, VpnState::Healthy),
            (1usize, "wg1", 90.0, VpnState::Healthy),
        ];
        assert!(sel.evaluate(&scores).is_none());
        assert_eq!(sel.active, Some(1));
    }

    #[test]
    fn selector_hysteresis() {
        let mut sel = Selector::new(SelectorConfig {
            enabled: true,
            minimum_advantage: 0.10,
            consecutive_wins: 1,
            minimum_hold_secs: 0,
            cooldown_secs: 0,
        });
        sel.evaluate(&[
            (0, "wg0", 91.0, VpnState::Healthy),
            (1, "wg1", 88.0, VpnState::Healthy),
        ]);
        assert_eq!(sel.active, Some(0));
        assert!(sel
            .evaluate(&[
                (0, "wg0", 91.0, VpnState::Healthy),
                (1, "wg1", 93.0, VpnState::Healthy)
            ])
            .is_none());
        assert_eq!(sel.active, Some(0));
    }

    #[test]
    fn selector_consecutive_wins() {
        let mut sel = Selector::new(SelectorConfig {
            enabled: true,
            minimum_advantage: 0.10,
            consecutive_wins: 3,
            minimum_hold_secs: 0,
            cooldown_secs: 0,
        });
        sel.evaluate(&[
            (0, "wg0", 70.0, VpnState::Healthy),
            (1, "wg1", 90.0, VpnState::Healthy),
        ]);
        assert_eq!(sel.active, Some(1));
        let scores = [
            (0, "wg0", 95.0, VpnState::Healthy),
            (1, "wg1", 70.0, VpnState::Healthy),
        ];
        assert!(sel.evaluate(&scores).is_none());
        assert!(sel.evaluate(&scores).is_none());
        let decision = sel.evaluate(&scores).unwrap();
        assert_eq!(sel.active, Some(1)); // предложение не меняет активный маршрут
        sel.set_active(decision.to);
        assert_eq!(sel.active, Some(0));
    }

    #[test]
    fn selector_failover_on_unhealthy() {
        let mut sel = Selector::new(SelectorConfig {
            enabled: true,
            minimum_advantage: 0.10,
            consecutive_wins: 3,
            minimum_hold_secs: 0,
            cooldown_secs: 60,
        });
        sel.evaluate(&[
            (0, "wg0", 90.0, VpnState::Healthy),
            (1, "wg1", 70.0, VpnState::Healthy),
        ]);
        assert_eq!(sel.active, Some(0));
        let d = sel.evaluate(&[
            (0, "wg0", 0.0, VpnState::Unhealthy),
            (1, "wg1", 70.0, VpnState::Healthy),
        ]);
        let decision = d.unwrap();
        assert_eq!(sel.active, Some(0));
        assert!(sel.last_switch.is_none());
        sel.set_active(decision.to);
        assert_eq!(sel.active, Some(1));
        assert!(matches!(decision.reason, SwitchReason::EmergencyFailover));
    }
}
