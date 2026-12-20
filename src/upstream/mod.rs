//! Запуск исходящих VPN, проверка доступности и автоматическое переключение.

use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use tokio::task::JoinHandle;
use tokio::time;
use tracing::{debug, error, info, warn};

use crate::config::{probe_host, Config, SpeedTestConfig, UpstreamConfig, UpstreamType};
use crate::monitor::{self, Monitor, SharedMetrics, SwitchDecision, SwitchReason};
use crate::nat::NatSetup;
use crate::routing::{ExitRoute, RoutingSetup};
use crate::util::{interface_is_up, ping_check, QuickInterface};

mod xray;

use xray::XrayUpstream;

enum UpstreamKind {
    Wg(QuickInterface),
    Xray(XrayUpstream),
}

struct Upstream {
    name: String,
    interface: String,
    health_target: String,
    health_timeout: u64,
    health_interval: Duration,
    failover_threshold: u32,
    kind: UpstreamKind,
}

impl Upstream {
    fn new(config: &UpstreamConfig) -> Self {
        let path = config.config_path.clone();
        let kind = match config.upstream_type {
            UpstreamType::Wireguard => UpstreamKind::Wg(QuickInterface::new("wg-quick", path)),
            UpstreamType::Amneziawg => UpstreamKind::Wg(QuickInterface::new("awg-quick", path)),
            UpstreamType::Xray => UpstreamKind::Xray(XrayUpstream::new(path)),
        };
        Self {
            name: config.name.clone(),
            interface: config.interface.clone(),
            health_target: config
                .xray_health_url()
                .unwrap_or_else(|| config.health_check_target.clone()),
            health_timeout: config.health_check_timeout,
            health_interval: Duration::from_secs(config.health_check_interval),
            failover_threshold: config.failover_threshold,
            kind,
        }
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn interface(&self) -> &str {
        &self.interface
    }

    async fn start(&self) -> Result<()> {
        match &self.kind {
            UpstreamKind::Wg(quick) => quick.ensure(&self.interface).await,
            UpstreamKind::Xray(xray) => {
                xray.start(&self.name, &self.interface).await?;
                interface_is_up(&self.interface).await.with_context(|| {
                    format!(
                        "проверьте имя и состояние TUN-интерфейса Xray {}",
                        self.interface
                    )
                })
            }
        }
    }

    async fn stop(&self) -> Result<()> {
        match &self.kind {
            UpstreamKind::Wg(quick) => quick.stop(&self.interface).await,
            UpstreamKind::Xray(xray) => xray.stop(&self.name).await,
        }
    }

    async fn health_check(&self) -> Result<()> {
        match &self.kind {
            UpstreamKind::Wg(_) => {
                ping_check(&self.interface, &self.health_target, self.health_timeout).await
            }
            UpstreamKind::Xray(xray) => {
                xray.check_process()?;
                // Xray сам отвечает на ICMP Echo. Из 30 секунд общего лимита
                // оставляем одну на завершение curl, как при проверке ping.
                monitor::https_probe(
                    &self.interface,
                    &self.health_target,
                    self.health_timeout.min(29),
                )
                .await
            }
        }
    }

    fn verification(&self) -> &'static str {
        match self.kind {
            UpstreamKind::Wg(_) => "post_activation_ping",
            UpstreamKind::Xray(_) => "post_activation_https",
        }
    }
}

pub struct UpstreamManager {
    upstreams: Vec<Arc<Upstream>>,
    recovery_tasks: Vec<Option<JoinHandle<Result<()>>>>,
    recovery_backoff: Vec<RecoveryBackoff>,
    ready: Vec<bool>,
    active_index: Option<usize>,
    last_health: Option<Instant>,
    failure_count: u32,
    routing: Option<Arc<RoutingSetup>>,
    nat: NatSetup,
    server_interface: String,
    exit_route: Option<ExitRoute>,
    direct_fallback: bool,
    outage_since: Option<std::time::Instant>,
    last_outage_log: Option<std::time::Instant>,
    monitor: Option<Monitor>,
    shared_metrics: Option<SharedMetrics>,
    speed_test: SpeedTestConfig,
    speed_selector: monitor::Selector,
    health_task: Option<JoinHandle<Vec<monitor::HealthProbeOutcome>>>,
    speed_task: Option<JoinHandle<Vec<SpeedMeasurement>>>,
    https_task: Option<JoinHandle<Vec<monitor::HttpsProbeOutcome>>>,
}

struct SpeedMeasurement {
    index: usize,
    result: Result<f64>,
}

enum Activation {
    Startup,
    WithPostCheck,
}

const RECOVERY_BASE_MS: u64 = 10_000;
const RECOVERY_MAX_MS: u64 = 300_000;

#[derive(Clone, Default)]
struct RecoveryBackoff {
    failures: u32,
    next_attempt: Option<Instant>,
}

impl RecoveryBackoff {
    fn allows(&self, now: Instant) -> bool {
        self.next_attempt.is_none_or(|next| now >= next)
    }

    fn record_failure(&mut self, now: Instant, jitter: u64) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let ceiling_ms =
            (RECOVERY_BASE_MS * (1_u64 << (self.failures - 1).min(5))).min(RECOVERY_MAX_MS);
        // Equal jitter: половина экспоненциальной задержки плюс случайная часть.
        let delay = Duration::from_millis(ceiling_ms / 2 + jitter % (ceiling_ms / 2 + 1));
        self.next_attempt = Some(now + delay);
        delay
    }
}

impl UpstreamManager {
    pub async fn start(config: &Config) -> Result<Self> {
        let upstreams: Vec<Arc<Upstream>> = config
            .enabled_upstreams()
            .map(|c| Arc::new(Upstream::new(c)))
            .collect();

        let routing = RoutingSetup::apply(config).await?;
        let monitor = config.monitoring.enabled.then(|| Monitor::new(config));
        let shared_metrics = (monitor.is_some() && config.monitoring.prometheus_enabled)
            .then(SharedMetrics::default);

        let mut manager = Self {
            ready: vec![false; upstreams.len()],
            recovery_tasks: (0..upstreams.len()).map(|_| None).collect(),
            recovery_backoff: vec![RecoveryBackoff::default(); upstreams.len()],
            upstreams,
            active_index: None,
            last_health: None,
            failure_count: 0,
            routing: Some(Arc::new(routing)),
            nat: NatSetup::new(
                &config.server.interface,
                config.server.subnet.to_string(),
                config.nat.clone(),
            ),
            server_interface: config.server.interface.clone(),
            exit_route: None,
            direct_fallback: false,
            outage_since: None,
            last_outage_log: None,
            monitor,
            shared_metrics,
            speed_test: config.download_probe(),
            speed_selector: monitor::Selector::new(monitor::SelectorConfig {
                enabled: true,
                ..config.monitoring.selector.clone()
            }),
            health_task: None,
            speed_task: None,
            https_task: None,
        };

        info!(event = "selection_config", monitoring_enabled = config.monitoring.enabled,
              selector = ?config.monitoring.selector,
              speed_test_enabled = manager.speed_test.enabled,
              speed_interval_secs = manager.speed_test.interval,
              speed_timeout_secs = manager.speed_test.timeout,
              min_mbps = manager.speed_test.min_mbps, download_used_in_score = false,
              "настройки выбора upstream");
        if config.monitoring.enabled {
            info!(event = "monitoring_config", health_targets = ?config.monitoring.health_targets,
                  health_interval_secs = config.monitoring.health_interval,
                  health_timeout_secs = config.monitoring.health_timeout,
                  health_probe_count = config.monitoring.health_probe_count,
                  https_enabled = config.monitoring.https_enabled,
                  https_target_count = config.monitoring.https_targets.len(),
                  https_interval_secs = config.monitoring.https_interval,
                  https_timeout_secs = config.monitoring.https_timeout,
                  ewma_alpha = config.monitoring.ewma_alpha, scoring = ?config.monitoring.scoring,
                  "настройки проб и scoring");
        }
        for upstream in config.enabled_upstreams() {
            info!(event = "upstream_health_config", upstream = %upstream.name,
                  interface = %upstream.interface, protocol = ?upstream.upstream_type,
                  target = probe_host(&upstream.health_check_target).unwrap_or(&upstream.health_check_target),
                  interval_secs = upstream.health_check_interval,
                  timeout_secs = upstream.health_check_timeout, threshold = upstream.failover_threshold,
                  "настройки обычного health-check");
        }

        for i in 0..manager.upstreams.len() {
            manager.request_recovery(i);
        }
        manager.publish_metrics();
        Ok(manager)
    }

    pub fn shared_metrics(&self) -> Option<SharedMetrics> {
        self.shared_metrics.clone()
    }

    fn publish_metrics(&self) {
        let (Some(shared), Some(monitor)) = (&self.shared_metrics, &self.monitor) else {
            return;
        };
        let snapshot = monitor::MetricsSnapshot {
            vpns: monitor.snapshot(self.active_index),
            direct_fallback: self.direct_fallback,
        };
        *shared.lock().unwrap() = snapshot;
    }

    pub async fn select_initial(&mut self) {
        // Все запуски уже идут параллельно. Соблюдаем порядок приоритетов,
        // оставляя более медленные резервы фоновому циклу после первого успеха.
        for i in 0..self.upstreams.len() {
            self.finish_recovery(i).await;
            if !self.ready[i] {
                continue;
            }
            let upstream = &self.upstreams[i];
            match upstream.health_check().await {
                Ok(()) => match self.activate(i, Activation::Startup).await {
                    Ok(()) => return,
                    Err(error) => {
                        warn!(upstream = self.upstreams[i].name(), error = %format!("{error:#}"),
                              "начальная активация не удалась, пробуем следующий upstream")
                    }
                },
                Err(e) => {
                    warn!(upstream = upstream.name(), error = %format!("{e:#}"), "health check не прошёл");
                }
            }
        }
        self.enter_outage().await;
    }

    async fn apply_exit(&mut self, route: &ExitRoute) -> Result<()> {
        self.routing
            .as_ref()
            .context("маршрутизация недоступна")?
            .set_exit_route(route)
            .await?;
        self.nat.switch_interface(&route.interface).await
    }

    async fn restore_previous_exit(&mut self) -> Result<()> {
        let routing = self.routing.as_ref().context("маршрутизация недоступна")?;
        if let Some(previous) = &self.exit_route {
            self.nat.switch_interface(&previous.interface).await?;
            return routing.set_exit_route(previous).await;
        }
        crate::util::cleanup_result(vec![routing.suspend().await, self.nat.cleanup().await])
    }

    async fn configure_exit(&mut self, route: ExitRoute, verify: Option<usize>) -> Result<()> {
        // Результаты, полученные до изменения маршрута, могут немедленно
        // переключить выход обратно, даже если его только что проверили.
        self.stop_selection_probes().await;
        // До подтверждения сохраняем прежний выход для отката, в том числе
        // прямой маршрут при восстановлении VPN после полного отказа.
        let mut result = self.apply_exit(&route).await;
        if let (Ok(()), Some(index)) = (&result, verify) {
            time::sleep(Duration::from_secs(1)).await;
            let upstream = &self.upstreams[index];
            if let Err(error) = upstream.health_check().await {
                warn!(event = "vpn_verification_failed", upstream = upstream.name(),
                      interface = upstream.interface(), verification = upstream.verification(),
                      error = %format!("{error:#}"), "проверка после применения маршрута и NAT не прошла");
                let error = error.context("проверка upstream после активации");
                // При повторной активации прежние правила уже применены.
                if self.exit_route.as_ref() == Some(&route) {
                    return Err(error);
                }
                result = Err(error);
            }
        }
        if let Err(mut error) = result {
            if let Err(rollback) = self.restore_previous_exit().await {
                self.clear_active();
                self.direct_fallback = false;
                self.exit_route = None;
                self.publish_metrics();
                error = error.context(format!(
                    "восстановление NAT/маршрута также не удалось: {rollback:#}"
                ));
                if let Err(cleanup) = self.restore_previous_exit().await {
                    error = error.context(format!(
                        "очистка маршрутов и NAT также не удалась: {cleanup:#}"
                    ));
                }
            }
            return Err(error);
        }
        self.exit_route = Some(route);
        Ok(())
    }

    async fn activate(&mut self, index: usize, mode: Activation) -> Result<()> {
        let interface = self.upstreams[index].interface().to_string();
        let name = self.upstreams[index].name().to_string();
        let verify = match mode {
            Activation::Startup => None,
            Activation::WithPostCheck => Some(index),
        };
        self.configure_exit(
            ExitRoute {
                interface: interface.clone(),
                gateway: None,
            },
            verify,
        )
        .await?;
        self.active_index = Some(index);
        if verify.is_some() {
            self.last_health = Some(Instant::now());
        }
        self.speed_selector.set_active(index);
        self.direct_fallback = false;
        self.failure_count = 0;
        if let Some(m) = &mut self.monitor {
            m.set_selector_active(index);
        }
        if let Some(since) = self.outage_since.take() {
            info!(event = "vpn_restored", upstream = %name, outage_secs = since.elapsed().as_secs(),
                  verification = self.upstreams[index].verification(), "VPN восстановлен, прямой выход отключён");
        }
        self.last_outage_log = None;
        info!(event = "vpn_activated", upstream = %name, interface = %interface, "активный upstream");
        self.publish_metrics();
        Ok(())
    }

    fn clear_active(&mut self) {
        self.active_index = None;
        self.speed_selector.clear_active();
        if let Some(m) = &mut self.monitor {
            m.clear_selector_active();
        }
    }

    async fn enter_outage(&mut self) {
        self.clear_active();
        if self.outage_since.is_none() {
            self.outage_since = Some(std::time::Instant::now());
            self.last_outage_log = self.outage_since;
            error!(event = "vpn_unavailable", "Нет доступного VPN: все включённые upstream недоступны или не удалось настроить их маршруты");
        }
        self.ensure_direct_fallback().await;
        self.last_health = Some(Instant::now());
    }

    async fn ensure_direct_fallback(&mut self) {
        let routing = self.routing.clone();
        let result: Result<()> = async {
            let routing = routing.as_ref().context("маршрутизация недоступна")?;
            let route = routing.direct_route(&self.server_interface).await?;
            if !self.direct_fallback || self.exit_route.as_ref() != Some(&route) {
                self.configure_exit(route.clone(), None).await?;
                self.direct_fallback = true;
                warn!(event = "direct_fallback_enabled", interface = %route.interface, gateway = ?route.gateway,
                      "VPN недоступен; включён прямой выход через основной интерфейс без VPN");
            } else {
                routing.set_exit_route(&route).await?;
            }
            Ok(())
        }.await;
        if let Err(mut error) = result {
            self.direct_fallback = false;
            self.exit_route = None;
            let routes_cleared = match routing {
                Some(routing) => match routing.suspend().await {
                    Ok(()) => true,
                    Err(cleanup) => {
                        error = error
                            .context(format!("очистка маршрутов также не удалась: {cleanup:#}"));
                        false
                    }
                },
                None => false,
            };
            if let Err(cleanup) = self.nat.cleanup().await {
                error = error.context(format!("ошибка очистки NAT: {cleanup:#}"));
            }
            error!(event = "direct_fallback_failed", routes_cleared, error = %format!("{error:#}"),
                   "VPN недоступен, настроить прямой выход не удалось");
        }
        self.publish_metrics();
        if self
            .last_outage_log
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
        {
            warn!(
                event = "vpn_still_unavailable",
                direct_fallback = self.direct_fallback,
                retry_secs = 10,
                "VPN всё ещё недоступен; продолжаем попытки восстановления"
            );
            self.last_outage_log = Some(std::time::Instant::now());
        }
    }

    fn request_recovery(&mut self, index: usize) {
        if self.recovery_tasks[index].is_none()
            && self.recovery_backoff[index].allows(Instant::now())
        {
            let upstream = self.upstreams[index].clone();
            let routing = self.routing.clone();
            let needs_confirmation = self.recovery_backoff[index].failures > 0;
            self.recovery_tasks[index] = Some(tokio::spawn(async move {
                upstream.start().await?;
                if let Some(routing) = routing {
                    routing.prepare_probe_route(upstream.interface()).await?;
                }
                // После отказа одного запуска недостаточно для сброса backoff.
                if needs_confirmation {
                    upstream.health_check().await?;
                }
                Ok(())
            }));
        }
    }

    async fn finish_recovery(&mut self, index: usize) {
        // Если ожидание прервёт SIGTERM, дескриптор остаётся у shutdown.
        let Some(task) = self.recovery_tasks[index].as_mut() else {
            return;
        };
        let result = task
            .await
            .context("recovery task")
            .and_then(|result| result);
        self.recovery_tasks[index] = None;
        self.ready[index] = result.is_ok();
        let backoff = &mut self.recovery_backoff[index];
        match result {
            Ok(()) => {
                if backoff.failures > 0 {
                    info!(
                        event = "upstream_recovery_succeeded",
                        upstream = self.upstreams[index].name(),
                        attempts = u64::from(backoff.failures) + 1,
                        "восстановление upstream подтверждено; backoff сброшен"
                    );
                }
                *backoff = RecoveryBackoff::default();
            }
            Err(error) => {
                let delay = backoff.record_failure(Instant::now(), RandomState::new().hash_one(()));
                let next_retry_unix_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .saturating_add(delay)
                    .as_millis();
                warn!(event = "upstream_recovery_failed", upstream = self.upstreams[index].name(),
                      error = %error, failures = backoff.failures, retry_ms = delay.as_millis(),
                      next_retry_unix_ms, "восстановление upstream не удалось");
            }
        }
    }

    fn ensure_upstream_ready(&mut self, index: usize) -> Result<()> {
        if !self.ready[index] {
            self.request_recovery(index);
            if !self.recovery_backoff[index].allows(Instant::now()) {
                anyhow::bail!("повторное восстановление upstream отложено (backoff)");
            }
            anyhow::bail!("восстановление upstream выполняется в фоне");
        }
        Ok(())
    }

    pub async fn monitor_loop(&mut self) {
        let mut last_monitor: Option<std::time::Instant> = None;
        let mut last_https: Option<std::time::Instant> = None;
        let mut last_speed: Option<std::time::Instant> = None;
        let mut last_recovery: Option<std::time::Instant> = None;
        loop {
            for i in 0..self.upstreams.len() {
                if self.recovery_tasks[i]
                    .as_ref()
                    .is_some_and(JoinHandle::is_finished)
                {
                    self.finish_recovery(i).await;
                }
                // Повторяем отказы по их сроку, независимо от интервала мониторинга.
                if self.recovery_backoff[i].failures > 0 {
                    self.request_recovery(i);
                }
            }
            if last_recovery.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
                for i in 0..self.upstreams.len() {
                    self.request_recovery(i);
                }
                last_recovery = Some(std::time::Instant::now());
            }
            if self
                .speed_task
                .as_ref()
                .is_some_and(JoinHandle::is_finished)
            {
                match self.speed_task.take().unwrap().await {
                    Ok(measurements) => self.apply_speed_tests(measurements).await,
                    Err(error) => error!(error = %error, "speed test task завершилась"),
                }
            }
            if self
                .https_task
                .as_ref()
                .is_some_and(JoinHandle::is_finished)
            {
                match self.https_task.take().unwrap().await {
                    Ok(outcomes) => self
                        .monitor
                        .as_mut()
                        .expect("HTTPS task requires monitor")
                        .apply_https_probes(outcomes),
                    Err(error) => error!(error = %error, "HTTPS-пробы task завершилась"),
                }
            }
            self.check_active_if_due(None).await;
            let monitor_due = self.monitor.as_ref().is_some_and(|m| {
                last_monitor
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(m.health_interval_secs()))
            });
            if self
                .health_task
                .as_ref()
                .is_some_and(JoinHandle::is_finished)
            {
                match self.health_task.take().unwrap().await {
                    Ok(outcomes) => {
                        if let Some(decision) = self
                            .monitor
                            .as_mut()
                            .unwrap()
                            .apply_health_probes(outcomes, self.active_index)
                        {
                            self.handle_switch_decision(decision, "health_score").await;
                        }
                    }
                    Err(error) => error!(error = %error, "задача проверки доступности завершилась"),
                }
            }
            if monitor_due && self.health_task.is_none() {
                for i in 0..self.upstreams.len() {
                    self.request_recovery(i);
                }
                self.health_task = self
                    .monitor
                    .as_ref()
                    .map(|m| m.start_health_probes(self.active_index, &self.ready));
                last_monitor = Some(std::time::Instant::now());
            }
            let https_due = self.monitor.as_ref().is_some_and(|m| {
                m.https_enabled()
                    && last_https
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(m.https_interval_secs()))
            });
            if https_due && self.https_task.is_none() {
                self.https_task = self
                    .monitor
                    .as_ref()
                    .map(|m| m.start_https_probes(&self.ready));
                last_https = Some(std::time::Instant::now());
            }
            if self.speed_test.enabled
                && self.monitor.as_ref().is_none_or(|m| m.has_health_results())
                && self.speed_task.is_none()
                && last_speed
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(self.speed_test.interval))
            {
                self.start_speed_tests();
                last_speed = Some(std::time::Instant::now());
            }
            self.publish_metrics();
            time::sleep(Duration::from_secs(1)).await;
        }
    }

    fn start_speed_tests(&mut self) {
        let mut interfaces = Vec::new();
        for i in 0..self.upstreams.len() {
            if self
                .monitor
                .as_ref()
                .is_some_and(|monitor| monitor.is_unhealthy(i))
            {
                debug!(
                    upstream = self.upstreams[i].name(),
                    "speed test пропущен: upstream UNHEALTHY"
                );
                continue;
            }
            if let Err(e) = self.ensure_upstream_ready(i) {
                debug!(upstream = self.upstreams[i].name(), error = %e, "speed test: upstream недоступен");
                continue;
            }
            interfaces.push((i, self.upstreams[i].interface().to_string()));
        }
        let url = self.speed_test.url.clone();
        let timeout = self.speed_test.timeout;
        self.speed_task = Some(tokio::spawn(async move {
            let mut measurements = Vec::with_capacity(interfaces.len());
            for (index, interface) in interfaces {
                measurements.push(SpeedMeasurement {
                    index,
                    result: monitor::download_mbps(&interface, &url, timeout).await,
                });
            }
            measurements
        }));
    }

    async fn apply_speed_tests(&mut self, measurements: Vec<SpeedMeasurement>) {
        let mut speeds = vec![None; self.upstreams.len()];
        for measurement in measurements {
            let upstream = &self.upstreams[measurement.index];
            match measurement.result {
                Ok(mbps) => {
                    speeds[measurement.index] = Some(mbps);
                    info!(upstream = upstream.name(), mbps, "speed test");
                }
                Err(error) => {
                    warn!(upstream = upstream.name(), error = %format!("{error:#}"), "speed test failed");
                }
            }
        }
        if let Some(m) = &mut self.monitor {
            for (i, speed) in speeds.iter().enumerate() {
                m.record_speed(i, *speed);
            }
        }
        if let Some(active) = self.active_index {
            if let Some(reason) = speed_skip_reason(&speeds, active, self.speed_test.min_mbps) {
                debug!(event = "speed_switch_skipped", reason, active = self.upstreams[active].name(),
                       active_mbps = ?speeds[active], min_mbps = self.speed_test.min_mbps,
                       "speed test: переключение пропущено");
                self.speed_selector.set_active(active);
                return;
            }
            let scores: Vec<_> = speeds
                .iter()
                .enumerate()
                .filter_map(|(i, speed)| {
                    speed.map(|speed| {
                        (
                            i,
                            self.upstreams[i].name(),
                            speed,
                            monitor::VpnState::Healthy,
                        )
                    })
                })
                .collect();
            if let Some(decision) = tracing::info_span!("selector", source = "download_speed")
                .in_scope(|| self.speed_selector.evaluate(&scores))
            {
                info!(from = %decision.from_name, to = %decision.to_name, "speed test: подтверждён кандидат на переключение");
                self.handle_switch_decision(decision, "download_speed")
                    .await;
            }
        }
    }

    async fn handle_switch_decision(&mut self, d: SwitchDecision, source: &str) {
        let to_idx = d.to;
        let from_idx = d.from;

        match &d.reason {
            SwitchReason::QualityAdvantage {
                consecutive_wins,
                advantage_pct,
            } => {
                info!(source, from = %d.from_name, to = %d.to_name, from_score = format!("{:.1}", d.from_score),
                      to_score = format!("{:.1}", d.to_score), advantage_pct = format!("{:.1}%", advantage_pct),
                      consecutive_wins, reason = "quality_advantage", "vpn_switch_requested");
            }
            SwitchReason::EmergencyFailover => {
                warn!(source, from = %d.from_name, to = %d.to_name, from_score = format!("{:.1}", d.from_score),
                      to_score = format!("{:.1}", d.to_score), reason = "emergency_failover", "vpn_switch_requested");
            }
        }

        if let Err(e) = self.ensure_upstream_ready(to_idx) {
            debug!(candidate = %d.to_name, error = %e, "preflight start failed");
            if let Some(ref mut m) = self.monitor {
                m.set_selector_active(from_idx);
            }
            return;
        }
        if let Err(e) = self.upstreams[to_idx].health_check().await {
            warn!(candidate = %d.to_name, error = %format!("{e:#}"), "preflight failed — переключение отменено");
            if let Some(ref mut m) = self.monitor {
                m.set_selector_active(from_idx);
            }
            return;
        }

        match self.activate(to_idx, Activation::WithPostCheck).await {
            Ok(()) => {
                info!(event = "vpn_switch_verified", source, from = %d.from_name, to = %d.to_name,
                            interface = self.upstreams[to_idx].interface(), verification = self.upstreams[to_idx].verification(),
                            "переключение подтверждено")
            }
            Err(e) => {
                error!(upstream = %d.to_name, error = %format!("{e:#}"), "ошибка активации при switch");
                if self.active_index == Some(from_idx) {
                    self.speed_selector.set_active(from_idx);
                    if let Some(m) = &mut self.monitor {
                        m.set_selector_active(from_idx);
                    }
                    self.check_active_if_due(Some(to_idx)).await;
                } else {
                    self.failover(from_idx, Some(to_idx)).await;
                }
            }
        }
    }

    async fn check_active_if_due(&mut self, rejected: Option<usize>) {
        // Откат и обычный цикл используют один интервал. Две проверки
        // в одном проходе не должны засчитываться как два отказа.
        let interval = self
            .active_index
            .map(|i| self.upstreams[i].health_interval)
            .unwrap_or(Duration::from_secs(10));
        if self
            .last_health
            .is_some_and(|last| last.elapsed() < interval)
        {
            return;
        }
        let Some(active_index) = self.active_index else {
            if let Err(e) = self.try_recover(rejected).await {
                debug!(error = %e, "ожидаем восстановления upstream");
                self.enter_outage().await;
            }
            return;
        };
        let result = self.upstreams[active_index].health_check().await;
        self.last_health = Some(Instant::now());
        match result {
            Ok(()) => {
                if self.failure_count > 0 {
                    info!(
                        event = "upstream_recovered",
                        upstream = self.upstreams[active_index].name(),
                        "upstream снова отвечает"
                    );
                }
                self.failure_count = 0;
            }
            Err(e) => {
                self.failure_count = self.failure_count.saturating_add(1);
                let threshold = self.upstreams[active_index].failover_threshold;
                warn!(upstream = self.upstreams[active_index].name(), error = %format!("{e:#}"),
                      failures = self.failure_count, threshold, "health check failed");
                if self.failure_count >= threshold {
                    self.failover(active_index, rejected).await;
                }
            }
        }
    }

    async fn failover(&mut self, previous: usize, rejected: Option<usize>) {
        let from = self.upstreams[previous].name().to_string();
        warn!(
            event = "vpn_failover_started",
            from,
            failures = self.failure_count,
            "аварийный поиск доступного upstream"
        );
        match self.try_recover(rejected).await {
            Ok(index) => {
                let action = if index == previous {
                    "reactivation"
                } else {
                    "switch"
                };
                info!(
                    event = "vpn_failover_completed",
                    from,
                    to = self.upstreams[index].name(),
                    action,
                    verification = self.upstreams[index].verification(),
                    "аварийная активация upstream подтверждена"
                );
            }
            Err(e) => {
                warn!(event = "vpn_failover_failed", from, error = %e, "VPN failover не удался");
                self.enter_outage().await;
            }
        }
    }

    async fn try_recover(&mut self, rejected: Option<usize>) -> Result<usize> {
        for i in 0..self.upstreams.len() {
            // Селектор уже проверил этого кандидата в текущей попытке.
            if rejected == Some(i) {
                continue;
            }
            let upstream = self.upstreams[i].clone();
            if let Err(e) = self.ensure_upstream_ready(i) {
                debug!(upstream = upstream.name(), error = %e, "не удалось запустить");
                continue;
            }
            if let Err(error) = upstream.health_check().await {
                debug!(event = "recovery_candidate_rejected", upstream = upstream.name(),
                       error = %format!("{error:#}"), "health-check кандидата не прошёл");
            } else {
                match self.activate(i, Activation::WithPostCheck).await {
                    Ok(()) => return Ok(i),
                    Err(e) => {
                        warn!(upstream = upstream.name(), error = %format!("{e:#}"),
                              "не удалось активировать upstream при восстановлении")
                    }
                }
            }
        }
        anyhow::bail!("нет здоровых upstream")
    }

    async fn stop_selection_probes(&mut self) {
        if let Some(task) = self.health_task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = self.speed_task.take() {
            task.abort();
            let _ = task.await;
        }
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        for task in self.recovery_tasks.iter().flatten() {
            task.abort();
        }
        for task in &mut self.recovery_tasks {
            if let Some(task) = task.take() {
                let _ = task.await;
            }
        }
        let mut results = Vec::new();
        self.stop_selection_probes().await;
        if let Some(task) = self.https_task.take() {
            task.abort();
            let _ = task.await;
        }
        results.push(self.nat.cleanup().await.context("ошибка очистки NAT"));
        if let Some(routing) = self.routing.take() {
            results.push(
                routing
                    .cleanup()
                    .await
                    .context("ошибка очистки маршрутизации"),
            );
        }
        for upstream in &self.upstreams {
            results.push(
                upstream
                    .stop()
                    .await
                    .with_context(|| format!("ошибка остановки {}", upstream.name())),
            );
        }
        crate::util::cleanup_result(results)
    }
}

fn speed_skip_reason(speeds: &[Option<f64>], active: usize, minimum: f64) -> Option<&'static str> {
    if minimum <= 0.0 {
        return Some("diagnostic_only");
    }
    let Some(current) = speeds.get(active).copied().flatten() else {
        return Some("active_measurement_missing");
    };
    if current >= minimum {
        return Some("active_speed_sufficient");
    }
    if !speeds
        .iter()
        .flatten()
        .any(|speed| speed.is_finite() && *speed > current)
    {
        return Some("no_faster_candidate");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{speed_skip_reason, RecoveryBackoff, RECOVERY_MAX_MS};
    use std::time::{Duration, Instant};

    #[test]
    fn recovery_backoff_grows_caps_and_respects_deadline() {
        let mut backoff = RecoveryBackoff::default();
        let mut now = Instant::now();
        assert!(backoff.allows(now));
        for ceiling_ms in [10_000, 20_000, 40_000, 80_000, 160_000, 300_000, 300_000] {
            let delay = backoff.record_failure(now, ceiling_ms / 2);
            assert_eq!(delay, Duration::from_millis(ceiling_ms));
            assert!(!backoff.allows(now));
            assert!(!backoff.allows(now + delay - Duration::from_nanos(1)));
            now += delay;
            assert!(backoff.allows(now));
        }
        backoff.failures = u32::MAX;
        assert_eq!(
            backoff.record_failure(now, RECOVERY_MAX_MS / 2),
            Duration::from_millis(RECOVERY_MAX_MS)
        );
        assert_eq!(backoff.failures, u32::MAX);
    }

    #[test]
    fn recovery_jitter_is_bounded_and_upstreams_are_independent() {
        let now = Instant::now();
        for failures in [0, 1, 5, u32::MAX] {
            let initial = RecoveryBackoff {
                failures,
                next_attempt: None,
            };
            let ceiling_ms = if failures == 0 {
                10_000
            } else if failures == 1 {
                20_000
            } else {
                RECOVERY_MAX_MS
            };
            for jitter in [0, 1, ceiling_ms / 2, ceiling_ms, u64::MAX] {
                let mut backoff = initial.clone();
                let delay = backoff.record_failure(now, jitter);
                assert!(delay >= Duration::from_millis(ceiling_ms / 2));
                assert!(delay <= Duration::from_millis(ceiling_ms));
                assert!(initial.allows(now));
                assert!(!backoff.allows(now));
            }
        }
    }

    #[test]
    fn speed_switch_requires_low_active_speed_and_faster_candidate() {
        let speeds = [Some(2.0), Some(10.0), None];
        assert_eq!(speed_skip_reason(&speeds, 0, 5.0), None);
        assert_eq!(speed_skip_reason(&speeds, 0, 0.0), Some("diagnostic_only"));
        assert_eq!(
            speed_skip_reason(&speeds, 1, 5.0),
            Some("active_speed_sufficient")
        );
        assert_eq!(
            speed_skip_reason(&speeds, 2, 5.0),
            Some("active_measurement_missing")
        );
        assert_eq!(
            speed_skip_reason(&speeds, 1, 15.0),
            Some("no_faster_candidate")
        );
    }
}
