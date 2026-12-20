//! Policy routing: направляет трафик VPN-клиентов через активный upstream.
//!
//! Правила `ip rule`:
//! - **priority 98**: привязанные к upstream сокеты → его таблица проб
//! - **priority 99**: трафик от IP самого WG-сервера → основная таблица
//!   (чтобы handshake и web UI не уходили через upstream)
//! - **priority 100**: трафик из VPN-подсети → таблица N (через upstream)
//! - **priority 101**: блокировка обхода VPN через main при пустой таблице N
//!
//! Default route в таблице N обновляется при каждом failover.

use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use ipnetwork::IpNetwork;
use serde::Deserialize;
use tokio::process::Command;
use tracing::info;

use crate::config::Config;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    #[serde(default = "crate::config::default_true")]
    pub enable_ip_forward: bool,
    #[serde(default = "default_route_table")]
    pub route_table: u32,
    #[serde(default)]
    pub extra_prefixes: Vec<IpNetwork>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            enable_ip_forward: true,
            route_table: default_route_table(),
            extra_prefixes: Vec::new(),
        }
    }
}

fn default_route_table() -> u32 {
    100
}

pub(crate) fn validate_route_table(table: u32) -> Result<()> {
    match table {
        0 | 253 | 254 | 255 => {
            anyhow::bail!("routing.route_table: значение {table} зарезервировано ядром Linux");
        }
        _ => Ok(()),
    }
}

// Метка сервиса в выделенных таблицах. Не затрагиваем маршруты других протоколов.
const ROUTE_PROTO: &str = "242";

fn has_service_protocol(line: &str) -> bool {
    let mut fields = line.split_whitespace();
    while let Some(field) = fields.next() {
        if field == "proto" && fields.next() == Some(ROUTE_PROTO) {
            return true;
        }
    }
    false
}

struct PolicyRule {
    selector: Vec<String>,
    created: AtomicBool,
}

impl PolicyRule {
    fn new(selector: &[&str]) -> Self {
        Self {
            selector: selector.iter().map(|s| s.to_string()).collect(),
            created: AtomicBool::new(false),
        }
    }

    async fn ensure(&self) -> Result<()> {
        let selector: Vec<_> = self.selector.iter().map(String::as_str).collect();
        // `ip rule show` не принимает `type`, хотя add/del поддерживают его.
        let query = selector
            .strip_suffix(&["type", "unreachable"])
            .unwrap_or(&selector);
        let output = crate::util::command_output(
            Command::new("ip").args(["rule", "show"]).args(query),
            None,
        )
        .await?;
        anyhow::ensure!(
            output.status.success(),
            "ip rule show: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if output.stdout.iter().all(u8::is_ascii_whitespace) {
            let mut args = vec!["rule", "add"];
            args.extend(selector);
            args.extend(["protocol", ROUTE_PROTO]);
            // При отмене recovery команда могла уже изменить сеть.
            self.created.store(true, Ordering::Relaxed);
            if let Err(error) = run_ip(&args).await {
                self.created.store(false, Ordering::Relaxed);
                return Err(error);
            }
        } else {
            let existing = String::from_utf8_lossy(&output.stdout);
            if query.len() != selector.len() {
                anyhow::ensure!(
                    existing
                        .lines()
                        .all(|line| line.split_whitespace().any(|w| w == "unreachable")),
                    "priority 101 занят другим правилом"
                );
            }
            // После аварийного выхода подхватываем только помеченные правила.
            if existing.lines().any(has_service_protocol) {
                self.created.store(true, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    async fn cleanup(&self) -> Result<()> {
        if self.created.load(Ordering::Relaxed) {
            let mut args = vec!["rule", "del"];
            args.extend(self.selector.iter().map(String::as_str));
            args.extend(["protocol", ROUTE_PROTO]);
            cleanup_ip(&args).await?;
            self.created.store(false, Ordering::Relaxed);
        }
        Ok(())
    }
}

struct ProbeTable {
    interface: String,
    table: u32,
    rule: PolicyRule,
}

/// Управляет policy routing: `ip rule` + `ip route` в отдельной таблице.
pub struct RoutingSetup {
    route_table: u32,
    server_subnet: IpNetwork,
    extra_prefixes: Vec<IpNetwork>,
    server_rule: PolicyRule,
    client_rule: PolicyRule,
    guard_rule: PolicyRule,
    probe_tables: Vec<ProbeTable>,
    vpn_interfaces: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitRoute {
    pub interface: String,
    pub gateway: Option<String>,
}

impl RoutingSetup {
    /// Проверяем весь диапазон до запуска quick и изменения системных настроек.
    pub async fn check_tables(config: &Config) -> Result<()> {
        let mut stale = Vec::new();
        let first = config.routing.route_table;
        let count = config.upstream.iter().filter(|u| u.enabled).count();
        for index in 0..=count {
            let table = first + index as u32; // диапазон проверен в Config::validate
            if has_stale_routes(table).await? {
                stale.push(table);
            }
        }
        // После аварийного выхода не оставляем старый default или extra_prefixes.
        for table in stale {
            flush_routes(table).await?;
        }
        Ok(())
    }

    /// Настраивает policy routing: ip_forward + ip rule.
    /// Default route устанавливается отдельно через [`RoutingSetup::set_exit_route`].
    pub async fn apply(config: &Config) -> Result<Self> {
        let routing = &config.routing;

        let server_ip = get_interface_ip(&config.server.interface, config.server.subnet).await?;
        let subnet = config.server.subnet.to_string();
        let table = routing.route_table.to_string();
        if routing.enable_ip_forward {
            crate::util::enable_ip_forward()?;
        }

        let setup = Self {
            route_table: routing.route_table,
            server_subnet: config.server.subnet,
            extra_prefixes: routing.extra_prefixes.clone(),
            server_rule: PolicyRule::new(&["priority", "99", "from", &server_ip, "lookup", "main"]),
            guard_rule: PolicyRule::new(&[
                "priority",
                "101",
                "from",
                &subnet,
                "type",
                "unreachable",
            ]),
            client_rule: PolicyRule::new(&["priority", "100", "from", &subnet, "table", &table]),
            vpn_interfaces: config
                .upstream
                .iter()
                .map(|u| u.interface.clone())
                .collect(),
            probe_tables: config
                .upstream
                .iter()
                .filter(|u| u.enabled)
                .enumerate()
                .map(|(i, u)| {
                    let table = routing.route_table + i as u32 + 1;
                    ProbeTable {
                        interface: u.interface.clone(),
                        table,
                        rule: PolicyRule::new(&[
                            "priority",
                            "98",
                            "oif",
                            &u.interface,
                            "table",
                            &table.to_string(),
                        ]),
                    }
                })
                .collect(),
        };

        if let Err(error) = setup.apply_policy_rule().await {
            if let Err(cleanup) = setup.cleanup().await {
                return Err(error.context(format!("ошибка очистки маршрутизации: {cleanup:#}")));
            }
            return Err(error);
        }

        info!(
            subnet = %setup.server_subnet,
            table = setup.route_table,
            "policy routing настроен"
        );

        Ok(setup)
    }

    async fn apply_policy_rule(&self) -> Result<()> {
        self.server_rule.ensure().await?;
        self.guard_rule.ensure().await?;
        self.client_rule.ensure().await
    }

    /// Маршрут для локальных сокетов, привязанных к upstream (ping/curl).
    pub async fn prepare_probe_route(&self, interface: &str) -> Result<()> {
        let probe = self
            .probe_tables
            .iter()
            .find(|p| p.interface == interface)
            .context("не найдена таблица upstream")?;
        run_ip(&[
            "route",
            "replace",
            "default",
            "dev",
            interface,
            "table",
            &probe.table.to_string(),
            "proto",
            ROUTE_PROTO,
        ])
        .await?;
        probe.rule.ensure().await
    }

    /// Обновляет default route (и доп. маршруты) на указанный интерфейс.
    /// Вызывается при запуске и при failover.
    pub async fn set_exit_route(&self, route: &ExitRoute) -> Result<()> {
        let table = self.route_table.to_string();
        for prefix in std::iter::once("default".to_string())
            .chain(self.extra_prefixes.iter().map(ToString::to_string))
        {
            let mut args = vec!["route", "replace", &prefix];
            if let Some(gateway) = &route.gateway {
                args.extend(["via", gateway.as_str(), "onlink"]);
            }
            args.extend([
                "dev",
                route.interface.as_str(),
                "table",
                &table,
                "proto",
                ROUTE_PROTO,
            ]);
            run_ip(&args).await?;
        }
        Ok(())
    }

    pub async fn direct_route(&self, server_interface: &str) -> Result<ExitRoute> {
        let output = crate::util::command_output(
            Command::new("ip").args(["-4", "route", "show", "table", "main", "default"]),
            None,
        )
        .await?;
        anyhow::ensure!(
            output.status.success(),
            "не удалось прочитать основной маршрут: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut excluded = vec![server_interface];
        excluded.extend(self.vpn_interfaces.iter().map(String::as_str));
        parse_direct_route(&String::from_utf8_lossy(&output.stdout), &excluded)
            .context("нет обычного IPv4 default route в main (вне VPN-интерфейсов)")
    }

    pub async fn suspend(&self) -> Result<()> {
        flush_routes(self.route_table).await
    }

    pub async fn cleanup(&self) -> Result<()> {
        info!("очистка правил маршрутизации");
        let mut results = Vec::new();
        for probe in &self.probe_tables {
            results.push(probe.rule.cleanup().await);
            results.push(flush_routes(probe.table).await);
        }
        results.push(self.client_rule.cleanup().await);
        results.push(self.suspend().await);
        results.push(self.server_rule.cleanup().await);
        results.push(self.guard_rule.cleanup().await);
        crate::util::cleanup_result(results)
    }
}

async fn has_stale_routes(table: u32) -> Result<bool> {
    // Без фильтра proto ядро отдаёт также чужие записи. -N сохраняет
    // числовые идентификаторы даже при локальных именах в rt_protos.
    let output = crate::util::command_output(
        Command::new("ip").args([
            "-4",
            "-o",
            "-N",
            "route",
            "show",
            "table",
            &table.to_string(),
        ]),
        None,
    )
    .await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("FIB table does not exist") {
            return Ok(false);
        }
        anyhow::bail!("ip route show table {table}: {}", stderr.trim());
    }
    let routes = String::from_utf8_lossy(&output.stdout);
    anyhow::ensure!(routes.lines().all(has_service_protocol),
        "таблица маршрутизации {table} содержит сторонние маршруты, выберите свободный диапазон routing.route_table");
    Ok(!routes.is_empty())
}

async fn flush_routes(table: u32) -> Result<()> {
    cleanup_ip(&[
        "route",
        "flush",
        "table",
        &table.to_string(),
        "proto",
        ROUTE_PROTO,
    ])
    .await
}

async fn get_interface_ip(interface: &str, subnet: IpNetwork) -> Result<String> {
    let output = crate::util::command_output(
        Command::new("ip").args(["-4", "-o", "addr", "show", interface]),
        None,
    )
    .await
    .with_context(|| format!("ip addr show {interface}"))?;
    anyhow::ensure!(
        output.status.success(),
        "ip addr show {interface}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    // Сервер может иметь несколько адресов или маршрутизировать отдельный пул клиентов.
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let (_, address) = line.split_once(" inet ")?;
            let cidr = address
                .split_whitespace()
                .next()?
                .parse::<ipnetwork::Ipv4Network>()
                .ok()?;
            Some(cidr.ip())
        })
        .min_by_key(|ip| !subnet.contains((*ip).into()))
        .map(|ip| ip.to_string())
        .with_context(|| format!("не удалось получить IPv4 интерфейса {interface}"))
}

async fn run_ip(args: &[&str]) -> Result<()> {
    let output = crate::util::command_output(Command::new("ip").args(args), None)
        .await
        .with_context(|| format!("ip {}", args.join(" ")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("ip {}: {}", args.join(" "), stderr.trim());
    }
    Ok(())
}

fn parse_direct_route(output: &str, excluded: &[&str]) -> Option<ExitRoute> {
    output
        .lines()
        .filter_map(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            if words.first() != Some(&"default")
                || words.contains(&"linkdown")
                || words.contains(&"nexthop")
            {
                return None;
            }
            let value = |key| words.windows(2).find(|w| w[0] == key).map(|w| w[1]);
            let interface = value("dev")?;
            if excluded.contains(&interface)
                || crate::config::validate_interface(interface, "dev").is_err()
            {
                return None;
            }
            let gateway = value("via").map(str::to_owned);
            if gateway
                .as_ref()
                .is_some_and(|g| g.parse::<std::net::Ipv4Addr>().is_err())
            {
                return None;
            }
            let metric = value("metric")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            Some((
                metric,
                ExitRoute {
                    interface: interface.into(),
                    gateway,
                },
            ))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, route)| route)
}

async fn cleanup_ip(args: &[&str]) -> Result<()> {
    let output = crate::util::command_output(Command::new("ip").args(args), None).await?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(
        output.status.success()
            || stderr.contains("No such file or directory")
            || stderr.contains("FIB table does not exist"),
        "ip {}: {}",
        args.join(" "),
        stderr.trim()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_service_protocol_is_owned() {
        assert!(has_service_protocol("default dev lo proto 242 scope 253"));
        assert!(!has_service_protocol("default dev lo proto 24 metric 242"));
        assert!(!has_service_protocol("default dev lo proto 4 scope 253"));
        assert!(!has_service_protocol("default dev lo scope link"));
    }

    #[test]
    fn direct_exit_checks_device_names_before_generating_firewall_rules() {
        let route = parse_direct_route(
            "default dev eth0\"\ndefault dev -bad\ndefault dev vlan.10 metric 10",
            &[],
        )
        .unwrap();
        assert_eq!(route.interface, "vlan.10");
    }

    #[test]
    fn direct_exit_preserves_gateway_and_selects_lowest_metric() {
        let output = "default dev wg1\ndefault via 192.0.2.2 dev eth1 metric 200\ndefault via 192.0.2.1 dev eth0 metric 100\ndefault dev eth2 linkdown";
        let route = parse_direct_route(output, &["wg0", "wg1"]).unwrap();
        assert_eq!(
            route,
            ExitRoute {
                interface: "eth0".into(),
                gateway: Some("192.0.2.1".into())
            }
        );
        assert!(parse_direct_route("default dev wg1", &["wg1"]).is_none());
        assert_eq!(
            parse_direct_route("default dev ppp0", &[]).unwrap().gateway,
            None
        );
    }
}
