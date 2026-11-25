//! Исключения из upstream VPN: файл → nft sets → отдельная таблица маршрутов.

use std::collections::BTreeSet;
use std::hash::{BuildHasher, RandomState};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ipnetwork::Ipv4Network;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::config::Config;
use crate::nat::run_nft;
use crate::routing::{cleanup_ip, run_ip, ExitRoute, RoutingSetup};
use crate::util::{cleanup_result, command_output};

const TABLE: &str = "vpn_orchestrator_bypass";
const MARK: &str = "0x01000000";
const MARK_MASK: &str = "0x01000000/0x01000000";
const GUARD_METRIC: &str = "42760";
// Нулевая метрика при удалении может означать любой маршрут, включая unreachable.
const DIRECT_METRIC: &str = "1";
const REFRESH: Duration = Duration::from_secs(5);
const DNS_CLASSIFIER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BypassConfig {
    pub file: PathBuf,
    #[serde(default = "default_dns_upstreams")]
    pub dns_upstreams: Vec<Ipv4Addr>,
    #[serde(skip)]
    pub list: BypassList,
}

fn default_dns_upstreams() -> Vec<Ipv4Addr> {
    vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
}

impl BypassConfig {
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.file.as_os_str().is_empty(),
            "routing.bypass.file: нужен путь к списку"
        );
        anyhow::ensure!(
            !self.dns_upstreams.is_empty()
                && self
                    .dns_upstreams
                    .iter()
                    .all(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()),
            "routing.bypass.dns_upstreams: нужны IPv4-адреса DNS-серверов"
        );
        anyhow::ensure!(
            !self.dns_upstreams.contains(&DNS_CLASSIFIER),
            "routing.bypass.dns_upstreams: 127.0.0.2 зарезервирован для DNS-классификатора"
        );
        Ok(())
    }

    pub fn load(&mut self, base: &Path) -> Result<()> {
        if self.file.is_relative() {
            self.file = base.join(&self.file);
        }
        let text = std::fs::read_to_string(&self.file)
            .with_context(|| format!("чтение списка исключений {}", self.file.display()))?;
        self.list = BypassList::parse(&text)
            .with_context(|| format!("список исключений {}", self.file.display()))?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct BypassList {
    prefixes: Vec<String>,
    domains: Vec<String>,
}

impl BypassList {
    fn parse(text: &str) -> Result<Self> {
        let mut prefixes = BTreeSet::new();
        let mut domains = BTreeSet::new();
        for (index, line) in text.lines().enumerate() {
            let entry = line.split('#').next().unwrap_or("").trim();
            if entry.is_empty() {
                continue;
            }
            let parsed: Result<()> = (|| {
                if let Ok(ip) = entry.parse::<Ipv4Addr>() {
                    prefixes.insert(format!("{ip}/32"));
                } else if entry.contains('/') {
                    let net = entry
                        .parse::<Ipv4Network>()
                        .context("ожидается IPv4 CIDR")?;
                    prefixes.insert(format!("{}/{}", net.network(), net.prefix()));
                } else {
                    let domain = entry
                        .strip_suffix('.')
                        .unwrap_or(entry)
                        .to_ascii_lowercase();
                    let name = domain.strip_prefix("*.").unwrap_or(&domain);
                    anyhow::ensure!(
                        name.len() <= 253
                            && name.contains('.')
                            && !name.bytes().all(|c| c.is_ascii_digit() || c == b'.')
                            && name.split('.').all(|label| {
                                !label.is_empty()
                                    && label.len() <= 63
                                    && label.as_bytes()[0].is_ascii_alphanumeric()
                                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                                    && label
                                        .bytes()
                                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                            }),
                        "ожидается IPv4, CIDR, домен или маска *.example.com (ASCII/punycode)"
                    );
                    domains.insert(domain);
                }
                Ok(())
            })();
            parsed.with_context(|| format!("строка {}", index + 1))?;
        }
        Ok(Self {
            prefixes: prefixes.into_iter().collect(),
            domains: domains.into_iter().collect(),
        })
    }
}

/// Временный конфиг читается dnsmasq до понижения привилегий.
pub struct PreparedBypass {
    config: BypassConfig,
    directory: PathBuf,
    dns_file: PathBuf,
    classifier_file: Option<PathBuf>,
    server_ip: Ipv4Addr,
    server: String,
    subnet: String,
    route_table: u32,
    masquerade: bool,
}

impl Drop for PreparedBypass {
    fn drop(&mut self) {
        // Каталог создан эксклюзивно этим экземпляром; чужие файлы не удаляем.
        let _ = std::fs::remove_file(&self.dns_file);
        if let Some(file) = &self.classifier_file {
            let _ = std::fs::remove_file(file);
        }
        let _ = std::fs::remove_dir(&self.directory);
    }
}

impl PreparedBypass {
    /// Все проверки выполняются до создания policy rules и upstream-интерфейсов.
    pub async fn prepare(config: &Config) -> Result<Option<Self>> {
        let Some(bypass) = &config.routing.bypass else {
            return Ok(None);
        };
        let server_ip = crate::routing::get_interface_ip(&config.server.interface)
            .await?
            .parse::<Ipv4Addr>()
            .context("IPv4 серверного интерфейса для DNS")?;
        anyhow::ensure!(
            config
                .server
                .subnet
                .contains(std::net::IpAddr::V4(server_ip)),
            "адрес DNS должен принадлежать server.subnet"
        );
        anyhow::ensure!(
            !bypass.dns_upstreams.contains(&server_ip),
            "routing.bypass.dns_upstreams: DNS не может пересылать запросы самому себе"
        );
        let table = config
            .routing
            .route_table
            .checked_add(u32::try_from(
                config.upstream.iter().filter(|u| u.enabled).count(),
            )?)
            .and_then(|t| t.checked_add(1))
            .context("номер direct-таблицы переполнен")?;
        anyhow::ensure!(
            server_ip != DNS_CLASSIFIER,
            "127.0.0.2 зарезервирован для DNS-классификатора"
        );
        check_resources_available(table).await?;

        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "vpn-orchestrator-dns-{}-{stamp}",
            std::process::id()
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&directory)
            .context("создание каталога конфигурации dnsmasq")?;
        let prepared = Self {
            config: bypass.clone(),
            dns_file: directory.join("dnsmasq.conf"),
            classifier_file: (!bypass.list.domains.is_empty())
                .then(|| directory.join("classifier.conf")),
            directory,
            server_ip,
            server: config.server.interface.clone(),
            subnet: config.server.subnet.to_string(),
            route_table: table,
            masquerade: config.nat.masquerade,
        };
        std::fs::write(&prepared.dns_file, dnsmasq_config(bypass, server_ip))
            .context("запись конфигурации dnsmasq")?;
        if let Some(file) = &prepared.classifier_file {
            let mut text = dns_base_config(bypass, DNS_CLASSIFIER);
            text.push_str(&format!("nftset=/#/4#ip#{TABLE}#dns4\n"));
            std::fs::write(file, text).context("запись конфигурации DNS-классификатора")?;
        }
        let version = command_output(Command::new("dnsmasq").arg("--version"), None)
            .await
            .context("проверка dnsmasq --version (нужен dnsmasq с nftset)")?;
        anyhow::ensure!(
            version.status.success()
                && String::from_utf8_lossy(&version.stdout)
                    .split_whitespace()
                    .any(|word| word == "nftset"),
            "нужен dnsmasq, собранный с поддержкой nftset"
        );
        for file in prepared.dns_files() {
            let output = command_output(dnsmasq_command(file).arg("--test"), None).await?;
            anyhow::ensure!(
                output.status.success(),
                "проверка dnsmasq: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(Some(prepared))
    }

    fn dns_files(&self) -> impl Iterator<Item = &Path> {
        self.classifier_file
            .as_deref()
            .into_iter()
            .chain(std::iter::once(self.dns_file.as_path()))
    }
}

fn dns_base_config(config: &BypassConfig, ip: Ipv4Addr) -> String {
    let mut text = format!("listen-address={ip}\nbind-interfaces\nport=53\nno-resolv\nno-hosts\npid-file=\nlog-facility=-\n");
    for upstream in &config.dns_upstreams {
        text.push_str(&format!("server={upstream}\n"));
    }
    text
}

fn dnsmasq_config(config: &BypassConfig, ip: Ipv4Addr) -> String {
    let mut text = dns_base_config(config, ip);
    // CNAME из обычного ответа не должен позволять обойти классификатор через кеш.
    text.push_str("cache-size=0\n");
    // Маски работают в server=, но не в nftset=: совпавшие запросы идут классификатору.
    for domain in &config.list.domains {
        text.push_str(&format!("server=/{domain}/{DNS_CLASSIFIER}\n"));
    }
    // shortcut: адреса nftset живут до перезапуска; для удаления по TTL нужен учёт DNS-ответов.
    text
}

fn dnsmasq_command(file: &Path) -> Command {
    // У --conf-file необязательный аргумент: getopt требует форму с '='.
    let mut argument = std::ffi::OsString::from("--conf-file=");
    argument.push(file);
    let mut command = Command::new("dnsmasq");
    command.arg(argument);
    command
}

async fn check_resources_available(table: u32) -> Result<()> {
    let rules = command_output(Command::new("ip").args(["-4", "rule", "show"]), None).await?;
    anyhow::ensure!(
        rules.status.success(),
        "чтение policy rules: {}",
        String::from_utf8_lossy(&rules.stderr)
    );
    for line in String::from_utf8_lossy(&rules.stdout).lines() {
        anyhow::ensure!(
            !line.trim_start().starts_with("97:"),
            "priority 97 уже занят"
        );
        let words: Vec<_> = line.split_whitespace().collect();
        if let Some(value) = words.windows(2).find(|w| w[0] == "fwmark").map(|w| w[1]) {
            let mask = value
                .split_once('/')
                .map(|(_, mask)| mask)
                .unwrap_or("0xffffffff");
            let mask = if let Some(hex) = mask.strip_prefix("0x") {
                u32::from_str_radix(hex, 16)?
            } else {
                mask.parse()?
            };
            anyhow::ensure!(mask & 0x01000000 == 0, "бит fwmark {MARK} уже используется");
        }
        anyhow::ensure!(
            !words
                .windows(2)
                .any(|w| (w[0] == "lookup" || w[0] == "table") && w[1] == table.to_string()),
            "direct-таблица {table} уже используется policy rule"
        );
    }
    let routes = command_output(
        Command::new("ip").args(["-4", "route", "show", "table", &table.to_string()]),
        None,
    )
    .await?;
    anyhow::ensure!(
        routes.stdout.iter().all(u8::is_ascii_whitespace)
            && (routes.status.success()
                || String::from_utf8_lossy(&routes.stderr).contains("FIB table does not exist")),
        "direct-таблица {table} занята или недоступна: {}",
        String::from_utf8_lossy(&routes.stderr)
    );
    let nft = command_output(
        Command::new("nft").args(["list", "table", "ip", TABLE]),
        None,
    )
    .await?;
    anyhow::ensure!(!nft.status.success(), "таблица nftables {TABLE} уже существует; проверьте другой экземпляр или оставшиеся ресурсы");
    anyhow::ensure!(
        String::from_utf8_lossy(&nft.stderr).contains("No such file or directory"),
        "проверка nftables: {}",
        String::from_utf8_lossy(&nft.stderr).trim()
    );
    Ok(())
}

pub struct BypassSetup {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<()>>,
}

impl BypassSetup {
    pub async fn start(prepared: PreparedBypass, routing: Arc<RoutingSetup>) -> Result<Self> {
        let mut resources = BypassResources {
            prepared,
            routing,
            nft_created: false,
            routes_created: false,
            rule_created: false,
            dns: Vec::new(),
            exit: None,
        };
        if let Err(error) = resources.apply().await {
            return match resources.cleanup().await {
                Ok(()) => Err(error),
                Err(cleanup) => Err(error.context(format!("очистка исключений: {cleanup:#}"))),
            };
        }
        let (stop, receiver) = oneshot::channel();
        Ok(Self {
            stop,
            task: tokio::spawn(resources.run(receiver)),
        })
    }

    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(());
        self.task
            .await
            .context("задача исключений завершилась с ошибкой")?
    }
}

struct BypassResources {
    prepared: PreparedBypass,
    routing: Arc<RoutingSetup>,
    nft_created: bool,
    routes_created: bool,
    rule_created: bool,
    dns: Vec<DnsProcess>,
    exit: Option<ExitRoute>,
}

impl BypassResources {
    fn rule(&self) -> Vec<String> {
        [
            "priority",
            "97",
            "iif",
            &self.prepared.server,
            "from",
            &self.prepared.subnet,
            "fwmark",
            MARK_MASK,
            "table",
            &self.prepared.route_table.to_string(),
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    async fn apply(&mut self) -> Result<()> {
        run_nft(&initial_rules(&self.prepared)).await?;
        self.nft_created = true;
        run_ip(&[
            "route",
            "add",
            "unreachable",
            "default",
            "metric",
            GUARD_METRIC,
            "table",
            &self.prepared.route_table.to_string(),
        ])
        .await?;
        self.routes_created = true;
        let rule = self.rule();
        let mut args = vec!["rule", "add"];
        args.extend(rule.iter().map(String::as_str));
        run_ip(&args).await?;
        self.rule_created = true;
        // Отсутствующий WAN не мешает запуску DNS и обычного VPN; исключения блокируются.
        if let Err(error) = self.refresh_exit().await {
            warn!(event = "bypass_direct_unavailable", error = %format!("{error:#}"));
        }
        self.start_dns().await?;
        info!(event = "bypass_started", table = self.prepared.route_table,
            dns = %self.prepared.server_ip, prefixes = self.prepared.config.list.prefixes.len(),
            domains = self.prepared.config.list.domains.len(), "исключения из upstream VPN включены");
        Ok(())
    }

    async fn start_dns(&mut self) -> Result<()> {
        for file in self.prepared.dns_files() {
            self.dns.push(DnsProcess::start(file).await?);
        }
        Ok(())
    }

    async fn stop_dns(&mut self) -> Result<()> {
        let mut results = Vec::new();
        for dns in self.dns.drain(..).rev() {
            results.push(dns.stop().await);
        }
        cleanup_result(results)
    }

    async fn block_exit(&mut self) -> Result<()> {
        let nft = run_nft(&format!("flush set ip {TABLE} wan\n")).await;
        let route = cleanup_ip(&[
            "route",
            "del",
            "default",
            "metric",
            DIRECT_METRIC,
            "table",
            &self.prepared.route_table.to_string(),
        ])
        .await;
        self.exit = None;
        cleanup_result(vec![nft, route])
    }

    async fn refresh_exit(&mut self) -> Result<()> {
        let route = match self.routing.direct_route(&self.prepared.server).await {
            Ok(route) => route,
            Err(error) => {
                let cleanup = self.block_exit().await;
                return match cleanup {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(error.context(format!("блокировка direct: {cleanup:#}"))),
                };
            }
        };
        anyhow::ensure!(
            valid_exit_interface(&route.interface),
            "недопустимое имя direct-интерфейса: {}",
            route.interface
        );
        let changed = self.exit.as_ref() != Some(&route);
        if changed {
            // Закрываем выход на время согласованного изменения маршрута и NAT.
            self.block_exit().await?;
        }
        let table = self.prepared.route_table.to_string();
        let mut args = vec!["route", "replace", "default"];
        if let Some(gateway) = &route.gateway {
            args.extend(["via", gateway, "onlink"]);
        }
        args.extend([
            "dev",
            &route.interface,
            "metric",
            DIRECT_METRIC,
            "table",
            &table,
        ]);
        let result: Result<()> = async {
            run_ip(&[
                "route",
                "replace",
                "unreachable",
                "default",
                "metric",
                GUARD_METRIC,
                "table",
                &table,
            ])
            .await?;
            run_ip(&args).await?;
            if changed {
                run_nft(&format!(
                    "add element ip {TABLE} wan {{ \"{}\" }}\n",
                    route.interface
                ))
                .await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            return match self.block_exit().await {
                Ok(()) => Err(error),
                Err(rollback) => Err(error.context(format!("откат direct: {rollback:#}"))),
            };
        }
        if changed {
            info!(event = "bypass_direct_ready", interface = %route.interface, gateway = ?route.gateway);
        }
        self.exit = Some(route);
        Ok(())
    }

    async fn run(mut self, mut stop: oneshot::Receiver<()>) -> Result<()> {
        let mut last_refresh = Instant::now();
        let mut failures = 0u32;
        let mut next_dns = Instant::now();
        let mut stable_since = Instant::now();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            let work = async {
                if last_refresh.elapsed() >= REFRESH {
                    if let Err(error) = self.refresh_exit().await {
                        warn!(event = "bypass_direct_unavailable", error = %format!("{error:#}"));
                    }
                    last_refresh = Instant::now();
                }
                let died = self
                    .dns
                    .iter_mut()
                    .find_map(|dns| match dns.child.try_wait() {
                        Ok(None) => None,
                        Ok(Some(status)) => Some(format!("{status}")),
                        Err(error) => Some(error.to_string()),
                    });
                if let Some(reason) = died {
                    if let Err(error) = self.stop_dns().await {
                        warn!(event = "bypass_dns_stop_failed", error = %error);
                    }
                    failures = failures.saturating_add(1);
                    let delay = retry_delay(failures, RandomState::new().hash_one(()));
                    next_dns = Instant::now() + delay;
                    warn!(event = "bypass_dns_failed", %reason, retry_ms = delay.as_millis());
                }
                if self.dns.is_empty() && Instant::now() >= next_dns {
                    match self.start_dns().await {
                        Ok(()) => {
                            stable_since = Instant::now();
                            info!(event = "bypass_dns_restarted");
                        }
                        Err(error) => {
                            if let Err(cleanup) = self.stop_dns().await {
                                warn!(event = "bypass_dns_stop_failed", error = %cleanup);
                            }
                            failures = failures.saturating_add(1);
                            let delay = retry_delay(failures, RandomState::new().hash_one(()));
                            next_dns = Instant::now() + delay;
                            warn!(event = "bypass_dns_failed", error = %format!("{error:#}"), retry_ms = delay.as_millis());
                        }
                    }
                }
                if !self.dns.is_empty() && stable_since.elapsed() >= Duration::from_secs(30) {
                    failures = 0;
                }
            };
            tokio::select! {
                biased;
                _ = &mut stop => break,
                _ = work => {}
            }
        }
        self.cleanup().await
    }

    async fn cleanup(&mut self) -> Result<()> {
        let mut results = Vec::new();
        results.push(self.stop_dns().await);
        // Правило и terminal route остаются до удаления классификатора.
        if self.nft_created {
            let result = command_output(
                Command::new("nft").args(["delete", "table", "ip", TABLE]),
                None,
            )
            .await
            .and_then(|out| {
                anyhow::ensure!(
                    out.status.success()
                        || String::from_utf8_lossy(&out.stderr)
                            .contains("No such file or directory"),
                    "удаление nft bypass: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                Ok(())
            });
            results.push(result);
        }
        if self.rule_created {
            let rule = self.rule();
            let mut args = vec!["rule", "del"];
            args.extend(rule.iter().map(String::as_str));
            results.push(cleanup_ip(&args).await);
        }
        if self.routes_created {
            results.push(
                cleanup_ip(&[
                    "route",
                    "flush",
                    "table",
                    &self.prepared.route_table.to_string(),
                ])
                .await,
            );
        }
        info!(event = "bypass_stopped");
        cleanup_result(results)
    }
}

fn retry_delay(failures: u32, jitter: u64) -> Duration {
    let ceiling = (5_000u64 * (1u64 << failures.saturating_sub(1).min(4))).min(60_000);
    Duration::from_millis(ceiling / 2 + jitter % (ceiling / 2 + 1))
}

fn valid_exit_interface(name: &str) -> bool {
    // WAN может быть VLAN (eth0.100); кавычки и управляющие символы не попадут в nft.
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:-@".contains(&c))
}

fn initial_rules(p: &PreparedBypass) -> String {
    let mut rules = format!(
        r#"create table ip {TABLE}
add set ip {TABLE} static4 {{ type ipv4_addr; flags interval; auto-merge; }}
add set ip {TABLE} dns4 {{ type ipv4_addr; }}
add set ip {TABLE} wan {{ type ifname; }}
add chain ip {TABLE} classify {{ type filter hook prerouting priority -150; policy accept; }}
add rule ip {TABLE} classify iifname "{server}" ip saddr {subnet} ip daddr @static4 meta mark set meta mark | {MARK}
add rule ip {TABLE} classify iifname "{server}" ip saddr {subnet} ip daddr @dns4 meta mark set meta mark | {MARK}
add chain ip {TABLE} guard {{ type filter hook forward priority -10; policy accept; }}
add rule ip {TABLE} guard iifname "{server}" ip saddr {subnet} meta mark & {MARK} != 0 oifname != @wan drop
add chain ip {TABLE} dns_input {{ type filter hook input priority -10; policy accept; }}
add rule ip {TABLE} dns_input ip daddr {ip} meta l4proto {{ tcp, udp }} th dport 53 iifname != "{server}" drop
add rule ip {TABLE} dns_input ip daddr {ip} meta l4proto {{ tcp, udp }} th dport 53 ip saddr != {subnet} drop
"#,
        server = p.server,
        subnet = p.subnet,
        ip = p.server_ip
    );
    if !p.config.list.prefixes.is_empty() {
        rules.push_str(&format!(
            "add element ip {TABLE} static4 {{ {} }}\n",
            p.config.list.prefixes.join(", ")
        ));
    }
    if p.masquerade {
        rules.push_str(&format!(r#"add rule ip {TABLE} guard iifname "{server}" ip saddr {subnet} meta mark & {MARK} != 0 oifname @wan accept
add rule ip {TABLE} guard iifname @wan oifname "{server}" ip daddr {subnet} ct state established,related accept
add chain ip {TABLE} nat {{ type nat hook postrouting priority 99; policy accept; }}
add rule ip {TABLE} nat ip saddr {subnet} meta mark & {MARK} != 0 oifname @wan masquerade
"#, server = p.server, subnet = p.subnet));
    }
    rules
}

struct DnsProcess {
    child: Child,
    #[cfg(unix)]
    group: crate::util::ProcessGroup,
    logs: Option<JoinHandle<()>>,
}

impl DnsProcess {
    async fn start(file: &Path) -> Result<Self> {
        let mut command = dnsmasq_command(file);
        command
            .arg("--keep-in-foreground")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        let child = command.spawn().context("запуск dnsmasq")?;
        #[cfg(unix)]
        let group = crate::util::ProcessGroup(child.id().context("PID dnsmasq")? as i32);
        let mut dns = Self {
            child,
            #[cfg(unix)]
            group,
            logs: None,
        };
        let stderr = dns.child.stderr.take().context("stderr dnsmasq")?;
        let (ready, receiver) = oneshot::channel();
        dns.logs = Some(tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            let mut ready = Some(ready);
            let mut diagnostics = std::collections::VecDeque::new();
            while let Ok(Some(line)) = lines.next_line().await {
                info!(event = "bypass_dns_log", message = %line);
                if diagnostics.len() == 8 {
                    diagnostics.pop_front();
                }
                diagnostics.push_back(line.chars().take(512).collect::<String>());
                // Баннер печатается после привязки сокетов; LC_ALL фиксирует язык.
                if line.contains("started, version") {
                    if let Some(ready) = ready.take() {
                        let _ = ready.send(Ok(()));
                    }
                }
            }
            if let Some(ready) = ready {
                let _ = ready.send(Err(diagnostics.into_iter().collect::<Vec<_>>().join("; ")));
            }
        }));
        let result: Result<()> = async {
            tokio::time::timeout(Duration::from_secs(5), receiver)
                .await
                .context("таймаут запуска dnsmasq")?
                .context("чтение диагностики dnsmasq")?
                .map_err(|stderr| anyhow::anyhow!("dnsmasq не запустился: {stderr}"))?;
            anyhow::ensure!(
                dns.child.try_wait()?.is_none(),
                "dnsmasq завершился после запуска"
            );
            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(dns),
            Err(error) => match dns.stop().await {
                Ok(()) => Err(error),
                Err(cleanup) => Err(error.context(format!("остановка dnsmasq: {cleanup:#}"))),
            },
        }
    }

    async fn stop(mut self) -> Result<()> {
        #[cfg(unix)]
        self.group.kill();
        let mut results = Vec::new();
        if let Err(error) = self.child.start_kill() {
            results.push(Err(error.into()));
        }
        results.push(
            tokio::time::timeout(Duration::from_secs(5), self.child.wait())
                .await
                .context("таймаут остановки dnsmasq")
                .and_then(|status| status.context("ожидание dnsmasq"))
                .map(|_| ()),
        );
        if let Some(logs) = self.logs.take() {
            logs.abort();
            let _ = logs.await;
        }
        cleanup_result(results)
    }
}

impl Drop for DnsProcess {
    fn drop(&mut self) {
        if let Some(logs) = &self.logs {
            logs.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes_list() {
        let list = BypassList::parse("# comment\n203.0.113.1\n203.0.113.1/32\n198.51.100.42/24 # subnet\nEXAMPLE.com.\n*.Example.org\nexample.com\n").unwrap();
        assert_eq!(list.prefixes, ["198.51.100.0/24", "203.0.113.1/32"]);
        assert_eq!(list.domains, ["*.example.org", "example.com"]);
        assert!(BypassList::parse("").unwrap().prefixes.is_empty());
    }

    #[test]
    fn rejects_invalid_and_injected_entries_with_line_number() {
        for entry in [
            "::1",
            "2001:db8::/32",
            "https://example.com",
            "999.1.1.1",
            "1.2.3.4/33",
            "a.*.example.com",
            "*example.com",
            "example..com",
            "example.com..",
            "-example.com",
            "localhost",
            "пример.рф",
            "example.com; flush ruleset",
            "example.com/4#ip#other#set",
        ] {
            let error = BypassList::parse(&format!("# header\n{entry}")).unwrap_err();
            assert!(
                format!("{error:#}").contains("строка 2"),
                "{entry}: {error:#}"
            );
        }
    }

    #[test]
    fn retry_backoff_is_bounded_and_saturates() {
        for (failures, ceiling) in [
            (1, 5_000),
            (2, 10_000),
            (4, 40_000),
            (5, 60_000),
            (u32::MAX, 60_000),
        ] {
            assert_eq!(retry_delay(failures, 0), Duration::from_millis(ceiling / 2));
            assert_eq!(
                retry_delay(failures, ceiling / 2),
                Duration::from_millis(ceiling)
            );
        }
    }

    #[test]
    fn accepts_vlan_exit_and_rejects_nft_injection() {
        assert!(valid_exit_interface("eth0.100"));
        for name in ["", "too-long-interface", "eth\"0", "eth0\n", "eth0;flush"] {
            assert!(!valid_exit_interface(name), "{name:?}");
        }
    }
}
