//! Управление серверным VPN-интерфейсом.
//!
//! Серверный интерфейс (например `wg0` / `awg0`) принимает VPN-клиентов.
//! Оркестратор может поднять его через `wg-quick` / `awg-quick` (если указан
//! `config_path`) или использовать уже поднятый внешним инструментом (wg-easy и т.д.).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use ipnetwork::IpNetwork;
use serde::Deserialize;
use tokio::process::Command;
use tokio::time;
use tracing::{info, warn};

use crate::config::Config;
use crate::util::{command_output, interface_is_up, QuickInterface};

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub interface: String,
    #[serde(default, rename = "type", alias = "server_type")]
    pub server_type: ServerType,
    pub subnet: IpNetwork,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    pub config_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ServerType {
    #[default]
    Wireguard,
    Amneziawg,
}

fn default_listen_port() -> u16 {
    51820
}

/// Управление серверным VPN-интерфейсом (принимает клиентов).
///
/// Если `config_path` задан — поднимает/опускает интерфейс через `wg-quick` или `awg-quick`.
/// Если нет — считает, что интерфейс управляется внешне, и только проверяет
/// что он жив и мониторит пиров.
pub struct ServerInterface {
    interface: String,
    quick: QuickInterface,
    show_binary: &'static str,
}

impl ServerInterface {
    /// Создаёт из конфига. Не поднимает интерфейс — для этого вызовите [`ServerInterface::ensure_interface`].
    pub fn new(config: &Config) -> Self {
        let (quick_binary, show_binary) = match config.server.server_type {
            ServerType::Wireguard => ("wg-quick", "wg"),
            ServerType::Amneziawg => ("awg-quick", "awg"),
        };
        Self {
            interface: config.server.interface.clone(),
            quick: QuickInterface::new(quick_binary, config.server.config_path.clone()),
            show_binary,
        }
    }

    /// Поднимает интерфейс через `wg-quick` / `awg-quick` (если задан `config_path`).
    pub async fn ensure_interface(&self) -> Result<()> {
        self.quick.ensure(&self.interface).await
    }

    /// Проверяет, что интерфейс существует и в состоянии UP.
    pub async fn check_interface_up(&self) -> Result<()> {
        interface_is_up(&self.interface).await.with_context(|| {
            format!(
                "интерфейс {} недоступен — поднимите wg-quick или проверьте конфиг",
                self.interface
            )
        })
    }

    /// Периодически логирует состояние пиров.
    pub async fn monitor_loop(&self, interval: Duration) {
        let mut ticker = time::interval(interval);
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            if let Err(e) = self.log_peers().await {
                warn!(interface = %self.interface, error = %format!("{e:#}"), "не удалось получить список пиров");
            }
        }
    }

    async fn log_peers(&self) -> Result<()> {
        // Один снимок включает и пиров без рукопожатия (timestamp = 0).
        let output = command_output(
            Command::new(self.show_binary).args(["show", &self.interface, "latest-handshakes"]),
            None,
        )
        .await
        .context("wg/awg show latest-handshakes")?;
        anyhow::ensure!(
            output.status.success(),
            "{} show latest-handshakes: {}",
            self.show_binary,
            output.status
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let (total_peers, active) = peer_counts(std::str::from_utf8(&output.stdout)?, now)?;

        info!(
            interface = %self.interface,
            peers = total_peers,
            active,
            "состояние серверного WireGuard"
        );
        Ok(())
    }

    /// Опускает интерфейс через `wg-quick` / `awg-quick` (если был поднят оркестратором).
    pub async fn teardown(&self) -> Result<()> {
        self.quick.stop(&self.interface).await
    }
}

fn peer_counts(output: &str, now: u64) -> Result<(usize, usize)> {
    let mut total = 0;
    let mut active = 0;
    for line in output.lines().filter(|l| !l.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let ts = fields
            .nth(1)
            .context("нет времени рукопожатия")?
            .parse::<u64>()
            .context("некорректное время рукопожатия")?;
        anyhow::ensure!(fields.next().is_none(), "лишние поля latest-handshakes");
        total += 1;
        if ts != 0 && now.checked_sub(ts).is_some_and(|age| age < 180) {
            active += 1;
        }
    }
    Ok((total, active))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_use_a_single_snapshot_and_ignore_future_handshakes() {
        let rows = "a 0\nb 820\nc 821\nd 1000\ne 1001\n";
        assert_eq!(peer_counts(rows, 1000).unwrap(), (5, 2));
        assert_eq!(peer_counts("", 1000).unwrap(), (0, 0));
        assert!(peer_counts("missing", 1000).is_err());
        assert!(peer_counts("peer invalid", 1000).is_err());
    }
}
