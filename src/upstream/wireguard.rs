//! Адаптер WireGuard и AmneziaWG.
//!
//! Оба протокола используют одинаковый интерфейс командной строки
//! (`wg-quick` / `awg-quick`), отличаясь только бинарником.
//!
//! Важно: upstream-конфиги должны содержать `Table = off`, чтобы
//! `wg-quick` не перехватывал default route — маршрутизацией управляет
//! оркестратор.

use std::time::Duration;

use anyhow::Result;

use crate::config::UpstreamConfig;
use crate::util::{ping_check, QuickInterface};

/// Универсальный адаптер для WireGuard и AmneziaWG (оба используют wg-quick / awg-quick).
pub struct WgUpstream {
    name: String,
    interface: String,
    quick: QuickInterface,
    health_target: String,
    health_timeout: u64,
    health_check_interval: u64,
    failover_threshold: u32,
}

impl WgUpstream {
    pub fn new(config: &UpstreamConfig, quick_binary: &'static str) -> Result<Self> {
        Ok(Self {
            name: config.name.clone(),
            interface: config.interface.clone(),
            quick: QuickInterface::new(quick_binary, config.config_path.clone()),
            health_target: config.health_check_target.clone(),
            health_timeout: config.health_check_timeout,
            health_check_interval: config.health_check_interval,
            failover_threshold: config.failover_threshold,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    pub fn health_check_interval(&self) -> Duration {
        Duration::from_secs(self.health_check_interval)
    }

    pub fn failover_threshold(&self) -> u32 {
        self.failover_threshold
    }

    pub async fn start(&self) -> Result<()> {
        self.quick.ensure(&self.interface).await
    }

    pub async fn stop(&self) -> Result<()> {
        self.quick.stop(&self.interface).await
    }

    pub async fn health_check(&self) -> Result<()> {
        ping_check(&self.interface, &self.health_target, self.health_timeout)
            .await
            .map(|_| ())
    }
}
