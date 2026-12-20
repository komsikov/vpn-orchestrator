//! NAT и FORWARD правила для маршрутизации трафика клиентов через upstream.
//!
//! Поддерживает два бэкенда: nftables (по умолчанию) и iptables.
//! При failover — правила пересоздаются на новый upstream-интерфейс.

use anyhow::{Context, Result};
use serde::Deserialize;
use tokio::process::Command;
use tracing::info;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct NatConfig {
    #[serde(default = "crate::config::default_true")]
    pub masquerade: bool,
    #[serde(default = "crate::config::default_true")]
    pub use_nftables: bool,
}

impl Default for NatConfig {
    fn default() -> Self {
        Self {
            masquerade: true,
            use_nftables: true,
        }
    }
}

/// Интерфейс хранится и во время установки, чтобы SIGTERM мог снять
/// частично применённые правила. Откатом маршрута и NAT управляет UpstreamManager.
pub struct NatSetup {
    server_interface: String,
    upstream_interface: Option<String>,
    server_subnet: String,
    config: NatConfig,
}

impl NatSetup {
    pub fn new(server: &str, subnet: String, config: NatConfig) -> Self {
        Self {
            server_interface: server.into(),
            upstream_interface: None,
            server_subnet: subnet,
            config,
        }
    }

    pub async fn switch_interface(&mut self, upstream: &str) -> Result<()> {
        if !self.config.masquerade {
            return Ok(());
        }
        if self.config.use_nftables {
            let replace = check_nft_table().await?;
            let script = nftables_script(
                &self.server_interface,
                upstream,
                &self.server_subnet,
                replace,
            );
            self.upstream_interface = Some(upstream.into());
            run_nft(&script).await?;
        } else {
            if self
                .upstream_interface
                .as_deref()
                .is_some_and(|old| old != upstream)
            {
                self.cleanup().await?;
            }
            self.upstream_interface = Some(upstream.into());
            // Убираем только свои остатки после аварийного останова.
            self.remove_iptables(upstream).await?;
            for rule in iptables_rules(&self.server_interface, upstream, &self.server_subnet, "-A")
            {
                run_iptables(&rule).await?;
            }
        }
        info!(server_if = %self.server_interface, upstream_if = upstream, subnet = %self.server_subnet,
              "NAT и FORWARD правила применены");
        Ok(())
    }

    async fn remove_iptables(&self, upstream: &str) -> Result<()> {
        let mut results = Vec::new();
        for rule in iptables_rules(&self.server_interface, upstream, &self.server_subnet, "-D") {
            results.push(run_iptables(&rule).await);
        }
        crate::util::cleanup_result(results)
    }

    pub async fn cleanup(&mut self) -> Result<()> {
        let Some(upstream) = &self.upstream_interface else {
            return Ok(());
        };
        if self.config.use_nftables {
            if check_nft_table().await? {
                nft_delete_table().await?;
            }
        } else {
            self.remove_iptables(upstream).await?;
        }
        self.upstream_interface = None;
        Ok(())
    }
}

/// Одного имени таблицы недостаточно для подтверждения владения.
pub async fn check_nft_table() -> Result<bool> {
    let output = crate::util::command_output(
        Command::new("nft").args(["list", "table", "ip", "vpn_orchestrator_nat"]),
        None,
    )
    .await
    .context("nft list table")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such file or directory") {
            return Ok(false);
        }
        anyhow::bail!("nft list table: {}", stderr.trim());
    }
    anyhow::ensure!(
        nft_table_owned(&String::from_utf8_lossy(&output.stdout)),
        "таблица nft vpn_orchestrator_nat уже существует без метки vpn-orchestrator"
    );
    Ok(true)
}

fn nft_table_owned(table: &str) -> bool {
    // Комментарий отдельного правила не подтверждает владение всей таблицей.
    table
        .split_once('{')
        .and_then(|(_, body)| body.trim_start().lines().next())
        .is_some_and(|line| line.trim_end_matches(';').trim() == r#"comment "vpn-orchestrator""#)
}

/// Генерирует nftables-скрипт для NAT и FORWARD правил.
fn nftables_script(server: &str, upstream: &str, subnet: &str, replace: bool) -> String {
    // Удаление прежней таблицы и создание новой входят в одну транзакцию nft.
    let delete = if replace {
        "delete table ip vpn_orchestrator_nat\n"
    } else {
        ""
    };
    format!(
        r#"{delete}create table ip vpn_orchestrator_nat {{
    comment "vpn-orchestrator"
    chain forward {{
        type filter hook forward priority 0; policy accept;
        iifname "{server}" oifname "{upstream}" accept
        iifname "{upstream}" oifname "{server}" ct state established,related accept
    }}
    chain postrouting {{
        type nat hook postrouting priority 100; policy accept;
        ip saddr {subnet} oifname "{upstream}" masquerade
    }}
}}
"#,
    )
}

/// Генерирует список iptables-правил (action: "-A" — добавить, "-D" — удалить).
fn iptables_rules(server: &str, upstream: &str, subnet: &str, action: &str) -> Vec<Vec<String>> {
    let mut rules = vec![
        vec![
            action.into(),
            "FORWARD".into(),
            "-i".into(),
            server.into(),
            "-o".into(),
            upstream.into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
        vec![
            action.into(),
            "FORWARD".into(),
            "-i".into(),
            upstream.into(),
            "-o".into(),
            server.into(),
            "-m".into(),
            "conntrack".into(),
            "--ctstate".into(),
            "RELATED,ESTABLISHED".into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
        vec![
            "-t".into(),
            "nat".into(),
            action.into(),
            "POSTROUTING".into(),
            "-s".into(),
            subnet.into(),
            "-o".into(),
            upstream.into(),
            "-j".into(),
            "MASQUERADE".into(),
        ],
    ];
    for rule in &mut rules {
        let jump = rule.len() - 2;
        rule.splice(
            jump..jump,
            ["-m", "comment", "--comment", "vpn-orchestrator"].map(String::from),
        );
    }
    rules
}

async fn nft_delete_table() -> Result<()> {
    let output = crate::util::command_output(
        Command::new("nft").args(["delete", "table", "ip", "vpn_orchestrator_nat"]),
        None,
    )
    .await
    .context("nft delete table")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such file or directory") {
            return Ok(());
        }
        anyhow::bail!("nft delete table: {}", stderr.trim());
    }
    Ok(())
}

async fn run_nft(script: &str) -> Result<()> {
    let output = crate::util::command_output(
        Command::new("nft").args(["-f", "-"]),
        Some(script.as_bytes()),
    )
    .await?;
    anyhow::ensure!(
        output.status.success(),
        "nft: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

async fn run_iptables(args: &[String]) -> Result<()> {
    let display = args.join(" ");
    let output = crate::util::command_output(Command::new("iptables").args(args), None)
        .await
        .with_context(|| format!("iptables {display}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if args.iter().any(|arg| arg == "-D")
            && stderr.contains("Bad rule (does a matching rule exist in that chain?)")
        {
            return Ok(());
        }
        anyhow::bail!("iptables {display}: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_nat_stays_disabled_after_switch_and_cleanup() {
        let mut nat = NatSetup::new(
            "wg0",
            "10.8.0.0/24".into(),
            NatConfig {
                masquerade: false,
                use_nftables: true,
            },
        );
        nat.switch_interface("wg1").await.unwrap();
        nat.switch_interface("wg2").await.unwrap();
        nat.cleanup().await.unwrap();
        assert!(nat.upstream_interface.is_none());
    }

    #[test]
    fn nft_ownership_requires_a_table_comment() {
        let listing =
            "table ip vpn_orchestrator_nat {\n  comment \"vpn-orchestrator\"\n chain forward {}\n}";
        assert!(nft_table_owned(listing));
        assert!(!nft_table_owned(
            "table ip vpn_orchestrator_nat {\n chain custom {\n comment \"vpn-orchestrator\"\n}\n}"
        ));
    }

    #[test]
    fn nftables_script_contains_all_rules() {
        let script = nftables_script("wg0", "wg1", "10.8.0.0/24", false);
        assert!(script.contains("vpn_orchestrator_nat"));
        assert!(script.contains(r#"iifname "wg0" oifname "wg1" accept"#));
        assert!(
            script.contains(r#"iifname "wg1" oifname "wg0" ct state established,related accept"#)
        );
        assert!(script.contains(r#"ip saddr 10.8.0.0/24 oifname "wg1" masquerade"#));
    }

    #[test]
    fn iptables_rules_apply_has_three_rules() {
        let rules = iptables_rules("wg0", "wg1", "10.8.0.0/24", "-A");
        assert_eq!(rules.len(), 3);
        assert!(rules[0].contains(&"-A".to_string()));
        assert!(rules[0].contains(&"wg0".to_string()));
        assert!(rules[2].contains(&"MASQUERADE".to_string()));
    }

    #[test]
    fn iptables_rules_delete_uses_d_flag() {
        let rules = iptables_rules("wg0", "wg1", "10.8.0.0/24", "-D");
        assert!(rules[0].contains(&"-D".to_string()));
        assert!(rules[1].contains(&"-D".to_string()));
        assert!(rules[2].contains(&"-D".to_string()));
    }

    #[test]
    fn iptables_rules_apply_and_delete_mirror() {
        let apply = iptables_rules("wg0", "wg1", "10.8.0.0/24", "-A");
        let delete = iptables_rules("wg0", "wg1", "10.8.0.0/24", "-D");
        for (a, d) in apply.iter().zip(delete.iter()) {
            assert_eq!(a.len(), d.len());
        }
    }
}
