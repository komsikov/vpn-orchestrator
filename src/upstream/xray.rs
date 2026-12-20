//! Адаптер Xray / 3x-ui.
//!
//! Запускает `xray run -config <path>` как дочерний процесс.
//! Xray создаёт TUN-интерфейс, через который идёт трафик.
//! При падении процесса — оркестратор перезапускает его при следующей
//! попытке активации.

use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio::time;
use tracing::{info, warn};

use crate::config::UpstreamConfig;
use crate::util::ping_check;

/// Адаптер для Xray / 3x-ui: запускает xray как дочерний процесс с TUN-интерфейсом.
pub struct XrayUpstream {
    name: String,
    interface: String,
    config_path: Option<PathBuf>,
    health_target: String,
    health_timeout: u64,
    health_check_interval: u64,
    failover_threshold: u32,
    child: Mutex<Option<XrayProcess>>,
}

impl XrayUpstream {
    pub fn new(config: &UpstreamConfig) -> Result<Self> {
        Ok(Self {
            name: config.name.clone(),
            interface: config.interface.clone(),
            config_path: config.config_path.clone(),
            health_target: config.health_check_target.clone(),
            health_timeout: config.health_check_timeout,
            health_check_interval: config.health_check_interval,
            failover_threshold: config.failover_threshold,
            child: Mutex::new(None),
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
        let previous = {
            let mut guard = self.child.lock().unwrap();
            let status = match guard.as_mut() {
                Some(process) => match process.child.try_wait().context("проверка процесса xray")?
                {
                    Some(status) => Some(status),
                    None => return Ok(()),
                },
                None => None,
            };
            guard.take().zip(status)
        };
        if let Some((process, status)) = previous {
            process.log_exit(&self.name, status).await;
        }

        let Some(config_path) = &self.config_path else {
            return Ok(()); // предполагаем, что xray уже запущен внешне
        };

        let process = XrayProcess::spawn(config_path)?;
        // Shutdown должен дождаться процесса и читателя даже при отмене recovery task.
        *self.child.lock().unwrap() = Some(process);

        // Даём xray время на поднятие TUN-интерфейса.
        time::sleep(Duration::from_secs(2)).await;

        let exited = {
            let mut guard = self.child.lock().unwrap();
            let status = guard
                .as_mut()
                .context("процесс xray остановлен во время запуска")?
                .child
                .try_wait()
                .context("проверка запуска xray")?;
            status.and_then(|status| guard.take().map(|process| (process, status)))
        };
        if let Some((process, status)) = exited {
            process.log_exit(&self.name, status).await;
            anyhow::bail!("xray завершился преждевременно: {status}");
        }
        info!(upstream = %self.name, interface = %self.interface, "xray запущен");
        Ok(())
    }

    pub async fn stop(&self) -> Result<()> {
        let process = self.child.lock().unwrap().take();
        if let Some(process) = process {
            process.stop().await?;
            info!(upstream = %self.name, "xray остановлен");
        }
        Ok(())
    }

    fn check_process(&self) -> Result<()> {
        let mut guard = self.child.lock().unwrap();
        if let Some(process) = guard.as_mut() {
            match process.child.try_wait() {
                Ok(Some(status)) => anyhow::bail!("xray process exited: {status}"),
                Ok(None) => {}
                Err(e) => anyhow::bail!("xray process check: {e}"),
            }
        } else if self.config_path.is_some() {
            anyhow::bail!("управляемый процесс xray не запущен");
        }
        Ok(())
    }

    pub async fn health_check(&self) -> Result<()> {
        self.check_process()?;
        ping_check(&self.interface, &self.health_target, self.health_timeout)
            .await
            .map(|_| ())
    }
}

struct XrayProcess {
    child: Child,
    output: JoinHandle<OutputDiagnostics>,
}

impl XrayProcess {
    fn spawn(config_path: &Path) -> Result<Self> {
        // Xray выводит ошибку запуска и в stdout (fmt.Println в main/run.go).
        let mut child = Command::new("xray")
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .arg("run")
            .arg("-config")
            .arg(config_path)
            .spawn()
            .context("запуск xray")?;
        let stdout = child.stdout.take().context("stdout xray")?;
        let stderr = child.stderr.take().context("stderr xray")?;
        let output = tokio::spawn(async move {
            let (stdout, stderr) = tokio::join!(scan_output(stdout), scan_output(stderr));
            OutputDiagnostics {
                reason: stdout.reason.max(stderr.reason),
                truncated: stdout.truncated || stderr.truncated,
            }
        });
        Ok(Self { child, output })
    }

    async fn log_exit(mut self, upstream: &str, status: ExitStatus) {
        let diagnostics = match time::timeout(Duration::from_millis(250), &mut self.output).await {
            Ok(Ok(diagnostics)) => Some(diagnostics),
            Ok(Err(_)) => None,
            Err(_) => {
                self.cancel_output().await;
                None
            }
        };
        warn!(
            event = "xray_process_exited",
            upstream,
            status = %status,
            reason = diagnostics.map_or("output_unavailable", |output| output.reason.as_str()),
            output_truncated = diagnostics.is_none_or(|output| output.truncated),
            "процесс Xray завершился"
        );
    }

    async fn stop(mut self) -> Result<()> {
        let result = match self.child.start_kill().context("остановка xray") {
            Ok(()) => time::timeout(Duration::from_secs(5), self.child.wait())
                .await
                .context("таймаут остановки xray")
                .and_then(|status| status.context("ожидание xray"))
                .map(|_| ()),
            Err(error) => Err(error),
        };
        self.cancel_output().await;
        result
    }

    async fn cancel_output(&mut self) {
        self.output.abort();
        let _ = (&mut self.output).await;
    }
}

impl Drop for XrayProcess {
    fn drop(&mut self) {
        self.output.abort();
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum ExitReason {
    #[default]
    NoOutput,
    UnrecognizedOutput,
    StartFailed,
    ServerCreationFailed,
    ConfigLoadFailed,
    RpFilterReadOnly,
}

const MARKERS: &[(ExitReason, &[u8])] = &[
    (
        ExitReason::RpFilterReadOnly,
        b"rp_filter: read-only file system",
    ),
    (
        ExitReason::ConfigLoadFailed,
        b"failed to load config files:",
    ),
    (ExitReason::ServerCreationFailed, b"failed to create server"),
    (ExitReason::StartFailed, b"Failed to start:"),
];

impl ExitReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::NoOutput => "no_output",
            Self::UnrecognizedOutput => "unrecognized_output",
            Self::StartFailed => "start_failed",
            Self::ServerCreationFailed => "server_creation_failed",
            Self::ConfigLoadFailed => "config_load_failed",
            Self::RpFilterReadOnly => "rp_filter_read_only",
        }
    }
}

#[derive(Clone, Copy, Default)]
struct OutputDiagnostics {
    reason: ExitReason,
    truncated: bool,
}

async fn scan_output(mut stream: impl AsyncRead + Unpin) -> OutputDiagnostics {
    const OVERLAP: usize = b"rp_filter: read-only file system".len() - 1;
    let mut buf = [0; 4096 + OVERLAP];
    let mut retained = 0;
    let mut diagnostics = OutputDiagnostics::default();
    loop {
        let read = match stream.read(&mut buf[retained..]).await {
            Ok(0) => return diagnostics,
            Ok(read) => read,
            Err(_) => {
                diagnostics.truncated = true;
                return diagnostics;
            }
        };
        let end = retained + read;
        diagnostics.reason = diagnostics.reason.max(ExitReason::UnrecognizedOutput);
        for &(reason, marker) in MARKERS {
            if reason <= diagnostics.reason {
                break;
            }
            if buf[..end]
                .windows(marker.len())
                .any(|bytes| bytes == marker)
            {
                diagnostics.reason = reason;
                break;
            }
        }
        // Оставляем только границу блока, чтобы найти маркер на стыке чтений.
        retained = end.min(OVERLAP);
        buf.copy_within(end - retained..end, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_xray_without_child_is_not_ready() {
        let config: UpstreamConfig =
            toml::from_str("name='test'\ntype='xray'\ninterface='tun0'\nconfig_path='xray.json'")
                .unwrap();
        let upstream = XrayUpstream::new(&config).unwrap();
        let err = upstream.check_process().unwrap_err();
        assert!(err.to_string().contains("не запущен"));
    }

    #[tokio::test]
    async fn classifies_large_binary_output_with_a_marker_across_reads() {
        let mut output = b"Failed to start: failed to create server > ".to_vec();
        output.resize(4095, 0xff);
        output.extend_from_slice(b"rp_filter: read-only file system");
        output.resize(256 * 1024, b'x');

        for (bytes, reason) in [
            (output.as_slice(), "rp_filter_read_only"),
            (
                b"Failed to start: failed to load config files:",
                "config_load_failed",
            ),
            (b"\0\xffunrecognized\x1b", "unrecognized_output"),
            (b"", "no_output"),
        ] {
            let result = scan_output(bytes).await;
            assert_eq!(result.reason.as_str(), reason);
            assert!(!result.truncated);
        }
    }
}
