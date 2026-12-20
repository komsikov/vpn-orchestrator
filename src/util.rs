//! Общие хелперы: проверка интерфейсов, ping, IP forwarding.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use tokio::process::Command;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkState {
    Missing,
    Down,
    Up,
}

async fn link_state(name: &str) -> Result<LinkState> {
    let output = command_output(Command::new("ip").args(["link", "show", name]), None)
        .await
        .with_context(|| format!("ip link show {name}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("does not exist") || stderr.contains("Cannot find device") {
            return Ok(LinkState::Missing);
        }
        anyhow::bail!("ip link show {name}: {}: {}", output.status, stderr.trim());
    }
    Ok(
        if link_flags_are_up(&String::from_utf8_lossy(&output.stdout)) {
            LinkState::Up
        } else {
            LinkState::Down
        },
    )
}

pub async fn interface_is_up(name: &str) -> Result<()> {
    match link_state(name).await? {
        LinkState::Up => Ok(()),
        LinkState::Missing => anyhow::bail!("интерфейс {name} не найден"),
        LinkState::Down => anyhow::bail!("интерфейс {name} не в состоянии UP"),
    }
}

/// Общий жизненный цикл серверного и исходящего WG/AWG-интерфейсов.
pub struct QuickInterface {
    binary: &'static str,
    path: Option<std::path::PathBuf>,
    started: AtomicBool,
}

impl QuickInterface {
    pub fn new(binary: &'static str, path: Option<std::path::PathBuf>) -> Self {
        Self {
            binary,
            path,
            started: AtomicBool::new(false),
        }
    }

    pub async fn ensure(&self, name: &str) -> Result<()> {
        let state = link_state(name).await?;
        if state == LinkState::Up {
            return Ok(());
        }
        let path = self
            .path
            .as_deref()
            .with_context(|| format!("интерфейс {name} не поднят и config_path не указан"))?;
        if state == LinkState::Down {
            let output = command_output(
                Command::new("ip").args(["link", "set", "dev", name, "up"]),
                None,
            )
            .await?;
            anyhow::ensure!(
                output.status.success(),
                "ip link set {name} up: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        } else {
            // До завершения up возможна отмена с частично созданным интерфейсом.
            self.started.store(true, Ordering::Relaxed);
            self.run("up", path).await?;
        }
        interface_is_up(name).await?;
        tracing::info!(interface = name, "интерфейс поднят");
        Ok(())
    }

    pub async fn stop(&self, name: &str) -> Result<()> {
        if !self.started.load(Ordering::Relaxed) {
            return Ok(());
        }
        if let Some(path) = &self.path {
            if link_state(name).await? != LinkState::Missing {
                self.run("down", path).await?;
            }
        }
        self.started.store(false, Ordering::Relaxed);
        Ok(())
    }

    async fn run(&self, action: &str, path: &Path) -> Result<()> {
        let binary = self.binary;
        tracing::info!(binary, action, config = %path.display(), "управление интерфейсом");
        let output = command_output(Command::new(binary).arg(action).arg(path), None)
            .await
            .with_context(|| format!("{binary} {action} {}", path.display()))?;
        if !output.status.success() {
            if action == "up" {
                self.started.store(false, Ordering::Relaxed);
            }
            let reason = quick_error_reason(&String::from_utf8_lossy(&output.stderr));
            anyhow::bail!(
                "{binary} {action} {}: {}: {reason}",
                path.display(),
                output.status
            );
        }
        Ok(())
    }
}

// В stderr quick попадают команды хуков и секреты. Возвращаем только константы.
fn quick_error_reason(stderr: &str) -> &'static str {
    // wg и awg печатают причину перед общей ошибкой разбора. Сопоставляем
    // glibc и musl только в итоговой строке, пропуская сообщения о повторах.
    for line in stderr.lines().rev() {
        let endpoint_error = line.strip_suffix('\'').and_then(|s| s.split_once(": `"));
        match endpoint_error.map_or(line, |(reason, _)| reason) {
            "Name or service not known" | "Name does not resolve" => {
                return "Name or service not known"
            }
            "Temporary failure in name resolution" => {
                return "Temporary failure in name resolution"
            }
            "Try again" if endpoint_error.is_some() => {
                return "Temporary failure in name resolution"
            }
            _ => {}
        }
    }
    [
        "already exists",
        "Operation not permitted",
        "Permission denied",
        "Protocol not supported",
        "No such file or directory",
        "does not exist",
        "Configuration parsing error",
        "command not found",
    ]
    .into_iter()
    .find(|msg| stderr.contains(msg))
    .unwrap_or("ошибка команды")
}

pub async fn ping_check(interface: &str, target: &str, timeout_secs: u64) -> Result<()> {
    let timeout_str = timeout_secs.to_string();
    // -W ограничивает ожидание ответа, но не время жизни зависшей утилиты.
    // Даём ей секунду на завершение, сохраняя общий предел сетевой команды.
    let deadline = std::time::Duration::from_secs(timeout_secs.saturating_add(1).min(30));
    let output = command_output_with_timeout(
        Command::new("ping").args(["-I", interface, "-c", "1", "-W", &timeout_str, target]),
        None,
        deadline,
    )
    .await
    .with_context(|| format!("ping -I {interface} -c 1 -W {timeout_str} {target}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        anyhow::bail!(
            "ping {target} via {interface}: status={}, stderr={:?}, stdout={:?}",
            output.status,
            stderr.trim(),
            stdout.trim()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn enable_ip_forward() -> Result<()> {
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")
        .context("включение net.ipv4.ip_forward")?;
    tracing::info!("net.ipv4.ip_forward = 1");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn enable_ip_forward() -> Result<()> {
    anyhow::bail!("IP forwarding поддерживается только на Linux");
}

fn link_flags_are_up(output: &str) -> bool {
    output
        .split_once('<')
        .and_then(|(_, rest)| rest.split_once('>'))
        .is_some_and(|(flags, _)| flags.split(',').any(|flag| flag == "UP"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn quick_accepts_plain_resolver_errors_but_ignores_generic_retry_text() {
        for reason in [
            "Name or service not known",
            "Temporary failure in name resolution",
        ] {
            let stderr = format!("{reason}\nConfiguration parsing error");
            assert_eq!(super::quick_error_reason(&stderr), reason);
        }
        assert_eq!(super::quick_error_reason("Try again"), "ошибка команды");
    }

    #[test]
    fn recognizes_administratively_up_tunnels() {
        assert!(super::link_flags_are_up(
            "5: wg0: <POINTOPOINT,NOARP,UP> mtu 1420 state UNKNOWN"
        ));
        assert!(!super::link_flags_are_up(
            "5: wg0: <POINTOPOINT,NOARP,LOWER_UP> state UNKNOWN"
        ));
    }
}

/// Network mutations must not outlive cancellation or hang shutdown indefinitely.
pub async fn command_output(
    command: &mut Command,
    input: Option<&[u8]>,
) -> Result<std::process::Output> {
    command_output_with_timeout(command, input, std::time::Duration::from_secs(30)).await
}

pub(crate) async fn command_output_with_timeout(
    command: &mut Command,
    input: Option<&[u8]>,
    timeout: std::time::Duration,
) -> Result<std::process::Output> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    command
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command.spawn().context("запуск сетевой команды")?;
    #[cfg(unix)]
    let mut group = ProcessGroup(child.id().context("missing child PID")? as i32);
    let operation = async move {
        if let Some(input) = input {
            let mut stdin = child.stdin.take().context("missing stdin")?;
            stdin.write_all(input).await?;
        }
        child
            .wait_with_output()
            .await
            .context("ожидание сетевой команды")
    };
    tokio::pin!(operation);
    match tokio::time::timeout(timeout, &mut operation).await {
        Ok(result) => {
            #[cfg(unix)]
            if result.is_ok() {
                group.0 = 0;
            }
            result
        }
        Err(_) => {
            #[cfg(unix)]
            group.kill();
            #[cfg(unix)]
            let _ = operation.await;
            anyhow::bail!("сетевая команда превысила таймаут {timeout:?}")
        }
    }
}

#[cfg(unix)]
struct ProcessGroup(i32);
#[cfg(unix)]
impl ProcessGroup {
    fn kill(&self) {
        // The child was spawned in its own process group, never the service's group.
        if self.0 > 0 {
            unsafe {
                libc::kill(-self.0, libc::SIGKILL);
            }
        }
    }
}
#[cfg(unix)]
impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.kill();
    }
}

pub fn cleanup_result(results: Vec<Result<()>>) -> Result<()> {
    let errors: Vec<_> = results
        .into_iter()
        .filter_map(Result::err)
        .map(|e| format!("{e:#}"))
        .collect();
    anyhow::ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(())
}

#[cfg(all(test, unix))]
mod process_tests {
    use super::*;
    use std::time::Duration;
    #[tokio::test]
    async fn timeout_and_cancellation_stop_descendants() {
        for cancel in [false, true] {
            let path =
                std::env::temp_dir().join(format!("vpn-child-{}-{cancel}", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let child_path = path.clone();
            let task = tokio::spawn(async move {
                command_output_with_timeout(
                    Command::new("sh")
                        .args(["-c", "(sleep 1; printf leaked > \"$1\") & wait", "sh"])
                        .arg(child_path),
                    None,
                    if cancel {
                        Duration::from_secs(30)
                    } else {
                        Duration::from_millis(100)
                    },
                )
                .await
            });
            if cancel {
                tokio::time::sleep(Duration::from_millis(100)).await;
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                assert!(task
                    .await
                    .unwrap()
                    .unwrap_err()
                    .to_string()
                    .contains("таймаут"));
            }
            tokio::time::sleep(Duration::from_millis(1100)).await;
            assert!(!path.exists(), "descendant survived: {}", path.display());
        }
    }
}
