use crate::backoff::RestartBackoff;
use crate::health::HealthCheck;
use crate::stats::ServiceWatchdogStats;
use crate::{CommandWatchdog, CommandWatchdogOptions, Recovery};
use log::{debug, error, info, log, warn};
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::time::{Instant, interval, timeout};
use tokio_util::sync::CancellationToken;

/// Configuration for the service watchdog
#[derive(Debug, Clone)]
pub struct ServiceWatchdogOptions {
    /// How often to check service health
    pub health_check_interval: Duration,
    /// How many consecutive health check failures before restarting
    pub health_check_failure_threshold: u32,
    /// How many consecutive health check failures before the service is reported unhealthy.
    /// One passing check reports it healthy again. A service that is not running, or a new run
    /// that has not passed a check yet, is reported unhealthy at once. 0 and 1 both report the
    /// first failure (default: 1)
    pub health_check_unhealthy_threshold: u32,
    /// How long to wait before starting health checks after a restart
    pub initial_startup_delay: Duration,
    /// Options for the command watchdog
    pub command_options: CommandWatchdogOptions,
}

impl Default for ServiceWatchdogOptions {
    fn default() -> Self {
        Self {
            health_check_interval: Duration::from_secs(10),
            health_check_failure_threshold: 3,
            health_check_unhealthy_threshold: 1,
            initial_startup_delay: Duration::from_secs(5),
            command_options: CommandWatchdogOptions::default(),
        }
    }
}

/// The health loop's settings: the service's options less the command watchdog's own.
#[derive(Debug, Clone, Copy)]
struct HealthLoopOptions {
    health_check_interval: Duration,
    failure_threshold: u32,
    unhealthy_threshold: u32,
    initial_startup_delay: Duration,
    /// How long the service has to pass its checks before its earlier failures stop counting
    reset_after: Duration,
}

/// Service watchdog that monitors the health of a service and restarts it when necessary
#[derive(Debug)]
pub struct ServiceWatchdog {
    /// The underlying command watchdog
    command_watchdog: CommandWatchdog,
    /// Statistics about the service
    stats: Arc<ServiceWatchdogStats>,
    /// Cancellation token for shutdown
    shutdown_token: CancellationToken,
    /// Channel to track and notify of health status changes
    health_status: watch::Sender<bool>,
    /// Receiver for the current health status
    health_receiver: watch::Receiver<bool>,
}

impl ServiceWatchdog {
    /// Starts a service and continuously monitors its health.
    /// When the health checks fail, it will restart the service using the command watchdog.
    ///
    /// # Arguments
    /// * `command` - The command to run the service.
    /// * `health_checker` - The health checker to monitor the service.
    pub fn start<H: HealthCheck>(command: Command, health_checker: H) -> Self {
        Self::start_with_opt(command, health_checker, ServiceWatchdogOptions::default())
    }

    /// Starts a service with custom configuration and continuously monitors its health.
    /// When the health checks fail, it will restart the service using the command watchdog.
    ///
    /// # Arguments
    /// * `command` - The command to run the service.
    /// * `health_checker` - The health checker to monitor the service.
    /// * `config` - The configuration for the service watchdog.
    pub fn start_with_opt<H: HealthCheck>(
        command: Command,
        health_checker: H,
        opt: ServiceWatchdogOptions,
    ) -> Self {
        let ServiceWatchdogOptions {
            health_check_interval,
            health_check_failure_threshold,
            health_check_unhealthy_threshold,
            initial_startup_delay,
            command_options,
        } = opt;
        let reset_after = RestartBackoff::new(
            command_options.restart_interval,
            command_options.max_restart_interval,
        )
        .reset_after();
        let command_watchdog = CommandWatchdog::start_with_recovery(
            command,
            command_options,
            Recovery::PassesHealthChecks,
        );
        let stats = Arc::new(ServiceWatchdogStats::default());
        let shutdown_token = CancellationToken::new();
        let (health_status, health_receiver) = watch::channel(false);

        let mut watchdog = Self {
            command_watchdog,
            stats: Arc::clone(&stats),
            shutdown_token,
            health_status,
            health_receiver,
        };

        // Start the health check monitoring in a background task
        // We don't need to keep the health checker in the struct since it's only used here
        watchdog.spawn(
            health_checker,
            HealthLoopOptions {
                health_check_interval,
                failure_threshold: health_check_failure_threshold,
                unhealthy_threshold: health_check_unhealthy_threshold,
                initial_startup_delay,
                reset_after,
            },
        );
        watchdog
    }

    // Spawn the health monitoring task
    fn spawn<H: HealthCheck>(&mut self, health_checker: H, opt: HealthLoopOptions) {
        let monitor = HealthMonitor {
            health_checker,
            opt,
            command_watchdog: self.command_watchdog.clone(),
            stats: Arc::clone(&self.stats),
            health_status: self.health_status.clone(),
            consecutive_failures: 0,
            healthy_since: None,
            checked_run: 0,
        };
        tokio::spawn(monitor.run(self.shutdown_token.clone()));
    }

    /// Wait until the service becomes healthy or the timeout elapses
    ///
    /// # Arguments
    /// * `wait_timeout` - Maximum duration to wait for the service to become healthy
    ///
    /// # Errors
    /// Returns `tokio::time::error::Elapsed` if the service did not become healthy within
    /// `wait_timeout`.
    pub async fn wait_for_healthy(
        &self,
        wait_timeout: Duration,
    ) -> Result<(), tokio::time::error::Elapsed> {
        let mut receiver = self.health_receiver.clone();
        timeout(wait_timeout, async move {
            receiver.mark_unchanged();
            loop {
                // Wait for the next change
                if receiver.changed().await.is_ok() && *receiver.borrow() {
                    return;
                }
            }
        })
        .await
    }

    /// Whether the service is reported healthy: after a passing check, until it fails
    /// `health_check_unhealthy_threshold` checks in a row, stops running, or is restarted
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        *self.health_receiver.borrow()
    }

    /// Get the underlying command watchdog
    #[must_use]
    pub fn command_watchdog(&self) -> &CommandWatchdog {
        &self.command_watchdog
    }

    /// Request a manual restart of the service
    ///
    /// # Errors
    /// Returns the channel's `SendError` when the command watchdog's supervising task has already
    /// stopped, so no restart can be delivered.
    pub async fn restart(&self) -> Result<(), tokio::sync::mpsc::error::SendError<()>> {
        info!("Manual restart requested for service");
        self.command_watchdog.restart().await
    }

    /// Gets the number of times the process has been started
    #[must_use]
    pub fn start_counter(&self) -> usize {
        self.command_watchdog.start_counter()
    }

    /// Gets the last exit code of the subprocess
    #[must_use]
    pub fn last_exit_code(&self) -> i32 {
        self.command_watchdog.last_exit_code()
    }

    /// Gets how many times in a row the service has failed: exited, failed to start, or been
    /// restarted for failing its health checks. It drops to 0 once the service passes its health
    /// checks for `max_restart_interval`.
    #[must_use]
    pub fn consecutive_failures(&self) -> u32 {
        self.command_watchdog.consecutive_failures()
    }

    /// Get the total number of health checks performed
    #[must_use]
    pub fn health_checks(&self) -> usize {
        self.stats.health_checks()
    }

    /// Get the total number of failed health checks
    #[must_use]
    pub fn failed_health_checks(&self) -> usize {
        self.stats.failed_health_checks()
    }
}

/// The health loop: checks the service, reports what it finds, and asks the command watchdog to
/// restart it after too many failed checks in a row.
struct HealthMonitor<H> {
    health_checker: H,
    opt: HealthLoopOptions,
    command_watchdog: CommandWatchdog,
    stats: Arc<ServiceWatchdogStats>,
    health_status: watch::Sender<bool>,
    /// Failed checks in a row in the current run
    consecutive_failures: u32,
    /// When the current run of passing health checks began
    healthy_since: Option<Instant>,
    /// The run of the process the counts above are about
    checked_run: usize,
}

impl<H: HealthCheck> HealthMonitor<H> {
    async fn run(mut self, shutdown_token: CancellationToken) {
        let program_name = self.command_watchdog.program_name.clone();
        // Wait initial startup delay
        tokio::time::sleep(self.opt.initial_startup_delay).await;
        info!(
            "Starting health checks watchdog for '{program_name}' in {:?}",
            self.opt.initial_startup_delay
        );

        let mut check_interval = interval(self.opt.health_check_interval);
        // Skip the first tick which happens immediately
        check_interval.tick().await;
        self.checked_run = self.command_watchdog.start_counter();

        loop {
            tokio::select! {
                () = shutdown_token.cancelled() => {
                    info!("Service watchdog for '{program_name}' shutting down");
                    break;
                }
                _ = check_interval.tick() => self.check().await,
            }
        }
    }

    /// One tick of the loop: checks the service if it is running, and restarts it once it has
    /// failed `failure_threshold` checks in a row.
    async fn check(&mut self) {
        // A restart can fall between two checks. A new run starts afresh either way, and is
        // unhealthy until it passes a check.
        let run = self.command_watchdog.start_counter();
        if run != self.checked_run {
            self.checked_run = run;
            self.consecutive_failures = 0;
            self.healthy_since = None;
            broadcast_health(&self.health_status, false);
        }
        if !self.command_watchdog.is_running() {
            // The command watchdog is between runs and starts the next one at its own pace. A
            // failed check here would only ask to restart a process that is not running.
            debug!(
                "Service '{}' is not running; skipping its health check",
                self.command_watchdog.program_name
            );
            broadcast_health(&self.health_status, false);
            return;
        }

        // Increment health checks counter and perform health check
        self.stats.increment_health_checks();
        match self.health_checker.check_health().await {
            Ok(()) => self.passed(),
            Err(e) => self.failed(&*e),
        }

        if self.consecutive_failures >= self.opt.failure_threshold {
            self.restart().await;
        }
    }

    fn passed(&mut self) {
        let program_name = &self.command_watchdog.program_name;
        broadcast_health(&self.health_status, true);

        if self.consecutive_failures > 0 {
            log!(
                if self.consecutive_failures < self.opt.failure_threshold / 2 {
                    log::Level::Debug
                } else {
                    log::Level::Info
                },
                "Service '{program_name}' health restored after {} failures",
                self.consecutive_failures
            );
        }
        self.consecutive_failures = 0;

        let since = *self.healthy_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= self.opt.reset_after {
            let forgotten = self.command_watchdog.reset_failures();
            if forgotten > 0 {
                info!(
                    "Service '{program_name}' has been healthy for {}s; its {forgotten} earlier \
                     failure(s) no longer count",
                    since.elapsed().as_secs()
                );
            }
        }
    }

    fn failed(&mut self, error: &(dyn std::error::Error + Send + Sync)) {
        self.healthy_since = None;

        self.stats.increment_failed_health_checks();
        self.consecutive_failures += 1;

        // One slow or failed check under load is not an outage
        if self.consecutive_failures >= self.opt.unhealthy_threshold {
            let was_healthy = self.health_status.send_replace(false);
            if was_healthy {
                warn!(
                    "Service '{}' failed {} health checks in a row; reporting it unhealthy",
                    self.command_watchdog.program_name, self.consecutive_failures
                );
            }
        }

        log!(
            if self.consecutive_failures < self.opt.failure_threshold / 2 {
                log::Level::Debug
            } else {
                log::Level::Warn
            },
            "Service '{}' health check failed: {error} (consecutive failures: {}/{})",
            self.command_watchdog.program_name,
            self.consecutive_failures,
            self.opt.failure_threshold
        );
    }

    async fn restart(&mut self) {
        warn!(
            "Service '{}' is unhealthy, restarting after {} consecutive failures",
            self.command_watchdog.program_name, self.consecutive_failures
        );

        // Counted before the restart, so the command watchdog paces it
        self.command_watchdog.record_failure();
        match self.command_watchdog.restart().await {
            Ok(()) => {
                info!("Service process restart requested");

                // Wait for initial startup before checking health again
                tokio::time::sleep(self.opt.initial_startup_delay).await;
                self.consecutive_failures = 0;
            }
            Err(e) => {
                error!("Failed to send restart signal: {e}");
            }
        }
    }
}

/// Tells `is_healthy` and `wait_for_healthy` what the latest health check found.
fn broadcast_health(health_status: &watch::Sender<bool>, healthy: bool) {
    if let Err(e) = health_status.send(healthy) {
        warn!("Failed to broadcast health status: {e}");
    }
}

impl Drop for ServiceWatchdog {
    fn drop(&mut self) {
        debug!("Service watchdog dropping, terminating process");
        self.shutdown_token.cancel();
    }
}
