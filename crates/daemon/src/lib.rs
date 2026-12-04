//! Long-lived background daemon, sole SQLite writer, scheduler, and lease manager.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod background;
pub mod control;
pub mod error;
pub mod flows;
pub mod ipc_handler;
pub mod leases;
pub mod service;
pub mod state;

pub use agy_proxy_core as core;
pub use agy_proxy_web_ui::{TailscaleInfo, detect_tailscale};
pub use error::{DaemonError, DaemonResult};
pub use ipc_handler::DaemonIpcHandler;
pub use leases::{DisconnectReleaseReport, LeaseManager, SessionLockEntry};
pub use service::{DaemonConfig, DaemonHandle, DaemonService};
pub use state::{BackgroundAgySemaphore, DaemonState};
