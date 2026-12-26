//! Types shared by the Coloa daemon, scanner and command line tool.

pub mod config;
pub mod file;
pub mod label;
pub mod status;
pub mod subnet;
pub mod walk;

pub const CONFIG_PATH: &str = "/etc/coloa/coloa.toml";
pub const STATUS_PATH: &str = "/run/coloa/status.json";
pub const LOG_PATH: &str = "/var/log/coloa/events.jsonl";
