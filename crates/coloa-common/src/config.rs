//! The configuration file, `/etc/coloa/coloa.toml`.

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use globset::Glob;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::label::Level;
use crate::subnet::Subnet;

/// Labelling files in these directories could make the system unusable.
const SYSTEM_DIRS: [&str; 11] = [
    "/usr", "/etc", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev", "/run",
];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub mode: Mode,
    pub scan: Scan,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub usb: Usb,
    #[serde(default)]
    pub network: Network,
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Only log what would be blocked.
    #[default]
    Audit,
    Enforce,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scan {
    pub paths: Vec<PathBuf>,
    /// Glob patterns of files to leave out.
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// What happens when a program opens a file of each level for reading.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub public: Action,
    pub internal: Action,
    pub confidential: Action,
    pub secret: Action,
    /// Programs that may read files whose action is [`Action::Block`].
    pub allowed_programs: Vec<PathBuf>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            public: Action::Allow,
            internal: Action::Allow,
            confidential: Action::Audit,
            secret: Action::Block,
            allowed_programs: Vec::new(),
        }
    }
}

/// What happens when a program that has read a file of each level writes to a
/// USB disk. Public files do not matter here.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Usb {
    pub internal: Action,
    pub confidential: Action,
    pub secret: Action,
}

impl Default for Usb {
    fn default() -> Self {
        Self {
            internal: Action::Audit,
            confidential: Action::Block,
            secret: Action::Block,
        }
    }
}

/// What happens when a program that has read a file of each level sends data to
/// another computer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub internal: Action,
    pub confidential: Action,
    pub secret: Action,
    /// Networks that may receive everything.
    pub allowed: Vec<Subnet>,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            internal: Action::Allow,
            confidential: Action::Audit,
            secret: Action::Block,
            allowed: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    /// Allow and log.
    Audit,
    /// Deny and log.
    Block,
}

/// A detection rule added by the administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub regex: String,
    /// Number of matches needed for the rule to apply.
    #[serde(default = "one")]
    pub min_count: NonZeroU32,
    pub level: Level,
}

fn one() -> NonZeroU32 {
    NonZeroU32::MIN
}

impl Config {
    /// Parses and validates the text of a configuration file.
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        ensure!(!self.scan.paths.is_empty(), "scan.paths is empty");
        for path in &self.scan.paths {
            check_absolute(path).context("scan.paths")?;
            check_scan_dir(path).context("scan.paths")?;
        }
        for pattern in &self.scan.exclude {
            Glob::new(pattern).context("scan.exclude")?;
        }
        for path in &self.policy.allowed_programs {
            check_absolute(path).context("policy.allowed_programs")?;
        }

        let mut names = HashSet::new();
        for rule in &self.rules {
            ensure!(!rule.name.is_empty(), "a rule has an empty name");
            ensure!(
                names.insert(&rule.name),
                "two rules are named {:?}",
                rule.name
            );
            let regex = Regex::new(&rule.regex)
                .with_context(|| format!("regex of rule {:?}", rule.name))?;
            ensure!(
                !regex.is_match(""),
                "regex of rule {:?} matches empty text, so it would match every file",
                rule.name
            );
        }
        Ok(())
    }
}

/// Fails if labelling files in this directory could break the system. Does not
/// resolve symlinks.
pub fn check_scan_dir(path: &Path) -> Result<()> {
    ensure!(path != Path::new("/"), "/ cannot be scanned");
    if let Some(dir) = SYSTEM_DIRS.iter().find(|dir| path.starts_with(dir)) {
        bail!("{} is in the system directory {dir}", path.display());
    }
    Ok(())
}

fn check_absolute(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute(),
        "{} is not an absolute path",
        path.display()
    );
    ensure!(
        !path.components().any(|part| part == Component::ParentDir),
        "{} contains \"..\"",
        path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example in docs/spec.md must stay valid.
    #[test]
    fn spec_example_parses() {
        let spec = include_str!("../../../docs/spec.md");
        let (_, rest) = spec.split_once("```toml\n").unwrap();
        let (example, _) = rest.split_once("```").unwrap();
        let config = Config::parse(example).unwrap();

        assert_eq!(config.mode, Mode::Audit);
        assert_eq!(config.scan.paths, [Path::new("/home")]);
        assert_eq!(config.policy.secret, Action::Block);
        assert_eq!(config.policy.allowed_programs.len(), 1);
        assert_eq!(config.usb, Usb::default());
        assert_eq!(config.network.confidential, Action::Audit);
        assert_eq!(config.network.secret, Action::Block);
        assert_eq!(config.network.allowed, ["10.0.0.0/8".parse().unwrap()]);
        assert_eq!(config.rules[0].name, "employee-id");
        assert_eq!(config.rules[0].min_count.get(), 5);
        assert_eq!(config.rules[0].level, Level::Internal);
    }

    #[test]
    fn missing_settings_get_the_defaults_from_the_spec() {
        let config = Config::parse(
            "scan.paths = ['/home']\n\
             [policy]\ninternal = 'audit'\n\
             [usb]\ninternal = 'block'\n\
             [[rule]]\nname = 'a'\nregex = 'a'\nlevel = 'secret'",
        )
        .unwrap();
        assert_eq!(config.mode, Mode::Audit);
        assert!(config.scan.exclude.is_empty());
        assert_eq!(
            config.policy,
            Policy {
                internal: Action::Audit,
                ..Policy::default()
            }
        );
        assert_eq!(
            config.usb,
            Usb {
                internal: Action::Block,
                ..Usb::default()
            }
        );
        assert_eq!(config.network, Network::default());
        assert_eq!(config.rules[0].min_count.get(), 1);
    }

    #[test]
    fn invalid_configs_are_rejected() {
        // Configuration, text the error must contain.
        let cases = [
            ("", "scan"),
            ("scan.paths = []", "empty"),
            ("scan.paths = ['home']", "not an absolute path"),
            ("scan.paths = ['/home/../etc']", "\"..\""),
            ("scan.paths = ['/']", "/ cannot be scanned"),
            ("scan.paths = ['//']", "/ cannot be scanned"),
            ("scan.paths = ['/home', '/etc/']", "system directory /etc"),
            ("scan.paths = ['/usr/./share']", "system directory /usr"),
            ("scan = { paths = ['/home'], exclude = ['a[']}", "exclude"),
            ("mod = 'enforce'\nscan.paths = ['/home']", "mod"),
            ("mode = 'on'\nscan.paths = ['/home']", "on"),
            ("scan = { paths = ['/home'], exlude = []}", "exlude"),
            (
                "scan.paths = ['/home']\npolicy.secrets = 'block'",
                "secrets",
            ),
            ("scan.paths = ['/home']\npolicy.secret = 'deny'", "deny"),
            ("scan.paths = ['/home']\nusb.public = 'block'", "public"),
            (
                "scan.paths = ['/home']\nnetwork.allowed = ['10.0.0.1/8']",
                "10.0.0.1/8",
            ),
            (
                "scan.paths = ['/home']\npolicy.allowed_programs = ['cat']",
                "allowed_programs",
            ),
        ];
        for (text, expected) in cases {
            let error = format!("{:#}", Config::parse(text).expect_err(text));
            assert!(error.contains(expected), "{text:?} gave: {error}");
        }
    }

    #[test]
    fn invalid_rules_are_rejected() {
        let good = "name = 'a'\nregex = 'a'\nlevel = 'secret'";
        let cases = [
            (
                "name = ''\nregex = 'a'\nlevel = 'secret'".into(),
                "empty name",
            ),
            ("name = 'a'\nregex = '('\nlevel = 'secret'".into(), "regex"),
            (
                "name = 'a'\nregex = 'x*'\nlevel = 'secret'".into(),
                "empty text",
            ),
            ("name = 'a'\nregex = 'a'\nlevel = 'top'".into(), "top"),
            ("name = 'a'\nregex = 'a'".into(), "level"),
            (format!("{good}\nmin_count = 0"), "nonzero"),
            (format!("{good}\n[[rule]]\n{good}"), "two rules"),
        ];
        for (rule, expected) in cases {
            let text = format!("scan.paths = ['/home']\n[[rule]]\n{rule}");
            let error = format!("{:#}", Config::parse(&text).expect_err(&text));
            assert!(error.contains(expected), "{text:?} gave: {error}");
        }
    }

    /// Only whole path components count, so these are not system directories.
    #[test]
    fn paths_that_only_look_like_system_directories_are_accepted() {
        Config::parse("scan.paths = ['/library', '/srv/etc', '/home/usr']").unwrap();
    }
}
