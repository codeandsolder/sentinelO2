//! Optional command-filter contract; implementations are admission filters, not OS sandboxes.
#![forbid(unsafe_code)]
#[cfg(feature = "shell-analysis")]
pub mod shell;

use serde_json::Value;
use std::{collections::BTreeMap, fmt::Debug};

#[derive(Debug)]
pub struct Rejection {
    pub message: String,
    pub details: BTreeMap<String, Value>,
    pub configuration_hint: Option<String>,
}
impl Rejection {
    #[must_use = "the returned rejection describes the policy decision"]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            details: BTreeMap::new(),
            configuration_hint: None,
        }
    }
    #[must_use = "the returned rejection includes the supplied diagnostic"]
    pub fn detail(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }

    #[must_use = "the returned rejection includes the configuration hint"]
    pub fn configuration_hint(mut self, hint: impl Into<String>) -> Self {
        self.configuration_hint = Some(hint.into());
        self
    }
}

/// Receives the decoded shell source before execution. Implementations should
/// not execute it. Other operation types and OS permissions are independent.
pub trait CommandPolicy: Debug + Send + Sync {
    /// # Errors
    /// Returns a structured rejection if the policy does not admit the source.
    fn check(&self, command: &str) -> Result<(), Rejection>;
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn allowed_commands(&self) -> Option<&[String]> {
        None
    }
    fn strict_shell_checks(&self) -> bool {
        false
    }
    fn allows_any(&self) -> bool {
        true
    }
}
