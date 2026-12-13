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
}
impl Rejection {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            details: BTreeMap::new(),
        }
    }
    pub fn detail(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}

/// Receives the decoded shell source before execution. Implementations should
/// not execute it. Other operation types and OS permissions are independent.
pub trait CommandPolicy: Debug + Send + Sync {
    fn check(&self, command: &str) -> Result<(), Rejection>;
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn allowed_commands(&self) -> Option<&[String]> {
        None
    }
    fn allows_any(&self) -> bool {
        true
    }
}
