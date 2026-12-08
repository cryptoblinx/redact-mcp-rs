//! Thin redact tool: mask sensitive spans in messy text without an LLM.
//!
//! Agents call `redact_text` so free text can reach a cloud model only after local scrubbing.

pub mod redact;
pub mod sensitivity;
pub mod server;

pub use redact::{Redacted, redact_text};
pub use sensitivity::Level as SensitivityLevel;
pub use server::RedactServer;
