//! Agent Raft sensitivity ceiling — which mask classes run.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Public = 0,
    Internal = 1,
    Restricted = 2,
}

impl Level {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "internal" => Ok(Self::Internal),
            "restricted" => Ok(Self::Restricted),
            _ => Err("RAFT_SENSITIVITY_CEILING must be public|internal|restricted".into()),
        }
    }

    /// Host ceiling from the environment. Default: internal.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("RAFT_SENSITIVITY_CEILING") {
            Ok(v) if !v.trim().is_empty() => Self::parse(&v),
            _ => Ok(Self::Internal),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Restricted => "restricted",
        }
    }

    /// `public` also masks UUIDs; `internal`/`restricted` keep UUIDs for CRM-style refs.
    pub fn mask_uuids(self) -> bool {
        matches!(self, Self::Public)
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ceiling() {
        assert_eq!(Level::parse("PUBLIC").unwrap(), Level::Public);
        assert!(Level::parse("nope").is_err());
    }
}
