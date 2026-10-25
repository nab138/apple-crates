use crate::AppToken;
use serde::{Deserialize, Serialize};

/// GrandSlam's password-equivalent token.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PasswordEquivalentToken(String);

impl From<String> for PasswordEquivalentToken {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl AsRef<str> for PasswordEquivalentToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AppToken for PasswordEquivalentToken {
    const APP_TOKEN_IDENTIFIER: &'static str = "com.apple.gs.idms.pet";
}
