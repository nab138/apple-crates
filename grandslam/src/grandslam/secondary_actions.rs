// TODO: classify the action of AuthOutcome::SecondaryActionRequired with it.
#[allow(dead_code)]
pub enum SecondaryActionType {
    ServerDriven(String),
}

impl From<String> for SecondaryActionType {
    fn from(value: String) -> Self {
        // TODO: recognise the action URLs of the other types.
        SecondaryActionType::ServerDriven(value)
    }
}
