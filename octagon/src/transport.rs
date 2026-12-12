//! The production [`Transport`]: Cuttlefish calls over a CloudKit `code/invoke`
//! on the keychain container. Build an `cloudkit::CloudKitSession` for
//! `cloudkit::KEYCHAIN`, borrow it here, and hand it to [`Cuttlefish`].

use crate::cuttlefish::Transport;
use cloudkit::CloudKitSession;

/// Routes Cuttlefish function calls through a `cloudkit` session. The
/// session must be initialised on the `cloudkit::KEYCHAIN` container (bundle
/// `com.apple.security.cuttlefish`) — that is the container Cuttlefish lives in.
pub struct CloudKitTransport<'session, 'adi, 'container>(
    pub &'session CloudKitSession<'adi, 'container>,
);

impl Transport for CloudKitTransport<'_, '_, '_> {
    async fn invoke(
        &self,
        service: &str,
        function: &str,
        request: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        self.0
            .code_function_invoke(service, function, request)
            .await
            .map_err(|error| Box::new(error) as Box<dyn std::error::Error + Send + Sync>)
    }
}
