use adi::{ADIAccount, ADIProvisioningSession, ADIProxy, ADIResult};
use grandslam::bundle_information::AKD_BUNDLE_INFORMATION;
use grandslam::http_session::{AnisetteHTTPSession, BasicHTTPSession, HTTPSession};
use grandslam::url_bag::URLBagV1;
use grandslam::{
    AccountIdentifier, AuthError, AuthenticateError, LoginCredential, LoginPurpose,
    ProvisioningError, SyncError,
};
use plist::{Dictionary, Value};
use std::cell::Cell;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Default)]
struct MockADI {
    starts: Cell<u32>,
    ends: Cell<u32>,
    destroys: Cell<u32>,
    otps: Cell<u32>,
    syncs: Cell<u32>,
    routing: Cell<u64>,
    fail_sync: Cell<bool>,
    amd_provisioned: Cell<bool>,
}
impl ADIProxy for MockADI {
    fn is_machine_provisioned(&self, id: i64) -> ADIResult<bool> {
        Ok((id == -2 && (self.ends.get() > 0 || self.otps.get() > 0))
            || (id == -1 && self.amd_provisioned.get()))
    }
    fn start_provisioning(
        &self,
        _: i64,
        spim: &[u8],
    ) -> ADIResult<(Vec<u8>, ADIProvisioningSession<'_>)> {
        assert_eq!(spim, b"test");
        self.starts.set(self.starts.get() + 1);
        Ok((
            b"cpim".to_vec(),
            ADIProvisioningSession::new(self.starts.get()),
        ))
    }
    fn end_provisioning(
        &self,
        session: ADIProvisioningSession,
        ptm: &[u8],
        tk: &[u8],
    ) -> ADIResult<()> {
        session.into_id();
        assert_eq!(ptm, b"test");
        assert_eq!(tk, b"test");
        self.ends.set(self.ends.get() + 1);
        Ok(())
    }
    fn destroy_provisioning_session(&self, session: ADIProvisioningSession) -> ADIResult<()> {
        session.into_id();
        self.destroys.set(self.destroys.get() + 1);
        Ok(())
    }
    fn request_otp(&self, _: i64) -> ADIResult<(Vec<u8>, Vec<u8>)> {
        self.otps.set(self.otps.get() + 1);
        Ok((b"mid".to_vec(), self.otps.get().to_be_bytes().to_vec()))
    }
    fn get_idms_routing(&self, _: i64) -> ADIResult<u64> {
        Ok(if self.routing.get() == 0 {
            42
        } else {
            self.routing.get()
        })
    }
    fn set_idms_routing(&self, _: i64, value: u64) -> ADIResult<()> {
        self.routing.set(value);
        Ok(())
    }
    fn get_all_provisioned_accounts(&self) -> ADIResult<Vec<ADIAccount>> {
        unreachable!()
    }
    fn erase_provisioning(&self, _: i64) -> ADIResult<()> {
        unreachable!()
    }
    fn synchronize(&self, ds_id: i64, sim: &[u8]) -> ADIResult<(Vec<u8>, Vec<u8>)> {
        assert_eq!(ds_id, adi::GRANDSLAM_DS_ID);
        assert_eq!(sim, b"sim");
        self.syncs.set(self.syncs.get() + 1);
        if self.fail_sync.get() {
            Err(adi::ADIError::InvalidTK)
        } else {
            Ok((b"mid".to_vec(), b"srm".to_vec()))
        }
    }
}
const START: &str = "<key>spim</key><string>dGVzdA==</string>";
const FINISH: &str = "<key>ptm</key><string>dGVzdA==</string><key>tk</key><string>dGVzdA==</string><key>X-Apple-I-MD-RINFO</key><string>42</string>";
fn plist_body(fields: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Response</key><dict>{fields}</dict></dict></plist>"
    )
}
async fn server(
    replies: Vec<(u16, String, String)>,
) -> (HTTPSession, tokio::task::JoinHandle<Vec<(String, Value)>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move {
        let mut requests = Vec::new();
        for (status, headers, body) in replies {
            let (mut socket, _) =
                tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0; 4096];
            let (end, length) = loop {
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                if let Some(end) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
                    let length: usize = headers
                        .lines()
                        .find_map(|s| s.strip_prefix("content-length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    break (end + 4, length);
                }
            };
            while bytes.len() < end + length {
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
            }
            let request_headers = String::from_utf8_lossy(&bytes[..end]).to_string();
            requests.push((
                request_headers,
                plist::from_bytes(&bytes[end..end + length]).unwrap(),
            ));
            socket.write_all(format!("HTTP/1.1 {status} Test\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",body.len()).as_bytes()).await.unwrap();
        }
        requests
    });
    let basic = BasicHTTPSession::new(
        reqwest::Client::builder,
        grandslam::device::Device {
            uuid: "synthetic-device".into(),
            ..Default::default()
        },
        AKD_BUNDLE_INFORMATION,
    )
    .unwrap();
    let bag = URLBagV1::new(
        Dictionary::from_iter([
            (
                "midStartProvisioning",
                Value::String(format!("{url}/start")),
            ),
            (
                "midFinishProvisioning",
                Value::String(format!("{url}/finish")),
            ),
            ("gsService", Value::String(format!("{url}/gs"))),
            ("midSyncMachine", Value::String(format!("{url}/sync"))),
        ]),
        Dictionary::new(),
        Dictionary::new(),
    );
    (HTTPSession::new(basic, bag.into()), handle)
}
fn reply(status: u16, fields: &str) -> (u16, String, String) {
    (status, String::new(), plist_body(fields))
}
#[tokio::test]
async fn provisioning_replays_one_start_challenge_with_txid_and_native_post_body() {
    let (http, server) = server(vec![
        reply(436, "<key>txid</key><string>synthetic-txid</string>"),
        reply(200, START),
        reply(200, FINISH),
    ])
    .await;
    let adi = MockADI::default();
    grandslam::provision(&AnisetteHTTPSession::new(http, &adi))
        .await
        .unwrap();
    let requests = server.await.unwrap();
    assert_eq!(requests.len(), 3);
    for (headers, body) in &requests {
        assert!(headers.starts_with("POST "));
        assert!(
            body.as_dictionary().unwrap()["Header"]
                .as_dictionary()
                .unwrap()
                .is_empty()
        );
    }
    assert!(!requests[0].0.to_lowercase().contains("previous-ptxid"));
    assert!(
        requests[1]
            .0
            .to_lowercase()
            .contains("x-apple-i-previous-ptxid: synthetic-txid")
    );
    assert!(!requests[2].0.to_lowercase().contains("previous-ptxid"));
    assert_eq!(
        (adi.starts.get(), adi.ends.get(), adi.destroys.get()),
        (1, 1, 0)
    );
}
#[tokio::test]
async fn finish_challenge_destroys_the_native_session_and_restarts_once() {
    let (http, server) = server(vec![
        reply(200, START),
        reply(436, ""),
        reply(200, START),
        reply(200, FINISH),
    ])
    .await;
    let adi = MockADI::default();
    grandslam::provision(&AnisetteHTTPSession::new(http, &adi))
        .await
        .unwrap();
    server.await.unwrap();
    assert_eq!(
        (adi.starts.get(), adi.ends.get(), adi.destroys.get()),
        (2, 1, 1)
    );
}
#[tokio::test]
async fn repeated_start_challenge_and_missing_txid_stop_before_native_provisioning() {
    for replies in [
        vec![
            reply(436, "<key>txid</key><string>one</string>"),
            reply(436, "<key>txid</key><string>two</string>"),
        ],
        vec![reply(436, "")],
    ] {
        let (http, server) = server(replies).await;
        let adi = MockADI::default();
        assert!(
            grandslam::provision(&AnisetteHTTPSession::new(http, &adi))
                .await
                .is_err()
        );
        server.await.unwrap();
        assert_eq!(adi.starts.get(), 0);
    }
}
#[tokio::test]
async fn finish_503_retains_retry_after_and_destroys_the_native_session() {
    let (http, server) = server(vec![
        reply(200, START),
        (503, "Retry-After: 240\r\n".into(), String::new()),
    ])
    .await;
    let adi = MockADI::default();
    let result = grandslam::provision(&AnisetteHTTPSession::new(http, &adi)).await;
    assert!(
        matches!(result,Err(ProvisioningError::ServiceUnavailable(error)) if error.retry_after==Some(std::time::Duration::from_secs(240)))
    );
    server.await.unwrap();
    assert_eq!(
        (adi.starts.get(), adi.ends.get(), adi.destroys.get()),
        (1, 0, 1)
    );
}
#[tokio::test]
async fn srp_headers_use_the_same_snapshot_as_cpd() {
    let (http, server) = server(vec![reply(
        200,
        "<key>Status</key><dict><key>ec</key><integer>-22406</integer></dict>",
    )])
    .await;
    let adi = MockADI::default();
    adi.otps.set(1);
    let result = grandslam::login(
        &mut AnisetteHTTPSession::new(http, &adi),
        &AccountIdentifier::AppleID("synthetic@example.invalid".into()),
        LoginCredential::Password("synthetic"),
        LoginPurpose::SIGN_IN,
    )
    .await;
    assert!(matches!(result, Err(AuthError::Apple(_))));
    let requests = server.await.unwrap();
    let (headers, body) = &requests[0];
    let cpd = body.as_dictionary().unwrap()["Request"]
        .as_dictionary()
        .unwrap()["cpd"]
        .as_dictionary()
        .unwrap();
    for name in ["X-Apple-I-MD", "X-Apple-I-MD-M", "X-Apple-I-MD-RINFO"] {
        assert!(
            headers.to_lowercase().contains(
                &format!(
                    "{}: {}\r\n",
                    name.to_lowercase(),
                    cpd[name].as_string().unwrap()
                )
                .to_lowercase()
            )
        );
    }
    assert_eq!(adi.otps.get(), 2);
}
#[tokio::test]
async fn srp_503_retains_http_date_retry_after() {
    let date = (chrono::Utc::now() + chrono::Duration::minutes(5)).to_rfc2822();
    let (http, server) = server(vec![(
        503,
        format!("Retry-After: {date}\r\n"),
        String::new(),
    )])
    .await;
    let adi = MockADI::default();
    adi.otps.set(1);
    let result = grandslam::login(
        &mut AnisetteHTTPSession::new(http, &adi),
        &AccountIdentifier::AppleID("synthetic@example.invalid".into()),
        LoginCredential::Password("synthetic"),
        LoginPurpose::SIGN_IN,
    )
    .await;
    assert!(
        matches!(result,Err(AuthError::ServiceUnavailable(error)) if error.retry_after.is_some_and(|delay| (295..=300).contains(&delay.as_secs())))
    );
    server.await.unwrap();
}

#[tokio::test]
async fn continuation_answers_one_ptxid_challenge_with_the_same_srp_body() {
    let (http, server) = server(vec![
        reply(436, "<key>txid</key><string>synthetic-srp-txid</string>"),
        reply(
            200,
            "<key>Status</key><dict><key>ec</key><integer>-22406</integer></dict>",
        ),
    ])
    .await;
    let adi = MockADI::default();
    adi.otps.set(1);
    let token = plist::from_value(&Value::String("synthetic-ck".into())).unwrap();
    let result = grandslam::login(
        &mut AnisetteHTTPSession::new(http, &adi),
        &AccountIdentifier::AltDSID("test-account".to_string().into()),
        LoginCredential::ContinuationToken {
            token: &token,
            created_millis: None,
        },
        LoginPurpose::SIGN_IN,
    )
    .await;
    assert!(matches!(result, Err(AuthError::Apple(_))));
    let requests = server.await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].1, requests[1].1);
    assert!(!requests[0].0.to_lowercase().contains("previous-ptxid"));
    assert!(
        requests[1]
            .0
            .to_lowercase()
            .contains("x-apple-i-previous-ptxid: synthetic-srp-txid")
    );
    assert_eq!(adi.otps.get(), 2);
}

#[tokio::test]
async fn srp_challenges_are_bounded_and_require_a_transaction_id() {
    for replies in [
        vec![
            reply(436, "<key>txid</key><string>one</string>"),
            reply(436, "<key>txid</key><string>two</string>"),
        ],
        vec![reply(436, "")],
    ] {
        let (http, server) = server(replies).await;
        let adi = MockADI::default();
        adi.otps.set(1);
        let result = grandslam::login(
            &mut AnisetteHTTPSession::new(http, &adi),
            &AccountIdentifier::AppleID("synthetic@example.invalid".into()),
            LoginCredential::Password("synthetic"),
            LoginPurpose::SIGN_IN,
        )
        .await;
        assert!(result.is_err());
        server.await.unwrap();
    }
}

const CHALLENGE: &str = "<key>Status</key><dict><key>ec</key><integer>0</integer><key>hsc</key><integer>200</integer></dict><key>i</key><integer>1</integer><key>s</key><data>c2FsdA==</data><key>B</key><data>Ag==</data><key>sp</key><string>s2k</string><key>c</key><string>synthetic-cookie</string>";
const RESYNC: &str = "<key>Status</key><dict><key>ec</key><integer>-22421</integer><key>hsc</key><integer>434</integer><key>X-Apple-I-MD-DATA</key><string>c2lt</string></dict>";
const SYNCED: &str = "<key>Status</key><dict><key>ec</key><integer>0</integer></dict><key>X-Apple-I-MD-RINFO</key><string>99</string>";
const REJECTED: &str = "<key>Status</key><dict><key>ec</key><integer>-22406</integer></dict>";

async fn renew(
    http: HTTPSession,
    adi: &MockADI,
) -> Result<grandslam::Authentication, AuthenticateError> {
    let token = plist::from_value(&Value::String("synthetic-ck".into())).unwrap();
    grandslam::authenticate(
        &mut AnisetteHTTPSession::new(http, adi),
        "http://unused.invalid/lookup",
        &AccountIdentifier::AltDSID("test-account".to_string().into()),
        LoginCredential::ContinuationToken {
            token: &token,
            created_millis: Some(1234),
        },
        LoginPurpose::SIGN_IN,
    )
    .await
}

#[tokio::test]
async fn continuation_completion_resyncs_then_starts_fresh_srp_with_updated_routing() {
    let (http, server) = server(vec![
        reply(200, CHALLENGE),
        reply(200, RESYNC),
        reply(200, SYNCED),
        reply(200, REJECTED),
    ])
    .await;
    let adi = MockADI::default();
    adi.otps.set(1);
    assert!(
        matches!(renew(http, &adi).await, Err(AuthenticateError::Login(AuthError::Apple(error))) if error.code == -22406)
    );
    let requests = server.await.unwrap();
    assert_eq!(requests.len(), 4);
    assert!(requests[2].0.starts_with("POST /sync "));
    let request = |index: usize| {
        requests[index].1.as_dictionary().unwrap()["Request"]
            .as_dictionary()
            .unwrap()
    };
    assert_eq!(request(0)["o"].as_string(), Some("init"));
    assert_eq!(request(1)["o"].as_string(), Some("complete"));
    assert_eq!(request(1)["c"].as_string(), Some("synthetic-cookie"));
    assert_eq!(request(0)["cpd"], request(1)["cpd"]);
    assert_eq!(request(2)["X-Apple-I-MD-M"].as_string(), Some("bWlk"));
    assert_eq!(request(2)["srm"].as_string(), Some("c3Jt"));
    assert!(
        requests[2].1.as_dictionary().unwrap()["Header"]
            .as_dictionary()
            .unwrap()
            .is_empty()
    );
    assert_eq!(request(3)["o"].as_string(), Some("init"));
    assert_ne!(request(0)["A2k"], request(3)["A2k"]);
    let cpd = request(3)["cpd"].as_dictionary().unwrap();
    assert_eq!(cpd["X-Apple-I-MD-RINFO"].as_string(), Some("99"));
    assert_ne!(
        cpd["X-Apple-I-MD"],
        request(0)["cpd"].as_dictionary().unwrap()["X-Apple-I-MD"]
    );
    assert_eq!(cpd["ckauth"].as_boolean(), Some(true));
    assert_eq!(cpd["ckcts"].as_unsigned_integer(), Some(1234));
    assert_eq!(request(0)["u"], request(3)["u"]);
    assert_eq!(
        (adi.syncs.get(), adi.routing.get(), adi.otps.get()),
        (1, 99, 3)
    );
    assert_eq!((adi.starts.get(), adi.destroys.get()), (0, 0));
}

#[tokio::test]
async fn continuation_init_can_request_the_same_sync_without_srp_challenge_fields() {
    let (http, server) = server(vec![
        reply(200, RESYNC),
        reply(200, SYNCED),
        reply(200, REJECTED),
    ])
    .await;
    let adi = MockADI::default();
    adi.otps.set(1);
    assert!(
        matches!(renew(http, &adi).await, Err(AuthenticateError::Login(AuthError::Apple(error))) if error.code == -22406)
    );
    assert_eq!(server.await.unwrap().len(), 3);
    assert_eq!(adi.syncs.get(), 1);
}

#[tokio::test]
async fn repeated_sync_requests_stop_without_a_final_unused_sync() {
    let mut replies = Vec::new();
    for _ in 0..3 {
        replies.extend([reply(200, RESYNC), reply(200, SYNCED)]);
    }
    replies.push(reply(200, RESYNC));
    let (http, server) = server(replies).await;
    let adi = MockADI::default();
    adi.otps.set(1);
    assert!(matches!(
        renew(http, &adi).await,
        Err(AuthenticateError::TooManyAttempts)
    ));
    assert_eq!(server.await.unwrap().len(), 7);
    assert_eq!(adi.syncs.get(), 3);
}

#[tokio::test]
async fn sync_failures_stop_before_another_login_and_keep_retry_after() {
    for response in [
        (503, "Retry-After: 240\r\n".to_string(), String::new()),
        reply(
            200,
            "<key>Status</key><dict><key>ec</key><integer>-45003</integer></dict>",
        ),
        reply(200, "<key>Status</key><dict/>"),
    ] {
        let status = response.0;
        let (http, server) = server(vec![reply(200, RESYNC), response]).await;
        let adi = MockADI::default();
        adi.otps.set(1);
        let result = renew(http, &adi).await;
        if status == 503 {
            assert!(
                matches!(result, Err(AuthenticateError::Synchronization(SyncError::ServiceUnavailable(error))) if error.retry_after == Some(std::time::Duration::from_secs(240)))
            );
        } else {
            assert!(matches!(
                result,
                Err(AuthenticateError::Synchronization(
                    SyncError::Apple(_) | SyncError::ResponseStructure(_)
                ))
            ));
        }
        assert_eq!(server.await.unwrap().len(), 2);
        assert_eq!(adi.syncs.get(), 1);
    }
}

#[tokio::test]
async fn native_sync_failure_stops_before_the_sync_http_request() {
    let (http, server) = server(vec![reply(200, RESYNC)]).await;
    let adi = MockADI::default();
    adi.otps.set(1);
    adi.fail_sync.set(true);
    assert!(matches!(
        renew(http, &adi).await,
        Err(AuthenticateError::Synchronization(SyncError::ADI(
            adi::ADIError::InvalidTK
        )))
    ));
    assert_eq!(server.await.unwrap().len(), 1);
    assert_eq!(adi.syncs.get(), 1);
}

#[path = "transport/fresh_connection.rs"]
mod fresh_connection;
