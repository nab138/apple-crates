use super::*;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

type ReceivedRequest = (SocketAddr, String, Value);

async fn receive(socket: &mut tokio::net::TcpStream) -> (String, Value) {
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let count = socket.read(&mut buffer).await.unwrap();
        assert!(count > 0);
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(end) = bytes.windows(4).position(|value| value == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
            let length: usize = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .unwrap()
                .parse()
                .unwrap();
            if bytes.len() >= end + 4 + length {
                return (
                    String::from_utf8(bytes[..end].to_vec()).unwrap(),
                    plist::from_bytes(&bytes[end + 4..end + 4 + length]).unwrap(),
                );
            }
        }
    }
}

async fn respond(socket: &mut tokio::net::TcpStream, status: u16, fields: &str) {
    let body = plist_body(fields);
    socket.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: text/x-xml-plist\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
}

async fn session(
    replies: Vec<Option<(u16, &'static str)>>,
    timeout: Duration,
) -> (
    HTTPSession,
    tokio::task::JoinHandle<Vec<ReceivedRequest>>,
    Arc<AtomicUsize>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = reqwest::Proxy::all(format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        let (mut init_socket, init_peer) = listener.accept().await.unwrap();
        let (headers, body) = receive(&mut init_socket).await;
        let mut requests = vec![(init_peer, headers, body)];
        respond(&mut init_socket, 200, CHALLENGE).await;
        for reply in replies {
            // I keep init's socket open, so an old pooled client is detected, not helped along.
            let request = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::select! {
                    request = receive(&mut init_socket) => (None, init_peer, request),
                    connection = listener.accept() => {
                        let (mut socket, peer) = connection.unwrap();
                        let request = receive(&mut socket).await;
                        (Some(socket), peer, request)
                    }
                }
            })
            .await
            .unwrap();
            let (socket, peer, (headers, body)) = request;
            requests.push((peer, headers, body));
            let mut socket = socket;
            let socket = socket.as_mut().unwrap_or(&mut init_socket);
            match reply {
                Some((status, fields)) => respond(socket, status, fields).await,
                None => std::future::pending::<()>().await,
            }
        }
        requests
    });
    let builds = Arc::new(AtomicUsize::new(0));
    let calls = builds.clone();
    let basic = BasicHTTPSession::new(
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            reqwest::Client::builder()
                .no_proxy()
                .proxy(proxy.clone())
                .timeout(timeout)
                .http1_only()
                .retry(reqwest::retry::never())
        },
        grandslam::device::Device {
            uuid: "synthetic-device".into(),
            ..Default::default()
        },
        AKD_BUNDLE_INFORMATION,
    )
    .unwrap();
    let bag = URLBagV1::new(
        Dictionary::from_iter([(
            "gsService",
            Value::String("http://synthetic.invalid/gs".into()),
        )]),
        Dictionary::new(),
        Dictionary::new(),
    );
    (HTTPSession::new(basic, bag.into()), server, builds)
}

fn header<'lt>(headers: &'lt str, name: &str) -> Option<&'lt str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

#[tokio::test]
async fn completion_uses_a_new_connection_with_the_same_srp_data_headers_and_proxy() {
    let (http, server, builds) = session(
        vec![Some((200, RESYNC)), Some((200, REJECTED))],
        Duration::from_secs(3),
    )
    .await;
    let _original_client = http.client().clone();
    let adi = MockADI::default();
    adi.otps.set(1);
    adi.amd_provisioned.set(true);
    let token = plist::from_value(&Value::String("synthetic-ck".into())).unwrap();
    let mut http = AnisetteHTTPSession::new(http, &adi);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        grandslam::login(
            &mut http,
            &AccountIdentifier::AltDSID("test-account".to_string().into()),
            LoginCredential::ContinuationToken {
                token: &token,
                created_millis: Some(1234),
            },
            LoginPurpose::SIGN_IN,
        ),
    )
    .await
    .unwrap();
    assert!(
        matches!(result,Ok(grandslam::AuthOutcome::AnisetteResyncRequired(sim)) if sim == b"sim")
    );
    http.http_request_builder(
        reqwest::Method::POST,
        http.url_bag().url("gsService").unwrap(),
    )
    .body(grandslam::plist_request::dict_to_body(Dictionary::new()))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .bytes()
    .await
    .unwrap();
    let requests = server.await.unwrap();
    assert_eq!(requests.len(), 3);
    assert_ne!(requests[0].0, requests[2].0);
    assert_eq!(builds.load(Ordering::SeqCst), 2);
    assert_ne!(requests[0].0, requests[1].0);
    for (_, headers, _) in &requests {
        assert!(headers.starts_with("POST http://synthetic.invalid/gs "));
    }
    for name in [
        "User-Agent",
        "X-MMe-Client-Info",
        "X-Mme-Device-Id",
        "X-Apple-Client-App-Name",
        "X-Apple-I-Client-Time",
        "Content-Type",
        "X-Apple-I-MD",
        "X-Apple-I-MD-M",
        "X-Apple-I-MD-RINFO",
        "X-Apple-I-AMD",
        "X-Apple-I-AMD-M",
    ] {
        assert!(header(&requests[0].1, name).is_some(), "{name}");
        assert_eq!(
            header(&requests[0].1, name),
            header(&requests[1].1, name),
            "{name}"
        );
    }
    assert!(header(&requests[0].1, "Connection").is_none());
    assert_eq!(header(&requests[1].1, "Connection"), Some("close"));
    let init = requests[0].2.as_dictionary().unwrap()["Request"]
        .as_dictionary()
        .unwrap();
    let complete = requests[1].2.as_dictionary().unwrap()["Request"]
        .as_dictionary()
        .unwrap();
    assert_eq!(init["o"].as_string(), Some("init"));
    assert_eq!(complete["o"].as_string(), Some("complete"));
    assert_eq!(init["cpd"], complete["cpd"]);
    assert_eq!(init["u"], complete["u"]);
    assert_eq!(complete["c"].as_string(), Some("synthetic-cookie"));
    assert_eq!(complete["M1"].as_data().unwrap().len(), 32);
    assert_eq!(adi.otps.get(), 3);
}

#[tokio::test]
async fn completion_ptxid_replay_keeps_its_body_and_stays_off_the_init_connection() {
    let (http, server, builds) = session(
        vec![
            Some((436, "<key>txid</key><string>completion-txid</string>")),
            Some((200, RESYNC)),
        ],
        Duration::from_secs(3),
    )
    .await;
    let _original_client = http.client().clone();
    let adi = MockADI::default();
    adi.otps.set(1);
    assert!(matches!(
        grandslam::login(
            &mut AnisetteHTTPSession::new(http, &adi),
            &AccountIdentifier::AppleID("synthetic@example.invalid".into()),
            LoginCredential::Password("synthetic"),
            LoginPurpose::SIGN_IN
        )
        .await,
        Ok(grandslam::AuthOutcome::AnisetteResyncRequired(_))
    ));
    let requests = server.await.unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[1].2, requests[2].2);
    assert_ne!(requests[0].0, requests[1].0);
    assert_ne!(requests[0].0, requests[2].0);
    assert_eq!(
        header(&requests[2].1, "X-Apple-I-Previous-PTXID"),
        Some("completion-txid")
    );
    assert_eq!(builds.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn completion_keeps_the_callers_timeout() {
    let (http, server, builds) = session(vec![None], Duration::from_millis(200)).await;
    let _original_client = http.client().clone();
    let adi = MockADI::default();
    adi.otps.set(1);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        grandslam::login(
            &mut AnisetteHTTPSession::new(http, &adi),
            &AccountIdentifier::AppleID("synthetic@example.invalid".into()),
            LoginCredential::Password("synthetic"),
            LoginPurpose::SIGN_IN,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result,Err(AuthError::Network(error)) if error.is_timeout()));
    assert_eq!(builds.load(Ordering::SeqCst), 2);
    server.abort();
    let _ = server.await;
}
