use crate::asn1::{self, ChallengeBody, InitialBody};
use crate::circle::CircleSession;
use crate::duplex::{Duplex, DuplexError};
use crate::message::{Message, MessageError, MessageType};
use der::Decode;
use num_bigint::BigUint;
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

// RFC 5054 3072-bit group, g = 5 (read from kccadp's .data at 0x18032d6c0).
const N_HEX: &str = "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a93ad2caffffffffffffffff";
const PAD: usize = 384;

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("Cannot parse the secret session message: {0}")]
    Message(#[from] MessageError),
    #[error("Expected a {expected:?} message, received {received:?}")]
    UnexpectedType {
        expected: MessageType,
        received: MessageType,
    },
    #[error("The challenge payload is malformed")]
    Challenge,
    #[error("The challenge value has {0} bytes, expected 384")]
    ChallengeSize(usize),
    #[error("The challenge value is not a valid SRP public value")]
    InvalidChallenge,
    #[error("The trusted device holds a different secret")]
    VerificationMismatch,
    #[error("The verification message carries no encrypted account code")]
    MissingAccountCode,
    #[error("The account code is malformed")]
    AccountCode,
    #[error("Cannot decrypt the account code: {0}")]
    Duplex(#[from] DuplexError),
}

/// The account code a trusted device returns once it accepted the typed code.
pub struct AccountCode(Zeroizing<String>);

impl From<String> for AccountCode {
    fn from(value: String) -> Self {
        AccountCode(Zeroizing::new(value))
    }
}

impl AsRef<str> for AccountCode {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// The applicant side of kccadp's secret session: SRP-6a (RFC 5054 3072-bit, SHA-256) with the
/// typed code as the password. The exponent `a` is fixed for the session's lifetime, so
/// [`SecretSession::respond`] can be called again with a corrected code.
pub struct SecretSession {
    ds_id: u64,
    /// The exponent `a` as big-endian bytes, wiped on drop.
    a: Zeroizing<Vec<u8>>,
    a_public: BigUint,
}

/// A session that answered the challenge and waits for the trusted device's verification.
pub struct AnsweredSession {
    session_key: Zeroizing<Vec<u8>>,
    hamk: Vec<u8>,
}

fn n() -> BigUint {
    BigUint::parse_bytes(N_HEX.as_bytes(), 16).expect("The embedded RFC 5054 prime is valid hex")
}

fn pad(value: &BigUint) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    let mut out = vec![0u8; PAD - bytes.len()];
    out.extend(bytes);
    out
}

fn hash(parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    parts.iter().for_each(|part| hasher.update(part));
    hasher.finalize().to_vec()
}

impl SecretSession {
    /// Start a session and produce the initial message (the `pakedata` of circle step 0).
    pub fn new(ds_id: u64) -> (SecretSession, Vec<u8>) {
        let mut exponent = [0u8; 48];
        rand::rng().fill_bytes(&mut exponent);
        SecretSession::with_exponent(ds_id, &exponent)
    }

    fn with_exponent(ds_id: u64, exponent: &[u8]) -> (SecretSession, Vec<u8>) {
        let a = BigUint::from_bytes_be(exponent) + 1u8;
        let a_public = BigUint::from(5u8).modpow(&a, &n());

        let mut uuid = [0u8; 16];
        rand::rng().fill_bytes(&mut uuid);
        let uuid = Uuid::from_bytes(uuid).hyphenated().to_string();
        let initial = asn1::encode(&InitialBody {
            zero: 0,
            a_public: &pad(&a_public),
            one: 1,
            uuid: uuid.as_bytes(),
            role: b"o",
        });
        let a = Zeroizing::new(a.to_bytes_be());
        (SecretSession { ds_id, a, a_public }, initial)
    }

    /// Answer the trusted device's challenge (a type-1 message) with the typed `code`, returning
    /// the answered session and the `kResponse` (M1) to relay back. The exponent stays fixed, so
    /// a corrected code can answer the same challenge again.
    pub fn respond(
        &self,
        code: &str,
        challenge: &[u8],
    ) -> Result<(AnsweredSession, Vec<u8>), SecretError> {
        let challenge = Message::decode(challenge)?;
        (challenge.message_type == MessageType::Challenge)
            .then_some(())
            .ok_or(SecretError::UnexpectedType {
                expected: MessageType::Challenge,
                received: challenge.message_type,
            })?;
        let ChallengeBody { salt, b_public } =
            asn1::decode(&challenge.first).map_err(|_| SecretError::Challenge)?;
        let b_bytes = b_public;

        let n = n();
        let g = BigUint::from(5u8);
        (b_bytes.len() == PAD)
            .then_some(())
            .ok_or(SecretError::ChallengeSize(b_bytes.len()))?;
        let b_public = BigUint::from_bytes_be(b_bytes);
        (&b_public % &n != BigUint::ZERO)
            .then_some(())
            .ok_or(SecretError::InvalidChallenge)?;

        let username = self.ds_id.to_string();
        let a_padded = pad(&self.a_public);
        let u = BigUint::from_bytes_be(&hash(&[&a_padded, b_bytes]));
        let x = BigUint::from_bytes_be(&hash(&[
            salt,
            &hash(&[username.as_bytes(), b":", code.as_bytes()]),
        ]));
        let k = BigUint::from_bytes_be(&hash(&[&pad(&n), &pad(&g)]));
        let gx = g.modpow(&x, &n);
        let base = (&b_public + &n * &k - (&k * &gx) % &n) % &n;
        let a = BigUint::from_bytes_be(&self.a);
        let s = base.modpow(&(a + &u * &x), &n);
        let session_key = hash(&[&pad(&s)]);

        let xor: Vec<u8> = hash(&[&pad(&n)])
            .iter()
            .zip(hash(&[&pad(&g)]))
            .map(|(left, right)| left ^ right)
            .collect();
        let m1 = hash(&[
            &xor,
            &hash(&[username.as_bytes()]),
            salt,
            &a_padded,
            b_bytes,
            &session_key,
        ]);
        let hamk = hash(&[&a_padded, &m1, &session_key]);

        let response = Message {
            message_type: MessageType::Response,
            first: m1,
            second: None,
        };
        Ok((
            AnsweredSession {
                session_key: Zeroizing::new(session_key),
                hamk,
            },
            response.encode(),
        ))
    }
}

impl AnsweredSession {
    /// Authenticate the trusted device's `kVerification` (its HAMK and the encrypted account
    /// code). A wrong typed code fails here, with [`SecretError::VerificationMismatch`].
    pub fn finish(self, verification: &[u8]) -> Result<(CircleSession, AccountCode), SecretError> {
        let verification = Message::decode(verification)?;
        (verification.message_type == MessageType::Verification)
            .then_some(())
            .ok_or(SecretError::UnexpectedType {
                expected: MessageType::Verification,
                received: verification.message_type,
            })?;
        (verification.first == self.hamk)
            .then_some(())
            .ok_or(SecretError::VerificationMismatch)?;
        let capsule = verification.second.ok_or(SecretError::MissingAccountCode)?;

        let duplex = Duplex::applicant(&self.session_key);
        let plaintext = duplex.decrypt(&capsule)?;
        // A UTF8String that fills the plaintext exactly.
        let account_code = String::from_der(&plaintext)
            .map(AccountCode::from)
            .map_err(|_| SecretError::AccountCode)?;
        Ok((CircleSession::new(duplex), account_code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Encode;

    const DS_ID: u64 = 123456789012;
    const CODE: &str = "482913";
    const SALT: [u8; 16] = [7; 16];

    // The trusted device's side with the same formulas: returns its B and verifier v.
    fn sponsor_challenge(b: &BigUint) -> (BigUint, BigUint, Vec<u8>) {
        let (n, g) = (n(), BigUint::from(5u8));
        let x = BigUint::from_bytes_be(&hash(&[
            &SALT,
            &hash(&[DS_ID.to_string().as_bytes(), b":", CODE.as_bytes()]),
        ]));
        let v = g.modpow(&x, &n);
        let k = BigUint::from_bytes_be(&hash(&[&pad(&n), &pad(&g)]));
        let b_public = (&k * &v + g.modpow(b, &n)) % &n;
        let challenge = Message {
            message_type: MessageType::Challenge,
            first: asn1::encode(&ChallengeBody {
                salt: &SALT,
                b_public: &pad(&b_public),
            }),
            second: None,
        }
        .encode();
        (b_public, v, challenge)
    }

    fn verification(hamk: &[u8], session_key: &[u8], account_code: &str) -> Vec<u8> {
        Message {
            message_type: MessageType::Verification,
            first: hamk.to_vec(),
            second: Some(
                Duplex::sponsor(session_key)
                    .encrypt(&Encode::to_der(&account_code.to_string()).unwrap()),
            ),
        }
        .encode()
    }

    #[test]
    fn initial_message_is_the_flat_sequence_the_windows_client_sends() {
        let (_, initial) = SecretSession::new(DS_ID);
        assert_eq!(initial.len(), 439);
        assert_eq!(&initial[..7], &[0x30, 0x82, 0x01, 0xb3, 0x02, 0x01, 0x00]);
        let body: InitialBody = asn1::decode(&initial).unwrap();
        assert_eq!(body.zero, 0);
        assert_eq!(body.a_public.len(), 384);
        assert_eq!(body.one, 1);
        assert_eq!(body.uuid.len(), 36);
        // The random UUID is formatted as 8-4-4-4-12 lowercase hex.
        assert!(body.uuid.iter().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
        }));
        assert_eq!(body.role, b"o");
    }

    // Plays the trusted device with the same formulas, then drives the applicant's flow.
    #[test]
    fn applicant_completes_a_session_with_a_matching_sponsor() {
        let (session, initial) = SecretSession::new(DS_ID);
        let initial: InitialBody = asn1::decode(&initial).unwrap();
        let a_bytes = initial.a_public;

        let (n, g) = (n(), BigUint::from(5u8));
        let b = BigUint::from(0x1234_5678_9abc_def0u64);
        let (b_public, v, challenge) = sponsor_challenge(&b);
        let (answered, reply) = session.respond(CODE, &challenge).unwrap();

        let a_public = BigUint::from_bytes_be(a_bytes);
        let u = BigUint::from_bytes_be(&hash(&[&pad(&a_public), &pad(&b_public)]));
        let s = (&a_public * v.modpow(&u, &n) % &n).modpow(&b, &n);
        let session_key = hash(&[&pad(&s)]);
        let xor: Vec<u8> = hash(&[&pad(&n)])
            .iter()
            .zip(hash(&[&pad(&g)]))
            .map(|(left, right)| left ^ right)
            .collect();
        let m1 = hash(&[
            &xor,
            &hash(&[DS_ID.to_string().as_bytes()]),
            &SALT,
            &pad(&a_public),
            &pad(&b_public),
            &session_key,
        ]);
        assert_eq!(
            reply,
            Message {
                message_type: MessageType::Response,
                first: m1.clone(),
                second: None
            }
            .encode()
        );
        let hamk = hash(&[&pad(&a_public), &m1, &session_key]);
        assert_eq!(*answered.session_key, session_key);
        assert_eq!(answered.hamk, hamk);

        let (circle, account_code) = answered
            .finish(&verification(&hamk, &session_key, "654321"))
            .unwrap();
        assert_eq!(account_code.as_ref(), "654321");
        // The circle phase shares the session's channel.
        let message = circle.encrypt_peer_info(b"prepare", None);
        let message = Message::decode(&message).unwrap();
        assert_eq!(
            Duplex::sponsor(&session_key)
                .decrypt(&message.first)
                .unwrap(),
            b"prepare"
        );
    }

    #[test]
    fn a_wrong_code_fails_verification_and_can_be_corrected_on_the_same_session() {
        let (session, _) = SecretSession::new(DS_ID);
        let (_, _, challenge) = sponsor_challenge(&BigUint::from(99u8));
        let (wrong, _) = session.respond("000000", &challenge).unwrap();
        // The sponsor's HAMK is computed from the right code, so the wrong one cannot match.
        let (right, _) = session.respond(CODE, &challenge).unwrap();
        let message = verification(&right.hamk, &right.session_key, "111111");
        assert!(matches!(
            wrong.finish(&message),
            Err(SecretError::VerificationMismatch)
        ));
        assert!(right.finish(&message).is_ok());
    }

    #[test]
    fn challenges_and_verifications_are_validated() {
        let (session, _) = SecretSession::new(DS_ID);
        let not_a_challenge = Message {
            message_type: MessageType::PeerInfo,
            first: vec![0; 4],
            second: None,
        }
        .encode();
        assert!(matches!(
            session.respond(CODE, &not_a_challenge),
            Err(SecretError::UnexpectedType {
                expected: MessageType::Challenge,
                received: MessageType::PeerInfo
            })
        ));
        let short = Message {
            message_type: MessageType::Challenge,
            first: asn1::encode(&ChallengeBody {
                salt: &SALT,
                b_public: &[1; 10],
            }),
            second: None,
        }
        .encode();
        assert!(matches!(
            session.respond(CODE, &short),
            Err(SecretError::ChallengeSize(10))
        ));

        let (_, _, challenge) = sponsor_challenge(&BigUint::from(5u8));
        let (answered, _) = session.respond(CODE, &challenge).unwrap();
        let no_code = Message {
            message_type: MessageType::Verification,
            first: answered.hamk.clone(),
            second: None,
        }
        .encode();
        assert!(matches!(
            answered.finish(&no_code),
            Err(SecretError::MissingAccountCode)
        ));
    }

    // The `srp` crate configured as the old kcjoining drove it (`new_with_options(true)`).
    // Returns its A, M1 and H(S) for the exponent `a`, next to ours.
    struct SrpResult {
        a_public: Vec<u8>,
        m1: Vec<u8>,
        session_key: Vec<u8>,
        hamk_accepted: bool,
    }

    fn run_srp_crate(exponent: &[u8]) -> (SrpResult, SrpResult) {
        use srp::Client;
        use srp::groups::G3072;

        let (session, _) = SecretSession::with_exponent(DS_ID, exponent);
        let (b_public, _, challenge) = sponsor_challenge(&BigUint::from(0x1234_5678u64));
        let (answered, reply) = session.respond(CODE, &challenge).unwrap();
        let ours = SrpResult {
            a_public: pad(&session.a_public),
            m1: Message::decode(&reply).unwrap().first,
            session_key: answered.session_key.to_vec(),
            hamk_accepted: true,
        };

        let client = Client::<G3072, Sha256>::new_with_options(true);
        let a = session.a.to_vec();
        let verifier = client
            .process_reply(
                &a,
                DS_ID.to_string().as_bytes(),
                CODE.as_bytes(),
                &SALT,
                &pad(&b_public),
            )
            .unwrap();
        let theirs = SrpResult {
            a_public: client.compute_public_ephemeral(&a),
            m1: verifier.proof().to_vec(),
            session_key: hash(&[verifier.key()]),
            hamk_accepted: verifier.verify_server(&answered.hamk).is_ok(),
        };
        (ours, theirs)
    }

    #[test]
    fn srp_crate_agrees_with_the_hand_written_maths_on_a_typical_exponent() {
        let (ours, theirs) = run_srp_crate(&[0x37; 32]);
        assert_eq!(ours.a_public, theirs.a_public);
        assert_eq!(ours.m1, theirs.m1);
        assert_eq!(ours.session_key, theirs.session_key);
        assert!(ours.hamk_accepted && theirs.hamk_accepted);
    }

    // The `srp` crate hashes A (and the premaster S) trimmed of leading zeros, where the
    // Windows client's ccsrp hashes them padded to the 384-byte group size. They agree except
    // when A or S has a leading zero byte (about 1 session in 128), which would make M1 wrong
    // for those sessions. This exponent gives an A with one, so it keeps the hand-written maths.
    #[test]
    fn srp_crate_differs_when_a_has_a_leading_zero_byte() {
        let mut exponent = [0x37u8; 32];
        exponent[24..].copy_from_slice(&2193u64.to_be_bytes());
        let (ours, theirs) = run_srp_crate(&exponent);
        assert_eq!(ours.a_public[0], 0);
        assert_eq!(theirs.a_public.len(), 383);
        assert_ne!(ours.m1, theirs.m1);
        assert!(!theirs.hamk_accepted);
        // Both compute the same premaster secret, so the key only differs through S's padding.
        assert_eq!(ours.session_key, theirs.session_key);
    }
}
