//! End-to-end tests for OIDC identity exchange on `minter` + `oidc-session-cert` acceptance in `secrets`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jarvis_go::GoTime;
use jarvis_kernel::kt::World;
use jarvis_kernel::oidc::{
    ExchangeHttpReq, JwksSource, OIDC_CERT_KIND, OidcConfig, OidcExchanger, expected_oidc_nonce,
};
use jarvis_kernel::secrets::Secrets;
use jarvis_kernel::secrets::aviary::SpawnCertPayload;
use jarvis_sig::{AgreementKey, Doc, Signer, strict_json};
use rand_core::OsRng;
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::sync::Arc;

struct StaticJwks {
    kid: String,
    pub_key: RsaPublicKey,
}

impl JwksSource for StaticJwks {
    fn key(&self, kid: &str) -> anyhow::Result<RsaPublicKey> {
        if kid == self.kid {
            Ok(self.pub_key.clone())
        } else {
            Err(jarvis_kernel::serve::fail(403, "unknown kid"))
        }
    }
}

fn sign_rs256_jwt(priv_key: &RsaPrivateKey, kid: &str, claims: &serde_json::Value) -> String {
    let hdr = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({"alg": "RS256", "typ": "JWT", "kid": kid}))
            .unwrap_or_default(),
    );
    let pay = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap_or_default());
    let input = format!("{hdr}.{pay}");
    let digest = Sha256::digest(input.as_bytes());
    let sig = priv_key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
        .unwrap_or_else(|e| panic!("rsa sign: {e}"));
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn make_exchanger(pub_key: RsaPublicKey, now_unix: i64) -> OidcExchanger {
    let cfg = OidcConfig {
        allowed_audiences: BTreeSet::from(["client-id-123.apps.googleusercontent.com".into()]),
        allowed_emails: BTreeSet::from(["chendeyao000@gmail.com".into()]),
        allowed_issuers: BTreeSet::from(["https://accounts.google.com".into()]),
        cert_ttl_secs: 3600,
    };
    OidcExchanger::new(
        cfg,
        Box::new(StaticJwks {
            kid: "k1".into(),
            pub_key,
        }),
    )
    .with_clock(Arc::new(move || GoTime::from_unix(now_unix)))
}

fn pop_doc(client: &Signer, now_unix: i64) -> Doc {
    client
        .sign_json(&json!({
            "kind": "oidc-exchange",
            "clientKey": client.public_key(),
            "label": "rescue-box",
            "nonce": "n1",
            "ts": now_unix,
        }))
        .unwrap_or_else(|e| panic!("sign pop: {e}"))
}

#[test]
fn oidc_exchange_mints_cert_accepted_by_secrets_and_blocks_mitm_and_replay() {
    let w = World::new();
    let now_unix = GoTime::now().unix();
    let rsa_priv = RsaPrivateKey::new(&mut OsRng, 2048).unwrap_or_else(|e| panic!("rsa: {e}"));
    let rsa_pub = RsaPublicKey::from(&rsa_priv);
    let ex = make_exchanger(rsa_pub, now_unix);

    let client = Signer::generate();
    let id_token = sign_rs256_jwt(
        &rsa_priv,
        "k1",
        &json!({
            "iss": "https://accounts.google.com",
            "aud": "client-id-123.apps.googleusercontent.com",
            "sub": "12345",
            "email": "chendeyao000@gmail.com",
            "email_verified": true,
            "nonce": expected_oidc_nonce(&client.public_key()),
            "iat": now_unix - 10,
            "exp": now_unix + 300,
        }),
    );

    // 1. MITM attack: attacker intercepts id_token and substitutes their own P-256 key -> MUST FAIL (403)
    let attacker = Signer::generate();
    let mitm_err = ex
        .exchange(
            &w.c["minter"],
            &ExchangeHttpReq {
                id_token: id_token.clone(),
                request: pop_doc(&attacker, now_unix),
            },
        )
        .expect_err("MITM key substitution must be rejected");
    assert!(
        format!("{mitm_err:#}").contains("nonce does not bind clientKey"),
        "unexpected error: {mitm_err:#}"
    );

    // 2. Legitimate exchange succeeds and mints a `minter`-signed `oidc-session-cert`
    let cert_doc = ex
        .exchange(
            &w.c["minter"],
            &ExchangeHttpReq {
                id_token: id_token.clone(),
                request: pop_doc(&client, now_unix),
            },
        )
        .unwrap_or_else(|e| panic!("exchange failed: {e:#}"));
    let cert: SpawnCertPayload =
        strict_json(cert_doc.payload.as_bytes()).unwrap_or_else(|e| panic!("cert json: {e}"));
    assert_eq!(cert.kind, OIDC_CERT_KIND);
    assert_eq!(cert.person, "chendeyao000@gmail.com");
    assert_eq!(cert.sandbox_key, client.public_key());
    assert_eq!(cert.image, "oidc:rescue-box");

    // 3. Replaying the same id_token is rejected (409)
    let replay_err = ex
        .exchange(
            &w.c["minter"],
            &ExchangeHttpReq {
                id_token: id_token.clone(),
                request: pop_doc(&client, now_unix),
            },
        )
        .expect_err("replayed id_token must be rejected");
    assert!(
        format!("{replay_err:#}").contains("already exchanged"),
        "unexpected error: {replay_err:#}"
    );

    // 4. Air-gapped `secrets` accepts the `minter`-signed `oidc-session-cert` on `/aviary/names`
    let secrets = Secrets::new(&w.root.public_key(), None);
    let roster = jarvis_sig::Roster {
        kind: "kernel-roster".into(),
        copy: "blue".into(),
        members: vec![w.c["minter"].identity.clone(), secrets.component_identity()],
        retired: vec![],
        secrets_boot: None,
    };
    let roster_payload = roster.payload().unwrap_or_else(|e| panic!("roster: {e}"));
    let roster_doc = Doc {
        sig: w.root.sign(roster_payload.as_bytes()),
        payload: roster_payload,
    };
    secrets
        .set_roster(roster_doc)
        .unwrap_or_else(|e| panic!("set_roster: {e:#}"));
    let names_req = client
        .sign_json(&json!({
            "kind": "aviary-secret-names",
            "sandboxId": cert.sandbox_id,
            "conversationId": cert.conversation_id,
            "nonce": "n2",
            "ts": now_unix,
        }))
        .unwrap_or_else(|e| panic!("sign names: {e}"));
    let names_doc = secrets
        .aviary_names(&cert_doc, &names_req)
        .unwrap_or_else(|e| panic!("aviary_names failed: {e:#}"));
    let names_val: serde_json::Value =
        serde_json::from_str(&names_doc.payload).unwrap_or_else(|e| panic!("names json: {e}"));
    assert_eq!(names_val["kind"], "aviary-names");
    assert_eq!(names_val["conversationId"], cert.conversation_id);
    let _reply = AgreementKey::generate();
}
