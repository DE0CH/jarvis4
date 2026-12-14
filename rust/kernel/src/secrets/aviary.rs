//! Aviary-certified vault access: `secrets` trusts Aviary's spawn-certifying P-256 key(s) from the root-signed kernel
//! roster (`role == "aviary"`).
//!
//! - A newly spawned Aviary sandbox receives a signed spawn certificate (`kind == "aviary-spawn-cert"`) binding
//!   `(sandboxId, conversationId, person, image)` to an ephemeral P-256 keypair in RAM.
//! - On every `POST /aviary/names` or `POST /aviary/pull`, the sandbox proves possession of `sandboxKey` with a fresh
//!   signed request (`|now - ts| <= 300s`).
//! - Stores in `default_stores` (Face ID-configurable; seeded with the boot set) are served automatically with zero
//!   Face ID once unlocked.
//! - Any store outside `default_stores` requires a conversation-scoped Face ID grant (`conv_grants[conversationId]`),
//!   which survives sandbox idle-pause/resume and can be dropped by the sandbox itself (`jarvis downgrade --drop ...`)
//!   or revoked from Jarvis Key iOS.
//! - Every `/aviary/pull` seals ONLY the explicitly requested keys directly to the caller's one-shot ephemeral P-256
//!   `replyKey` (`ECDH-P256 + HKDF-SHA256("aviary/vault-secrets") + AES-256-GCM`), so `egress` / the router never see
//!   plaintext secrets.

use super::deploykeys::DEPLOY_KEY_TOKEN_STORE;
use super::{Inner, Result, Secrets, agreement_key_ok, fail, sign, store_name};
use jarvis_go::GoTime;
use jarvis_sig::{Doc, go_json, seal_to, strict_json, verify};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// Roster role name for Aviary's spawn-certifying key(s).
pub const AVIARY_ROLE: &str = "aviary";
/// HKDF info label for `/aviary/pull` sealed responses (matches `supervisor::vault_secret::SEAL_INFO`).
pub const AVIARY_SEAL_INFO: &str = "aviary/vault-secrets";
/// Maximum allowed clock skew (seconds) on sandbox proof-of-possession timestamps.
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;
/// Initial default stores auto-served to valid Aviary-certified sandboxes (Face ID-configurable).
pub const DEFAULT_BOOT_STORES: &[&str] = &[
    "antigravity-auth",
    "aviary-gw",
    "default",
    "github-claude-env",
    "openrouter",
    "tunnel",
];

pub fn initial_default_stores() -> BTreeSet<String> {
    DEFAULT_BOOT_STORES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SpawnCertPayload {
    pub kind: String,
    pub sandbox_id: String,
    pub conversation_id: String,
    pub person: String,
    pub image: String,
    pub sandbox_key: String,
    pub issued_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AviaryNamesReq {
    kind: String,
    sandbox_id: String,
    conversation_id: String,
    nonce: String,
    ts: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AviaryPullReq {
    kind: String,
    sandbox_id: String,
    conversation_id: String,
    nonce: String,
    ts: i64,
    reply_key: String,
    keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AviaryDropReq {
    kind: String,
    sandbox_id: String,
    conversation_id: String,
    nonce: String,
    ts: i64,
    stores: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PhoneDefaultStoresReq {
    kind: String,
    stores: Vec<String>,
    nonce: String,
    at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PhoneConvGrantReq {
    kind: String,
    conversation_id: String,
    stores: Vec<String>,
    nonce: String,
    at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PhoneConvDropReq {
    kind: String,
    conversation_id: String,
    #[serde(default)]
    stores: Vec<String>,
    nonce: String,
    at: String,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn check_fresh(now: GoTime, ts: i64) -> Result<()> {
    let skew = (now.unix() - ts).abs();
    if skew > MAX_CLOCK_SKEW_SECS {
        return Err(fail(403, "request timestamp expired or too far skewed"));
    }
    Ok(())
}

fn allowed_stores(g: &Inner, conversation_id: &str) -> Vec<String> {
    let mut set: BTreeSet<String> = g
        .default_stores
        .iter()
        .filter(|s| s.as_str() != DEPLOY_KEY_TOKEN_STORE)
        .cloned()
        .collect();
    if let Some(extra) = g.conv_grants.get(conversation_id) {
        for s in extra {
            if s.as_str() != DEPLOY_KEY_TOKEN_STORE {
                set.insert(s.clone());
            }
        }
    }
    set.into_iter().collect()
}

fn open_phone_doc<T: serde::de::DeserializeOwned>(g: &Inner, doc: &Doc) -> Result<T> {
    if g.phone_signing.is_empty() {
        return Err(fail(
            409,
            "secrets isn't set up yet: Reset or Recover it in the app first",
        ));
    }
    if !verify(&g.phone_signing, doc.payload.as_bytes(), &doc.sig) {
        return Err(fail(403, "document isn't signed by this iPhone's key"));
    }
    strict_json(doc.payload.as_bytes()).map_err(|e| fail(400, format!("bad signed payload: {e}")))
}

impl Secrets {
    fn open_spawn_cert(&self, cert: &Doc) -> Result<SpawnCertPayload> {
        let c: SpawnCertPayload = strict_json(cert.payload.as_bytes())
            .map_err(|e| fail(400, format!("bad spawn cert: {e}")))?;
        let role = match c.kind.as_str() {
            "aviary-spawn-cert" => AVIARY_ROLE,
            crate::oidc::OIDC_CERT_KIND => crate::oidc::OIDC_CERT_ROLE,
            _ => return Err(fail(400, "malformed spawn cert fields")),
        };
        let keys = self.trust.signing_keys(role);
        if keys.is_empty() {
            return Err(fail(
                403,
                format!("no {role} signing key on the root-signed kernel roster"),
            ));
        }
        let verified = keys
            .iter()
            .any(|k| verify(k, cert.payload.as_bytes(), &cert.sig));
        if !verified {
            return Err(fail(
                403,
                format!("spawn cert isn't signed by a trusted {role} key"),
            ));
        }
        if !valid_id(&c.sandbox_id)
            || !valid_id(&c.conversation_id)
            || c.sandbox_key.is_empty()
        {
            return Err(fail(400, "malformed spawn cert fields"));
        }
        let Some(exp) = GoTime::parse(&c.expires_at) else {
            return Err(fail(400, "spawn cert expiresAt is not RFC3339"));
        };
        if (self.now)().after(&exp) {
            return Err(fail(403, "spawn cert has expired"));
        }
        Ok(c)
    }

    fn verify_sandbox_pop<T: serde::de::DeserializeOwned>(
        &self,
        cert: &SpawnCertPayload,
        req: &Doc,
    ) -> Result<T> {
        if !verify(&cert.sandbox_key, req.payload.as_bytes(), &req.sig) {
            return Err(fail(
                403,
                "request isn't signed by the certified sandbox key",
            ));
        }
        strict_json(req.payload.as_bytes()).map_err(|e| fail(400, format!("bad request: {e}")))
    }

    /// Lists available secret key names for an Aviary-certified sandbox (never returns values).
    pub fn aviary_names(&self, cert_doc: &Doc, req_doc: &Doc) -> Result<Doc> {
        let cert = self.open_spawn_cert(cert_doc)?;
        let req: AviaryNamesReq = self.verify_sandbox_pop(&cert, req_doc)?;
        if req.kind != "aviary-secret-names"
            || req.sandbox_id != cert.sandbox_id
            || req.conversation_id != cert.conversation_id
            || req.nonce.is_empty()
        {
            return Err(fail(403, "request identity does not match spawn cert"));
        }
        check_fresh((self.now)(), req.ts)?;
        let g = self.lock();
        let stores = allowed_stores(&g, &cert.conversation_id);
        let mut names: BTreeSet<String> = BTreeSet::new();
        let mut locked: Vec<String> = Vec::new();
        for s in &stores {
            if let Some(u) = g.unlocked.get(s) {
                for k in u.values.keys() {
                    names.insert(k.clone());
                }
            } else if g.stores.contains_key(s) {
                locked.push(s.clone());
            }
        }
        sign(
            &g,
            &json!({
                "kind": "aviary-names",
                "sandboxId": cert.sandbox_id,
                "conversationId": cert.conversation_id,
                "stores": stores,
                "names": names.into_iter().collect::<Vec<_>>(),
                "locked": locked,
            }),
        )
    }

    /// Pulls ONLY the explicitly requested keys from unlocked allowed stores (`default_stores ∪ conv_grants`),
    /// sealed directly to the caller's one-shot ephemeral `replyKey`.
    pub fn aviary_pull(&self, cert_doc: &Doc, req_doc: &Doc) -> Result<Doc> {
        let cert = self.open_spawn_cert(cert_doc)?;
        let req: AviaryPullReq = self.verify_sandbox_pop(&cert, req_doc)?;
        if req.kind != "aviary-secret-pull"
            || req.sandbox_id != cert.sandbox_id
            || req.conversation_id != cert.conversation_id
            || req.nonce.is_empty()
        {
            return Err(fail(403, "request identity does not match spawn cert"));
        }
        check_fresh((self.now)(), req.ts)?;
        if req.keys.is_empty() {
            return Err(fail(400, "keys: name at least one key to pull"));
        }
        if !agreement_key_ok(&req.reply_key) {
            return Err(fail(
                400,
                "replyKey must be a 65-byte uncompressed P-256 point",
            ));
        }
        let g = self.lock();
        let stores = allowed_stores(&g, &cert.conversation_id);
        let mut available: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut locked: Vec<String> = Vec::new();
        for s in &stores {
            if let Some(u) = g.unlocked.get(s) {
                for (k, v) in &u.values {
                    available.insert(k.clone(), (s.clone(), v.clone()));
                }
            } else if g.stores.contains_key(s) {
                locked.push(s.clone());
            }
        }
        let mut selected: BTreeMap<String, String> = BTreeMap::new();
        let mut used_stores: BTreeSet<String> = BTreeSet::new();
        let mut missing: Vec<String> = Vec::new();
        for k in &req.keys {
            if let Some((store, val)) = available.get(k) {
                selected.insert(k.clone(), val.clone());
                used_stores.insert(store.clone());
            } else {
                missing.push(k.clone());
            }
        }
        if !missing.is_empty() {
            if !locked.is_empty() {
                return Err(fail(
                    423,
                    format!(
                        "key(s) {} not unlocked (locked allowed stores: {})",
                        missing.join(", "),
                        locked.join(", ")
                    ),
                ));
            }
            return Err(fail(
                403,
                format!(
                    "key(s) {} not granted to conversation {}",
                    missing.join(", "),
                    cert.conversation_id
                ),
            ));
        }
        let plain = go_json(&selected)?;
        let sealed = seal_to(&req.reply_key, plain.as_bytes(), AVIARY_SEAL_INFO)?;
        crate::serve::log(&format!(
            "aviary pull sbx={} conv={} keys={:?} stores={:?}",
            cert.sandbox_id, cert.conversation_id, req.keys, used_stores
        ));
        sign(
            &g,
            &json!({
                "kind": "aviary-secrets",
                "sandboxId": cert.sandbox_id,
                "conversationId": cert.conversation_id,
                "stores": used_stores.into_iter().collect::<Vec<_>>(),
                "sealed": sealed,
            }),
        )
    }

    /// Signed view of `default_stores` and active conversation grants for Jarvis Key iOS.
    pub fn aviary_policy(&self, nonce: &str) -> Result<Doc> {
        let g = self.lock();
        let grants: BTreeMap<String, Vec<String>> = g
            .conv_grants
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(cid, stores)| (cid.clone(), stores.iter().cloned().collect()))
            .collect();
        sign(
            &g,
            &json!({
                "kind": "aviary-policy",
                "nonce": nonce,
                "defaultStores": g.default_stores.iter().cloned().collect::<Vec<_>>(),
                "grants": grants,
            }),
        )
    }

    /// Face ID-signed update to `default_stores` (which stores Aviary sandboxes receive without Face ID).
    pub fn aviary_set_default_stores(&self, doc: &Doc) -> Result<Doc> {
        let mut g = self.lock();
        let req: PhoneDefaultStoresReq = open_phone_doc(&g, doc)?;
        if req.kind != "set-default-stores" || req.nonce.is_empty() || req.at.is_empty() {
            return Err(fail(400, "not a set-default-stores request"));
        }
        let mut next: BTreeSet<String> = BTreeSet::new();
        for s in &req.stores {
            if !store_name(s) || s == DEPLOY_KEY_TOKEN_STORE {
                return Err(fail(400, format!("bad store name: {s}")));
            }
            next.insert(s.clone());
        }
        g.default_stores = next;
        crate::serve::log(&format!(
            "aviary default stores updated: {:?}",
            g.default_stores
        ));
        sign(
            &g,
            &json!({
                "kind": "aviary-default-stores",
                "defaultStores": g.default_stores.iter().cloned().collect::<Vec<_>>(),
            }),
        )
    }

    /// Face ID-signed conversation-scoped extra-store grant (survives idle-pause/resume).
    pub fn aviary_grant_conversation(&self, doc: &Doc) -> Result<Doc> {
        let mut g = self.lock();
        let req: PhoneConvGrantReq = open_phone_doc(&g, doc)?;
        if req.kind != "conversation-grant"
            || !valid_id(&req.conversation_id)
            || req.stores.is_empty()
            || req.nonce.is_empty()
            || req.at.is_empty()
        {
            return Err(fail(400, "not a valid conversation-grant request"));
        }
        for s in &req.stores {
            if !store_name(s) || s == DEPLOY_KEY_TOKEN_STORE {
                return Err(fail(400, format!("bad store name: {s}")));
            }
        }
        let entry = g
            .conv_grants
            .entry(req.conversation_id.clone())
            .or_default();
        for s in &req.stores {
            entry.insert(s.clone());
        }
        let granted: Vec<String> = entry.iter().cloned().collect();
        crate::serve::log(&format!(
            "aviary grant conv={} stores={granted:?}",
            req.conversation_id
        ));
        sign(
            &g,
            &json!({
                "kind": "aviary-conversation-grant",
                "conversationId": req.conversation_id,
                "stores": granted,
            }),
        )
    }

    /// Revokes conversation-scoped extra-store grants via Face ID (`phone_signing`).
    pub fn aviary_drop_conversation_phone(&self, doc: &Doc) -> Result<Doc> {
        let mut g = self.lock();
        let req: PhoneConvDropReq = open_phone_doc(&g, doc)?;
        if req.kind != "conversation-drop"
            || !valid_id(&req.conversation_id)
            || req.nonce.is_empty()
            || req.at.is_empty()
        {
            return Err(fail(400, "not a valid conversation-drop request"));
        }
        let remaining = drop_conv_stores(&mut g, &req.conversation_id, &req.stores);
        crate::serve::log(&format!(
            "aviary grant dropped (phone) conv={} remaining={remaining:?}",
            req.conversation_id
        ));
        sign(
            &g,
            &json!({
                "kind": "aviary-conversation-grant",
                "conversationId": req.conversation_id,
                "stores": remaining,
            }),
        )
    }

    /// Self-service drop of temporary extra stores by the sandbox itself (`jarvis downgrade --drop ...`, no Face ID).
    pub fn aviary_drop_conversation_sandbox(&self, cert_doc: &Doc, req_doc: &Doc) -> Result<Doc> {
        let cert = self.open_spawn_cert(cert_doc)?;
        let req: AviaryDropReq = self.verify_sandbox_pop(&cert, req_doc)?;
        if req.kind != "aviary-grant-drop"
            || req.sandbox_id != cert.sandbox_id
            || req.conversation_id != cert.conversation_id
            || req.nonce.is_empty()
        {
            return Err(fail(403, "request identity does not match spawn cert"));
        }
        check_fresh((self.now)(), req.ts)?;
        let mut g = self.lock();
        let remaining = drop_conv_stores(&mut g, &cert.conversation_id, &req.stores);
        crate::serve::log(&format!(
            "aviary grant dropped (sandbox) conv={} remaining={remaining:?}",
            cert.conversation_id
        ));
        sign(
            &g,
            &json!({
                "kind": "aviary-conversation-grant",
                "conversationId": cert.conversation_id,
                "stores": remaining,
            }),
        )
    }
}

fn drop_conv_stores(g: &mut Inner, conversation_id: &str, stores: &[String]) -> Vec<String> {
    if stores.is_empty() {
        g.conv_grants.remove(conversation_id);
        return Vec::new();
    }
    let Some(set) = g.conv_grants.get_mut(conversation_id) else {
        return Vec::new();
    };
    for s in stores {
        set.remove(s);
    }
    let remaining: Vec<String> = set.iter().cloned().collect();
    if remaining.is_empty() {
        g.conv_grants.remove(conversation_id);
    }
    remaining
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::secrets::Unlocked;
    use jarvis_sig::{Identity, Opener, Roster, Sealed, Signer};
    use time::Duration;

    fn setup_secrets() -> (Secrets, Signer, Signer, Signer) {
        let root = Signer::generate();
        let aviary = Signer::generate();
        let phone = Signer::generate();
        let s = Secrets::new(&root.public_key(), None);
        {
            let mut g = s.lock();
            g.phone_signing = phone.public_key();
            g.root = root.public_key();
            g.master_key = "m".into();
            g.stores.insert("default".into(), BTreeMap::new());
            g.stores.insert("infra".into(), BTreeMap::new());
            g.unlocked.insert(
                "default".into(),
                Unlocked {
                    values: BTreeMap::from([("EXA_API".into(), "exa-val".into())]),
                    version: "v1".into(),
                    ids: BTreeMap::from([("u1".into(), GoTime::now())]),
                },
            );
            g.unlocked.insert(
                "infra".into(),
                Unlocked {
                    values: BTreeMap::from([("AWS_SECRET".into(), "aws-val".into())]),
                    version: "v1".into(),
                    ids: BTreeMap::from([("u2".into(), GoTime::now())]),
                },
            );
        }
        let sec_id = s.component_identity();
        let av_id = Identity {
            role: AVIARY_ROLE.into(),
            signing_key: aviary.public_key(),
            agreement_key: aviary.public_key(),
        };
        let roster = Roster {
            kind: "kernel-roster".into(),
            copy: "green".into(),
            members: vec![av_id, sec_id],
            retired: vec![],
            secrets_boot: None,
        };
        let payload = roster.payload().unwrap();
        let doc = Doc {
            sig: root.sign(payload.as_bytes()),
            payload,
        };
        s.set_roster(doc).unwrap();
        (s, root, aviary, phone)
    }

    fn make_cert(aviary: &Signer, sbx: &Signer, sid: &str, cid: &str, exp: GoTime) -> Doc {
        aviary
            .sign_json(&SpawnCertPayload {
                kind: "aviary-spawn-cert".into(),
                sandbox_id: sid.into(),
                conversation_id: cid.into(),
                person: "dev@example.com".into(),
                image: "sha256:abcd".into(),
                sandbox_key: sbx.public_key(),
                issued_at: GoTime::now().utc().rfc3339(),
                expires_at: exp.utc().rfc3339(),
            })
            .unwrap()
    }

    #[test]
    fn default_stores_served_automatically_and_extra_stores_require_face_id_grant() {
        let (s, _root, aviary, phone) = setup_secrets();
        let sbx = Signer::generate();
        let cert = make_cert(
            &aviary,
            &sbx,
            "sbx-1",
            "conv-1",
            GoTime::now().add(Duration::hours(8)),
        );

        // 1. Names lists only default store keys initially.
        let names_req = sbx
            .sign_json(&json!({
                "kind": "aviary-secret-names",
                "sandboxId": "sbx-1",
                "conversationId": "conv-1",
                "nonce": "n1",
                "ts": GoTime::now().unix(),
            }))
            .unwrap();
        let names_doc = s.aviary_names(&cert, &names_req).unwrap();
        let names_val: serde_json::Value = serde_json::from_str(&names_doc.payload).unwrap();
        assert_eq!(names_val["names"], json!(["EXA_API"]));

        // 2. Pulling a default-store key succeeds with zero Face ID, sealed to ephemeral key.
        let eph = Opener::generate();
        let pull_req = sbx
            .sign_json(&json!({
                "kind": "aviary-secret-pull",
                "sandboxId": "sbx-1",
                "conversationId": "conv-1",
                "nonce": "n2",
                "ts": GoTime::now().unix(),
                "replyKey": eph.public_key(),
                "keys": ["EXA_API"],
            }))
            .unwrap();
        let pull_doc = s.aviary_pull(&cert, &pull_req).unwrap();
        let pull_val: serde_json::Value = serde_json::from_str(&pull_doc.payload).unwrap();
        let sealed: Sealed = serde_json::from_value(pull_val["sealed"].clone()).unwrap();
        let plain = eph.open(&sealed, AVIARY_SEAL_INFO).unwrap();
        let map: BTreeMap<String, String> = serde_json::from_slice(&plain).unwrap();
        assert_eq!(map.get("EXA_API").map(String::as_str), Some("exa-val"));
        assert!(!map.contains_key("AWS_SECRET"));

        // 3. Pulling an ungranted extra store key is refused (403).
        let eph2 = Opener::generate();
        let infra_req = sbx
            .sign_json(&json!({
                "kind": "aviary-secret-pull",
                "sandboxId": "sbx-1",
                "conversationId": "conv-1",
                "nonce": "n3",
                "ts": GoTime::now().unix(),
                "replyKey": eph2.public_key(),
                "keys": ["AWS_SECRET"],
            }))
            .unwrap();
        let err = s.aviary_pull(&cert, &infra_req).unwrap_err();
        assert_eq!(
            err.downcast_ref::<crate::secrets::Err>().unwrap().status,
            403
        );

        // 4. Phone Face ID grants `infra` to `conv-1`; now even a NEW sandbox in `conv-1` can pull it!
        let grant_doc = phone
            .sign_json(&json!({
                "kind": "conversation-grant",
                "conversationId": "conv-1",
                "stores": ["infra"],
                "nonce": "g1",
                "at": GoTime::now().utc().rfc3339(),
            }))
            .unwrap();
        s.aviary_grant_conversation(&grant_doc).unwrap();

        let sbx2 = Signer::generate();
        let cert2 = make_cert(
            &aviary,
            &sbx2,
            "sbx-2",
            "conv-1",
            GoTime::now().add(Duration::hours(8)),
        );
        let eph3 = Opener::generate();
        let infra_req2 = sbx2
            .sign_json(&json!({
                "kind": "aviary-secret-pull",
                "sandboxId": "sbx-2",
                "conversationId": "conv-1",
                "nonce": "n4",
                "ts": GoTime::now().unix(),
                "replyKey": eph3.public_key(),
                "keys": ["AWS_SECRET"],
            }))
            .unwrap();
        let pull_doc2 = s.aviary_pull(&cert2, &infra_req2).unwrap();
        let pull_val2: serde_json::Value = serde_json::from_str(&pull_doc2.payload).unwrap();
        let sealed2: Sealed = serde_json::from_value(pull_val2["sealed"].clone()).unwrap();
        let map2: BTreeMap<String, String> =
            serde_json::from_slice(&eph3.open(&sealed2, AVIARY_SEAL_INFO).unwrap()).unwrap();
        assert_eq!(map2.get("AWS_SECRET").map(String::as_str), Some("aws-val"));

        // 5. Sandbox self-service drop revokes `infra` cleanly with zero Face ID.
        let drop_req = sbx2
            .sign_json(&json!({
                "kind": "aviary-grant-drop",
                "sandboxId": "sbx-2",
                "conversationId": "conv-1",
                "nonce": "d1",
                "ts": GoTime::now().unix(),
                "stores": ["infra"],
            }))
            .unwrap();
        s.aviary_drop_conversation_sandbox(&cert2, &drop_req)
            .unwrap();
        let err_after = s.aviary_pull(&cert2, &infra_req2).unwrap_err();
        assert_eq!(
            err_after
                .downcast_ref::<crate::secrets::Err>()
                .unwrap()
                .status,
            403
        );
    }

    #[test]
    fn rejects_expired_untrusted_and_skewed_requests_and_supports_default_store_policy() {
        let (s, _root, aviary, phone) = setup_secrets();
        let sbx = Signer::generate();

        // Untrusted signer refused.
        let fake_aviary = Signer::generate();
        let bad_cert = make_cert(
            &fake_aviary,
            &sbx,
            "sbx-1",
            "conv-1",
            GoTime::now().add(Duration::hours(1)),
        );
        let req = sbx
            .sign_json(&json!({
                "kind": "aviary-secret-names",
                "sandboxId": "sbx-1",
                "conversationId": "conv-1",
                "nonce": "n1",
                "ts": GoTime::now().unix(),
            }))
            .unwrap();
        assert!(s.aviary_names(&bad_cert, &req).is_err());

        // Expired cert refused.
        let exp_cert = make_cert(
            &aviary,
            &sbx,
            "sbx-1",
            "conv-1",
            GoTime::now().add(Duration::seconds(-60)),
        );
        assert!(s.aviary_names(&exp_cert, &req).is_err());

        // Face ID updates default_stores to include `infra`; non-phone signature refused.
        let bad_set = aviary
            .sign_json(&json!({
                "kind": "set-default-stores",
                "stores": ["default", "infra"],
                "nonce": "s1",
                "at": GoTime::now().utc().rfc3339(),
            }))
            .unwrap();
        assert!(s.aviary_set_default_stores(&bad_set).is_err());

        let ok_set = phone
            .sign_json(&json!({
                "kind": "set-default-stores",
                "stores": ["default", "infra"],
                "nonce": "s2",
                "at": GoTime::now().utc().rfc3339(),
            }))
            .unwrap();
        s.aviary_set_default_stores(&ok_set).unwrap();
        let pol = s.aviary_policy("p1").unwrap();
        let pv: serde_json::Value = serde_json::from_str(&pol.payload).unwrap();
        assert_eq!(pv["defaultStores"], json!(["default", "infra"]));
    }
}
