use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{Reply, Request};

/// Issues rotating refresh tokens. Using one twice revokes the whole session, as providers do,
/// so a runtime that refreshes without the lease is caught.
#[derive(Default)]
pub(crate) struct TokenIssuer {
    issued: u32,
    access_tokens: BTreeMap<String, u32>,
    /// Refresh token to its session and whether it was already used.
    refresh_tokens: BTreeMap<String, (u32, bool)>,
    revoked_sessions: BTreeSet<u32>,
    reused: bool,
    /// Codes that were given out, with the sign-in request they answer.
    codes: BTreeMap<String, BTreeMap<String, String>>,
    registered: Vec<String>,
}

impl TokenIssuer {
    pub(crate) fn sign_in(&mut self) -> (String, String) {
        self.issue(self.issued + 1)
    }

    pub(crate) fn saw_reuse(&self) -> bool {
        self.reused
    }

    pub(crate) fn accepts(&self, access_token: &str) -> bool {
        self.access_tokens.contains_key(access_token)
    }

    pub(crate) fn refresh(
        &mut self,
        refresh_token: &str,
    ) -> Result<(String, String), &'static str> {
        let (session, used) = self
            .refresh_tokens
            .get_mut(refresh_token)
            .ok_or("invalid_grant")?;
        let session = *session;
        if std::mem::replace(used, true) {
            self.revoked_sessions.insert(session);
            self.reused = true;
        }
        self.access_tokens.retain(|_, owner| *owner != session);
        if self.revoked_sessions.contains(&session) {
            return Err("invalid_grant");
        }
        Ok(self.issue(session))
    }

    /// Ends the session of a token, as RFC 7009 wants it.
    pub(crate) fn revoke(&mut self, request: &Request) -> Reply {
        let token = form(request).remove("token").unwrap_or_default();
        let session = self.access_tokens.get(&token).copied();
        let session = session.or_else(|| self.refresh_tokens.get(&token).map(|(id, _)| *id));
        if let Some(session) = session {
            self.revoked_sessions.insert(session);
            self.access_tokens.retain(|_, owner| *owner != session);
        }
        Reply::empty(200)
    }

    pub(crate) fn register(&mut self, request: &Request) -> Reply {
        let client_id = format!("synthetic-client-{}", self.registered.len() + 1);
        self.registered.push(client_id.clone());
        let mut answer = request.body.clone();
        answer["client_id"] = json!(client_id);
        Reply::json(201, &answer)
    }

    /// The user signs in at `url` and agrees. Returns the code for the callback.
    pub(crate) fn authorize(&mut self, url: &Url) -> String {
        let asked = url.query_pairs().into_owned().collect::<BTreeMap<_, _>>();
        assert_eq!(asked["response_type"], "code");
        assert_eq!(asked["code_challenge_method"], "S256");
        let code = format!("synthetic-code-{}", self.codes.len() + 1);
        self.codes.insert(code.clone(), asked);
        code
    }

    fn redeem(&mut self, form: &BTreeMap<String, String>) -> Reply {
        let refused = Reply::json(400, &json!({ "error": "invalid_grant" }));
        let Some(asked) = form.get("code").and_then(|code| self.codes.remove(code)) else {
            return refused;
        };
        let verifier = form.get("code_verifier").map_or("", String::as_str);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let same = |name: &str| form.get(name) == asked.get(name);
        if asked["code_challenge"] != challenge
            || !["client_id", "redirect_uri", "resource"]
                .into_iter()
                .all(same)
        {
            return refused;
        }
        let (access_token, refresh_token) = self.sign_in();
        let mut answer = granted(&access_token, &refresh_token);
        answer["id_token"] = json!(id_token("synthetic-user-1"));
        answer["scope"] = json!(asked.get("scope"));
        Reply::json(200, &answer)
    }

    pub(crate) fn token_endpoint(&mut self, request: &Request) -> Reply {
        let form = form(request);
        if form.get("grant_type").map(String::as_str) == Some("authorization_code") {
            return self.redeem(&form);
        }
        if form.get("grant_type").map(String::as_str) != Some("refresh_token") {
            return Reply::json(400, &json!({ "error": "unsupported_grant_type" }));
        }
        let refresh_token = form.get("refresh_token").map_or("", String::as_str);
        match self.refresh(refresh_token) {
            Ok((access_token, refresh_token)) => {
                Reply::json(200, &granted(&access_token, &refresh_token))
            }
            Err(error) => Reply::json(400, &json!({ "error": error })),
        }
    }

    fn issue(&mut self, session: u32) -> (String, String) {
        self.issued += 1;
        let access_token = format!("synthetic-access-token-{}", self.issued);
        let refresh_token = format!("synthetic-refresh-token-{}", self.issued);
        self.access_tokens.insert(access_token.clone(), session);
        self.refresh_tokens
            .insert(refresh_token.clone(), (session, false));
        (access_token, refresh_token)
    }
}

fn granted(access_token: &str, refresh_token: &str) -> Value {
    json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": refresh_token,
    })
}

/// An unsigned JWT: only a token that comes directly from the token endpoint is ever read.
#[must_use]
pub fn id_token(subject: &str) -> String {
    let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let claims = json!({ "sub": subject });
    format!(
        "{}.{}.synthetic",
        part(&json!({ "alg": "none" })),
        part(&claims)
    )
}

pub(crate) fn form(request: &Request) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(&request.raw_body)
        .into_owned()
        .collect()
}
