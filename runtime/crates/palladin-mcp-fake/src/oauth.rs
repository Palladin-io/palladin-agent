use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;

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
}

impl TokenIssuer {
    pub(crate) fn sign_in(&mut self) -> (String, String) {
        self.issue(self.issued + 1)
    }

    pub(crate) fn saw_reuse(&self) -> bool {
        !self.revoked_sessions.is_empty()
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
        }
        self.access_tokens.retain(|_, owner| *owner != session);
        if self.revoked_sessions.contains(&session) {
            return Err("invalid_grant");
        }
        Ok(self.issue(session))
    }

    pub(crate) fn token_endpoint(&mut self, request: &Request) -> Reply {
        let form = form(request);
        if form.get("grant_type").map(String::as_str) != Some("refresh_token") {
            return Reply::json(400, &json!({ "error": "unsupported_grant_type" }));
        }
        let refresh_token = form.get("refresh_token").map_or("", String::as_str);
        match self.refresh(refresh_token) {
            Ok((access_token, refresh_token)) => Reply::json(
                200,
                &json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": refresh_token,
                }),
            ),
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

pub(crate) fn form(request: &Request) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(&request.raw_body)
        .into_owned()
        .collect()
}
