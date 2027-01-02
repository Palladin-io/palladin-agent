use palladin_api::{CredentialAccess, CredentialMethod};
use palladin_core::terminal::shorten_identifier;

pub const EX_OK: u8 = 0;
pub const EX_GENERIC: u8 = 1;
pub const EX_TEMPFAIL: u8 = 75;
pub const EX_NOPERM: u8 = 77;

#[must_use]
pub const fn exit_code_for_access(access: &CredentialAccess) -> u8 {
    match access {
        CredentialAccess::Granted { .. } => EX_OK,
        CredentialAccess::Pending { .. } | CredentialAccess::Unavailable => EX_TEMPFAIL,
        CredentialAccess::Denied
        | CredentialAccess::UpgradeDenied { .. }
        | CredentialAccess::Revoked
        | CredentialAccess::Expired
        | CredentialAccess::Consumed
        | CredentialAccess::MethodNotAllowed { .. }
        | CredentialAccess::FullGrantMethodNotAllowed { .. }
        | CredentialAccess::ScriptExecOnly
        | CredentialAccess::InjectOnly
        | CredentialAccess::Blocked => EX_NOPERM,
    }
}

#[must_use]
pub fn access_message(access: &CredentialAccess, method: CredentialMethod) -> Option<String> {
    match access {
        CredentialAccess::Granted { .. } => None,
        CredentialAccess::Pending {
            grant_id,
            upgrades_grant_id: None,
            ..
        } => Some(format!(
            "Access requested (grant {}) - awaiting user approval. Try again shortly.",
            shorten_identifier(grant_id)
        )),
        CredentialAccess::Pending {
            grant_id,
            upgrades_grant_id: Some(current),
            ..
        } => Some(format!(
            "Requested permission to use {} (request {}) - awaiting user approval. The current grant ({}) stays active with its methods. Try again shortly.",
            method_name(method),
            shorten_identifier(grant_id),
            shorten_identifier(current)
        )),
        CredentialAccess::Denied => Some("Access was denied by the vault owner.".to_owned()),
        CredentialAccess::UpgradeDenied {
            grant_id,
            upgrades_grant_id,
        } => Some(format!(
            "A member denied permission to use {} (request {}). The current grant ({}) stays active - use a method it allows.",
            method_name(method),
            shorten_identifier(grant_id),
            shorten_identifier(upgrades_grant_id)
        )),
        CredentialAccess::Revoked => {
            Some("Access to this credential was revoked.".to_owned())
        }
        CredentialAccess::Expired => {
            Some("The grant for this credential has expired.".to_owned())
        }
        CredentialAccess::Consumed => {
            Some("The grant has no remaining uses (consumed).".to_owned())
        }
        CredentialAccess::Unavailable => Some(
            "A grant covers this entry but no credential material is available yet - request access."
                .to_owned(),
        ),
        CredentialAccess::Blocked => Some("This Agent is deactivated.".to_owned()),
        CredentialAccess::MethodNotAllowed {
            grant_id,
            approved_methods,
        } => Some(method_not_allowed_message(
            method,
            grant_id.as_deref(),
            *approved_methods,
        )),
        CredentialAccess::FullGrantMethodNotAllowed { grant_id } => Some(format!(
            "The Full grant ({}) does not permit {}. An Agent cannot widen a Full grant by request - ask a member to change the Full grant in Palladin.",
            shorten_identifier(grant_id),
            method_name(method)
        )),
        CredentialAccess::InjectOnly => Some(
            "This entry can only be used through palladin inject - a passkey or payment card is never revealed or passed to a command."
                .to_owned(),
        ),
        CredentialAccess::ScriptExecOnly => Some(
            "Script entries can only be executed - run palladin exec without a command to execute the stored script."
                .to_owned(),
        ),
    }
}

/// With the active grant named, Palladin turns a repeated request with a reason into a request
/// to widen that grant. Script execution denials name no grant.
fn method_not_allowed_message(
    method: CredentialMethod,
    grant_id: Option<&str>,
    approved_methods: Option<u16>,
) -> String {
    let requested = method_name(method);
    let alternatives = [
        CredentialMethod::Exec,
        CredentialMethod::Inject,
        CredentialMethod::Get,
    ]
    .into_iter()
    .filter(|candidate| *candidate != method)
    .filter(|candidate| approved_methods.is_none_or(|approved| approved & candidate.bit() != 0))
    .map(|candidate| format!("palladin {}", method_name(candidate)))
    .collect::<Vec<_>>()
    .join(" or ");
    let Some(grant_id) = grant_id else {
        return format!(
            "This grant does not permit {requested}. The owner restricted how this credential may be used - try {alternatives}, or ask them to allow {requested}."
        );
    };
    let alternatives = if alternatives.is_empty() {
        String::new()
    } else {
        format!("try {alternatives}, or ")
    };
    format!(
        "This grant ({}) does not permit {requested}. The owner restricted how this credential may be used - {alternatives}repeat the request with a reason to ask a member to also allow {requested}.",
        shorten_identifier(grant_id)
    )
}

const fn method_name(method: CredentialMethod) -> &'static str {
    match method {
        CredentialMethod::Get => "get",
        CredentialMethod::Exec => "exec",
        CredentialMethod::Inject => "inject",
        CredentialMethod::Hermes => "Hermes",
        CredentialMethod::Playwright => "Playwright",
    }
}

#[cfg(test)]
mod tests {
    use palladin_api::{CredentialAccess, CredentialMethod};

    use super::{EX_NOPERM, EX_TEMPFAIL, access_message, exit_code_for_access};

    #[test]
    fn every_access_state_has_the_expected_retry_class() {
        for access in [
            CredentialAccess::Pending {
                grant_id: "grant-1".to_owned(),
                created: None,
                poll_interval_ms: None,
                max_wait_ms: None,
                upgrades_grant_id: None,
            },
            CredentialAccess::Unavailable,
        ] {
            assert_eq!(exit_code_for_access(&access), EX_TEMPFAIL);
        }
        for access in [
            CredentialAccess::Denied,
            CredentialAccess::Revoked,
            CredentialAccess::Expired,
            CredentialAccess::Consumed,
            CredentialAccess::MethodNotAllowed {
                grant_id: None,
                approved_methods: None,
            },
            CredentialAccess::UpgradeDenied {
                grant_id: "request-1".to_owned(),
                upgrades_grant_id: "grant-1".to_owned(),
            },
            CredentialAccess::FullGrantMethodNotAllowed {
                grant_id: "grant-1".to_owned(),
            },
            CredentialAccess::ScriptExecOnly,
            CredentialAccess::InjectOnly,
            CredentialAccess::Blocked,
        ] {
            assert_eq!(exit_code_for_access(&access), EX_NOPERM);
            assert!(access_message(&access, CredentialMethod::Get).is_some());
        }
    }

    #[test]
    fn method_denial_names_the_browser_channel() {
        for (method, name) in [
            (CredentialMethod::Hermes, "Hermes"),
            (CredentialMethod::Playwright, "Playwright"),
        ] {
            let denial = CredentialAccess::MethodNotAllowed {
                grant_id: None,
                approved_methods: None,
            };
            let message = access_message(&denial, method).expect("message");
            assert!(message.starts_with(&format!("This grant does not permit {name}.")));
            assert!(message.contains("palladin exec or palladin inject or palladin get"));
        }
    }

    #[test]
    fn pending_message_shortens_long_public_grant_ids() {
        let message = access_message(
            &CredentialAccess::Pending {
                grant_id: "1234567890abcdefghijklmnopqrstuvwxyz".to_owned(),
                created: None,
                poll_interval_ms: None,
                max_wait_ms: None,
                upgrades_grant_id: None,
            },
            CredentialMethod::Get,
        )
        .expect("message");
        assert!(message.contains("12345678…uvwxyz"));
        assert!(!message.contains("1234567890abcdefghijklmnopqrstuvwxyz"));
    }

    const REQUEST: &str = "aaaaaaaa-1111-4111-8111-111111111111";
    const CURRENT: &str = "bbbbbbbb-2222-4222-8222-222222222222";

    #[test]
    fn a_missing_method_names_the_allowed_ones_and_how_to_ask() {
        let denial = CredentialAccess::MethodNotAllowed {
            grant_id: Some(CURRENT.to_owned()),
            approved_methods: Some(CredentialMethod::Exec.bit()),
        };
        let message = access_message(&denial, CredentialMethod::Get).expect("message");
        assert_eq!(
            message,
            "This grant (bbbbbbbb…222222) does not permit get. The owner restricted how this credential may be used - try palladin exec, or repeat the request with a reason to ask a member to also allow get."
        );
        assert_eq!(exit_code_for_access(&denial), EX_NOPERM);
    }

    #[test]
    fn an_upgrade_request_keeps_the_current_grant_in_every_answer() {
        let pending = CredentialAccess::Pending {
            grant_id: REQUEST.to_owned(),
            created: Some(true),
            poll_interval_ms: None,
            max_wait_ms: None,
            upgrades_grant_id: Some(CURRENT.to_owned()),
        };
        assert_eq!(
            access_message(&pending, CredentialMethod::Get).expect("message"),
            "Requested permission to use get (request aaaaaaaa…111111) - awaiting user approval. The current grant (bbbbbbbb…222222) stays active with its methods. Try again shortly."
        );
        assert_eq!(exit_code_for_access(&pending), EX_TEMPFAIL);

        let denied = CredentialAccess::UpgradeDenied {
            grant_id: REQUEST.to_owned(),
            upgrades_grant_id: CURRENT.to_owned(),
        };
        assert_eq!(
            access_message(&denied, CredentialMethod::Inject).expect("message"),
            "A member denied permission to use inject (request aaaaaaaa…111111). The current grant (bbbbbbbb…222222) stays active - use a method it allows."
        );
        assert_eq!(exit_code_for_access(&denied), EX_NOPERM);
    }

    #[test]
    fn a_full_grant_sends_the_agent_to_a_member() {
        let denial = CredentialAccess::FullGrantMethodNotAllowed {
            grant_id: CURRENT.to_owned(),
        };
        assert_eq!(
            access_message(&denial, CredentialMethod::Get).expect("message"),
            "The Full grant (bbbbbbbb…222222) does not permit get. An Agent cannot widen a Full grant by request - ask a member to change the Full grant in Palladin."
        );
        assert_eq!(exit_code_for_access(&denial), EX_NOPERM);
    }
}
