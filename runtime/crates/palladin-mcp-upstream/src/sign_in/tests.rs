use super::*;

const ISSUER: &str = "https://auth.example.com";

fn cases(group: &str) -> Vec<Value> {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../../contracts/mcp-access/client/oauth-cases.json"
    ))
    .expect("cases");
    cases[group].as_array().expect(group).clone()
}

/// Complete metadata with the fields of a case.
fn server(fields: &Value) -> Result<AuthorizationServer, SignInError> {
    let mut metadata = json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/authorize"),
        "token_endpoint": format!("{ISSUER}/token"),
        "code_challenge_methods_supported": ["S256"],
    });
    for (name, value) in fields.as_object().expect("fields") {
        metadata[name] = value.clone();
    }
    let metadata = serde_json::from_value(metadata).expect("metadata");
    AuthorizationServer::checked(&metadata, ISSUER)
}

fn authorization(server: AuthorizationServer, redirect_uri: &str) -> Authorization {
    let request = SignInRequest {
        client_id: "synthetic-client",
        redirect_uri,
        resource: "https://mcp.example.com/mcp",
        scopes: &["mcp".to_owned(), "openid".to_owned()],
    };
    Authorization::new(server, &request).expect("authorization")
}

#[test]
fn the_client_follows_the_shared_cases() {
    for case in cases("clientRegistration") {
        // No client of v1 is registered beforehand.
        if case["preRegistered"] == true {
            continue;
        }
        let kind = server(&case["metadata"])
            .expect("server")
            .client_kind(case["clientMetadataUrl"].as_str());
        let kind = kind.map(|kind| match kind {
            ClientKind::MetadataDocument(_) => "clientMetadataDocument",
            ClientKind::Registration => "dynamicRegistration",
        });
        assert_eq!(json!(kind), case["expected"], "{}", case["name"]);
    }
}

#[test]
fn the_issuer_of_the_answer_follows_the_shared_cases() {
    for case in cases("authorizationResponseIssuer") {
        let supported = case["issParameterSupported"] == true;
        let server = server(&json!({
            "authorization_response_iss_parameter_supported": supported,
        }));
        let authorization = authorization(server.expect("server"), "http://127.0.0.1:1/callback");
        let answer = |parameter: (&str, &str)| {
            let mut query = url::form_urlencoded::Serializer::new(String::new());
            query.append_pair("state", &authorization.state);
            query.extend_pairs(case["iss"].as_str().map(|iss| ("iss", iss)));
            let query = query.append_pair(parameter.0, parameter.1).finish();
            authorization.code_of(&query).expect("about this sign-in")
        };
        let code = answer(("code", "synthetic-code"));
        assert_eq!(code.is_ok(), case["accepted"] == true, "{}", case["name"]);
        // A foreign error is no better than a foreign code.
        let refused = answer(("error", "access_denied")).expect_err("refused");
        let expected = case["code"].as_str().unwrap_or("sign-in-failed");
        assert_eq!(refused.code(), expected, "{}", case["name"]);
    }
}

#[test]
fn without_iss_both_endpoints_belong_to_the_issuer() {
    let other = "https://other.example.com";
    for field in ["authorization_endpoint", "token_endpoint"] {
        for iss in [Value::Bool(false), Value::Bool(true)] {
            let found = server(&json!({
                field: format!("{other}/x"),
                "authorization_response_iss_parameter_supported": iss,
            }));
            match found {
                Ok(_) => assert_eq!(iss, true),
                Err(error) => {
                    assert_eq!((iss, error.code()), (json!(false), "mcp-issuer-mismatch"))
                }
            }
        }
    }
    // It can only hand out an ID that anybody could register.
    assert!(server(&json!({ "registration_endpoint": format!("{other}/x") })).is_ok());
    for unusable in ["http://auth.example.com/x", "https://127.0.0.1/x", ""] {
        assert!(server(&json!({ "authorization_endpoint": unusable })).is_err());
    }
}

#[test]
fn the_account_follows_the_shared_cases() {
    for case in cases("subject") {
        let token = |claims: &Value| {
            claims["sub"]
                .as_str()
                .map(|subject| json!({ "sub": subject }).to_string())
                .map(|claims| {
                    SecretString::from(format!("e30.{}.x", URL_SAFE_NO_PAD.encode(claims)))
                })
        };
        let grant = TokenGrant {
            access_token: token(&case["accessTokenClaims"]).unwrap_or_else(|| "opaque".into()),
            expires_in: None,
            refresh_token: None,
            refresh_expires_in: None,
            scopes: None,
            id_token: token(&case["idTokenClaims"]),
        };
        let scopes: Vec<String> = serde_json::from_value(case["scopes"].clone()).expect("scopes");
        assert_eq!(
            json!(account_of(&grant, &scopes)),
            case["expected"],
            "{}",
            case["name"]
        );
    }
}

#[test]
fn only_a_public_client_is_accepted() {
    let secret = "synthetic-secret";
    for (answer, accepted) in [
        (json!({ "client_id": "a" }), true),
        (
            json!({ "client_id": "a", "token_endpoint_auth_method": "none", "client_secret": secret }),
            true,
        ),
        (json!({ "client_id": "a", "client_secret": secret }), false),
        (
            json!({ "client_id": "a", "token_endpoint_auth_method": "client_secret_post" }),
            false,
        ),
        (json!({ "client_id": "" }), false),
        (json!({}), false),
    ] {
        assert_eq!(registered_client(&answer).is_ok(), accepted, "{answer}");
    }
}

#[test]
fn a_repeated_or_foreign_answer_gives_no_code() {
    let authorization = authorization(
        server(&json!({})).expect("server"),
        "http://127.0.0.1:1/callback",
    );
    let state = authorization.state.as_str();
    for foreign in [
        "code=a".to_owned(),
        "code=a&state=".to_owned(),
        format!("code=a&state={state}x"),
        format!("code=a&state={state}&state={state}"),
    ] {
        assert!(authorization.code_of(&foreign).is_none(), "{foreign}");
    }
    for invalid in [
        "code=a&code=b",
        "code=",
        "",
        "code=a&iss=a&iss=b",
        "error=x&code=a",
    ] {
        let answer = authorization.code_of(&format!("state={state}&{invalid}"));
        assert!(answer.expect("ours").is_err(), "{invalid}");
    }
}
