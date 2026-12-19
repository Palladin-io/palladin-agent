//! Renewing OAuth tokens. The provider of the fake rotates refresh tokens and ends the session
//! when one comes back, so `saw_reuse` finds every process that renews without a right to.

use std::sync::Arc;
use std::time::{Duration, Instant};

use palladin_mcp_fake::{Chunk, FakeUpstream, Reply};
use palladin_mcp_upstream::Network;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio_util::sync::CancellationToken;

use super::fake_palladin::{FakePalladin, Lease, token_state};
use super::{
    IDENTITY_ID, LABEL, completed, connected, connected_with_api_key, failure, listed, session_of,
};
use crate::mcp::servers::Timing;
use crate::mcp::{McpCallOutcome, McpCallRequest, McpServers};
use crate::{RuntimeError, RuntimeOperation};

const OTHER_IDENTITY: &str = "33333333333333333333333333333333";

/// One renewal test at a time: their leases last seconds and their margins less than one, which
/// a machine busy with other renewal tests can use up.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Long enough for a connection on a busy machine: a timeout before that would count as a lost
/// answer. In production connecting has a shorter limit of its own.
const TOKEN_TIMEOUT: Duration = Duration::from_secs(1);
/// More than two timeouts, so that a test can tell that the runtime waited.
const RETRY_UNKNOWN_AFTER: Duration = Duration::from_secs(3);

/// The memory of one process, with waits short enough for a test.
fn process() -> McpServers {
    McpServers::with_timing(Timing {
        retry_unknown_after: RETRY_UNKNOWN_AFTER,
        extend_before_expiry: Duration::from_millis(500),
        lease_margin: Duration::from_millis(100),
        first_backoff: Duration::from_millis(50),
        ..Timing::default()
    })
}

fn network(upstream: &FakeUpstream) -> Network {
    upstream.network().with_token_timeout(TOKEN_TIMEOUT)
}

async fn call_as(
    identity: &str,
    process: &McpServers,
    palladin: &FakePalladin,
    upstream: &FakeUpstream,
    cancellation: &CancellationToken,
) -> Result<McpCallOutcome, RuntimeError> {
    let request = McpCallRequest {
        server: LABEL,
        vault: None,
        tool: "query",
        arguments: &json!({}),
    };
    session_of(
        identity,
        palladin,
        network(upstream),
        RuntimeOperation::McpCall,
    )
    .call_mcp_tool(process, request, cancellation)
    .await
}

async fn call(
    process: &McpServers,
    palladin: &FakePalladin,
    upstream: &FakeUpstream,
) -> McpCallOutcome {
    call_as(
        IDENTITY_ID,
        process,
        palladin,
        upstream,
        &CancellationToken::new(),
    )
    .await
    .expect("outcome")
}

/// The save runs beside the call. When it fails first, the runtime revokes the new tokens, and
/// the provider then also refuses the access token of the running call.
fn completed_unless_revoked(outcome: McpCallOutcome) {
    if let McpCallOutcome::Failed(failure) = &outcome {
        assert_eq!(failure.code, "upstream-unauthorized");
    }
}

async fn call_through(
    process: &McpServers,
    palladin: &FakePalladin,
    network: Network,
) -> McpCallOutcome {
    let request = McpCallRequest {
        server: LABEL,
        vault: None,
        tool: "query",
        arguments: &json!({}),
    };
    session_of(IDENTITY_ID, palladin, network, RuntimeOperation::McpCall)
        .call_mcp_tool(process, request, &CancellationToken::new())
        .await
        .expect("outcome")
}

fn in_seconds(seconds: i64) -> Value {
    let time = OffsetDateTime::now_utc() + time::Duration::seconds(seconds);
    json!(
        time.replace_nanosecond(0)
            .expect("time")
            .format(&Rfc3339)
            .expect("time")
    )
}

/// Sets when the stored access token ends, one hour after it was issued.
fn token_ends_in(palladin: &FakePalladin, seconds: i64) {
    let mut served = palladin.served();
    let state = served.token_state.as_mut().expect("state");
    state["accessTokenExpiresAt"] = in_seconds(seconds);
    state["obtainedAt"] = in_seconds(seconds - 3600);
}

fn stored(palladin: &FakePalladin, field: &str) -> String {
    let served = palladin.served();
    let state = served.token_state.as_ref().expect("state");
    state[field].as_str().expect(field).to_owned()
}

fn last_bearer(upstream: &FakeUpstream) -> String {
    let requests = upstream.requests();
    let call = requests
        .iter()
        .rfind(|request| request.method() == Some("tools/call"))
        .expect("call");
    let header = call.header("authorization").expect("token");
    header.trim_start_matches("Bearer ").to_owned()
}

#[tokio::test]
async fn a_token_about_to_end_is_renewed_and_saved() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    let old = (
        stored(&palladin, "accessToken"),
        stored(&palladin, "refreshToken"),
    );
    let before = palladin.served().token_state.clone().expect("state");
    let process = process();
    completed(call(&process, &palladin, &upstream).await);
    process.finish_renewals().await;

    assert_eq!(upstream.spent_refresh_tokens(), [old.1.as_str()]);
    assert_eq!(palladin.served().state_revision, 8);
    let mut after = palladin.served().token_state.clone().expect("state");
    assert_ne!(after["accessToken"], old.0.as_str());
    assert_ne!(after["refreshToken"], old.1.as_str());
    assert_eq!(last_bearer(&upstream), after["accessToken"]);
    // Everything that binds the tokens to their server and client is copied.
    for field in [
        "accessToken",
        "accessTokenExpiresAt",
        "refreshToken",
        "obtainedAt",
    ] {
        assert_ne!(after[field], before[field], "{field}");
        after[field] = before[field].clone();
    }
    assert_eq!(after, before);
    // Palladin never sees a token.
    let requests = palladin.served().requests.clone();
    for token in [old.0, old.1, stored(&palladin, "accessToken")] {
        assert!(requests.iter().all(|request| !request.contains(&token)));
    }

    // A token with enough life left is used as it is, without a lease.
    completed(call(&self::process(), &palladin, &upstream).await);
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    assert_eq!(palladin.received("/refresh-lease").len(), 1);
}

#[tokio::test]
async fn two_processes_and_two_profiles_renew_once() {
    let _serial = SERIAL.lock().await;
    for identities in [[IDENTITY_ID, IDENTITY_ID], [IDENTITY_ID, OTHER_IDENTITY]] {
        let (palladin, upstream) = connected().await;
        token_ends_in(&palladin, -5);
        let processes = [process(), process()];
        let cancellation = CancellationToken::new();
        let (first, second) = tokio::join!(
            call_as(
                identities[0],
                &processes[0],
                &palladin,
                &upstream,
                &cancellation
            ),
            call_as(
                identities[1],
                &processes[1],
                &palladin,
                &upstream,
                &cancellation
            ),
        );
        completed(first.expect("outcome"));
        completed(second.expect("outcome"));
        for process in &processes {
            process.finish_renewals().await;
        }
        assert_eq!(upstream.spent_refresh_tokens().len(), 1);
        assert!(!upstream.saw_reuse());
        assert_eq!(palladin.served().state_revision, 8);
    }
}

#[tokio::test]
async fn parallel_calls_of_one_process_renew_once() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, -5);
    let process = process();
    let calls = [(); 4].map(|()| call(&process, &palladin, &upstream));
    let [a, b, c, d] = calls;
    let (a, b, c, d) = tokio::join!(a, b, c, d);
    for outcome in [a, b, c, d] {
        completed(outcome);
    }
    process.finish_renewals().await;
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    assert_eq!(palladin.received("/refresh-lease").len(), 1);
}

#[tokio::test]
async fn while_another_process_renews_a_valid_token_is_used_and_an_expired_one_waits() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    palladin.served().lease = Some(Lease {
        token: "other".to_owned(),
        expires_at: Instant::now() + Duration::from_secs(60),
    });
    completed(call(&process(), &palladin, &upstream).await);
    assert!(upstream.spent_refresh_tokens().is_empty());

    token_ends_in(&palladin, -5);
    let (access, refresh) = upstream.sign_in();
    let other = async {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let mut served = palladin.served();
        served.token_state = Some(token_state(&access, &refresh));
        served.state_revision += 1;
        served.lease = None;
    };
    let process = process();
    let (outcome, ()) = tokio::join!(call(&process, &palladin, &upstream), other);
    completed(outcome);
    assert_eq!(last_bearer(&upstream), access);
    assert!(upstream.spent_refresh_tokens().is_empty());
}

/// A member signs in again while this process waits for the provider.
#[tokio::test]
async fn a_takeover_by_a_member_is_never_overwritten() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    let (member_access, member_refresh) = upstream.sign_in();
    let (served, provider) = (Arc::clone(&palladin.served), upstream.clone());
    let member_state = token_state(&member_access, &member_refresh);
    let taken = member_state.clone();
    upstream.once("/token", move |request| {
        let mut served = served.lock().expect("served");
        served.lease = None;
        served.token_state = Some(taken.clone());
        served.state_revision = 8;
        provider.token_answer(request)
    });
    let process = process();
    completed_unless_revoked(call(&process, &palladin, &upstream).await);
    process.finish_renewals().await;
    assert_eq!(palladin.received("/token-state").len(), 1);
    assert_eq!(palladin.served().token_state, Some(member_state));
    completed(call(&process, &palladin, &upstream).await);
    assert_eq!(last_bearer(&upstream), member_access);
    assert!(!upstream.saw_reuse());
}

#[tokio::test]
async fn a_lease_that_ended_untaken_still_saves_and_a_taken_one_does_not() {
    let _serial = SERIAL.lock().await;
    for taken in [false, true] {
        let (palladin, upstream) = connected().await;
        token_ends_in(&palladin, 60);
        let (served, provider) = (Arc::clone(&palladin.served), upstream.clone());
        upstream.once("/token", move |request| {
            let mut served = served.lock().expect("served");
            let lease = served.lease.as_mut().expect("lease");
            lease.expires_at = Instant::now();
            if taken {
                lease.token = "other".to_owned();
            }
            provider.token_answer(request)
        });
        let process = process();
        let outcome = call(&process, &palladin, &upstream).await;
        if taken {
            completed_unless_revoked(outcome);
        } else {
            completed(outcome);
        }
        process.finish_renewals().await;
        assert_eq!(palladin.served().state_revision, if taken { 7 } else { 8 });
        if taken {
            // This process knows that the stored refresh token is used up.
            let outcome = failure(call(&process, &palladin, &upstream).await);
            assert_eq!(outcome.code, "mcp-reconnect-required");
            assert_eq!(palladin.received("/reconnect-required").len(), 1);
        }
        // Tokens that nobody can use any more do not stay valid.
        assert_eq!(upstream.revoked_tokens().len(), usize::from(taken));
        assert!(
            !upstream
                .revoked_tokens()
                .contains(&stored(&palladin, "refreshToken"))
        );
        assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    }
}

#[tokio::test]
async fn a_save_that_palladin_limits_is_repeated_with_the_same_bytes() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    palladin.served().recheck_seconds = 0;
    palladin.served().limit_saves = true;
    token_ends_in(&palladin, 60);
    let process = process();
    completed(call(&process, &palladin, &upstream).await);
    // Used at once, also by the next call, which reads the old state from Palladin again.
    let renewed = last_bearer(&upstream);
    assert_ne!(renewed, stored(&palladin, "accessToken"));
    completed(call(&process, &palladin, &upstream).await);
    assert_eq!(last_bearer(&upstream), renewed);
    // Even a rejected new token waits for the save, and the old ones stay forgotten.
    upstream.once("tools/call", |_| Reply::empty(401));
    let outcome = failure(call(&process, &palladin, &upstream).await);
    assert_eq!(outcome.code, "upstream-unauthorized");
    completed(call(&process, &palladin, &upstream).await);
    assert_eq!(last_bearer(&upstream), renewed);
    assert_eq!(palladin.served().state_revision, 7);

    palladin.served().limit_saves = false;
    process.finish_renewals().await;
    assert_eq!(stored(&palladin, "accessToken"), renewed);
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    let saves = palladin.received("/token-state");
    assert!(saves.len() >= 2);
    assert!(saves.iter().all(|save| save.raw_body == saves[0].raw_body));
}

#[tokio::test]
async fn the_lease_is_extended_for_as_long_as_the_save_takes() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    palladin.served().lease_life = Duration::from_secs(4);
    palladin.served().limit_saves = true;
    token_ends_in(&palladin, 60);
    let process = McpServers::with_timing(Timing {
        extend_before_expiry: Duration::from_secs(3),
        lease_margin: Duration::from_millis(100),
        ..Timing::default()
    });
    completed(call(&process, &palladin, &upstream).await);
    let others = async {
        // Longer than one lease.
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let served = palladin.served();
            assert!(served.lease.as_ref().expect("lease").expires_at > Instant::now());
        }
        palladin.served().limit_saves = false;
    };
    tokio::join!(process.finish_renewals(), others);
    assert_eq!(palladin.served().state_revision, 8);
    assert_eq!(palladin.served().leases_issued, 1);
}

/// Palladin is away when the provider has answered and comes back later.
#[tokio::test]
async fn renewed_tokens_survive_an_outage_of_palladin() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    palladin.served().recheck_seconds = 0;
    token_ends_in(&palladin, 60);
    let (served, provider) = (Arc::clone(&palladin.served), upstream.clone());
    upstream.once("/token", move |request| {
        served.lock().expect("served").down = true;
        provider.token_answer(request)
    });
    let process = process();
    completed(call(&process, &palladin, &upstream).await);
    completed(call(&process, &palladin, &upstream).await);
    let renewed = last_bearer(&upstream);
    palladin.served().down = false;
    process.finish_renewals().await;
    assert_eq!(stored(&palladin, "accessToken"), renewed);
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
}

/// The answer is lost but the token was not used: the old access token works on, the lease is
/// kept, and the same refresh token is sent once more only when nothing else is left.
#[tokio::test]
async fn an_unknown_outcome_is_repeated_once_and_only_when_the_old_token_fails() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    palladin.served().lease_life = Duration::from_secs(4);
    token_ends_in(&palladin, 60);
    upstream.once("/token", |_| Reply::silence());
    let process = process();
    let started = Instant::now();
    for _ in 0..2 {
        completed(call(&process, &palladin, &upstream).await);
    }
    // The renewal runs beside the calls.
    while upstream.spent_refresh_tokens().is_empty() {
        assert!(started.elapsed() < Duration::from_secs(30), "no renewal");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    tokio::time::sleep(Duration::from_millis(2500).saturating_sub(started.elapsed())).await;
    // Another process finds the lease held.
    completed(call(&self::process(), &palladin, &upstream).await);
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    assert_eq!(palladin.served().leases_issued, 1);

    upstream.once("tools/call", |_| Reply::empty(401));
    completed(call(&process, &palladin, &upstream).await);
    assert!(started.elapsed() >= RETRY_UNKNOWN_AFTER);
    process.finish_renewals().await;
    let spent = upstream.spent_refresh_tokens();
    assert_eq!(spent.len(), 2);
    assert_eq!(spent[0], spent[1]);
    assert!(!upstream.saw_reuse());
    assert_eq!(palladin.served().state_revision, 8);
    assert!(palladin.received("/reconnect-required").is_empty());
}

#[tokio::test]
async fn after_a_lost_answer_the_provider_or_a_second_loss_decides() {
    let _serial = SERIAL.lock().await;
    for provider_used_it in [true, false] {
        let (palladin, upstream) = connected().await;
        token_ends_in(&palladin, -5);
        for _ in 0..2 {
            let provider = upstream.clone();
            upstream.once("/token", move |request| {
                if provider_used_it {
                    let answer = provider.token_answer(request);
                    if provider.spent_refresh_tokens().len() == 2 {
                        return answer;
                    }
                }
                Reply::stream(vec![Chunk::Pause(Duration::from_secs(5))])
            });
        }
        let process = process();
        let started = Instant::now();
        let outcome = failure(call(&process, &palladin, &upstream).await);
        assert_eq!(outcome.code, "mcp-reconnect-required");
        assert!(started.elapsed() >= RETRY_UNKNOWN_AFTER);
        assert_eq!(upstream.spent_refresh_tokens().len(), 2);
        let reports = palladin.received("/reconnect-required");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].body["reason"], "invalidGrant");
        assert_eq!(reports[0].body["stateRevision"], "7");
        // Nobody sends it again.
        for process in [&process, &self::process()] {
            let outcome = failure(call(process, &palladin, &upstream).await);
            assert_eq!(outcome.code, "mcp-reconnect-required");
        }
        assert_eq!(upstream.spent_refresh_tokens().len(), 2);
    }
}

#[tokio::test]
async fn an_unknown_outcome_is_not_repeated_when_somebody_else_renewed() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    upstream.once("/token", |_| Reply::silence());
    let process = process();
    completed(call(&process, &palladin, &upstream).await);
    let (access, refresh) = upstream.sign_in();
    {
        let mut served = palladin.served();
        served.token_state = Some(token_state(&access, &refresh));
        served.state_revision = 8;
        served.lease = None;
    }
    upstream.once("tools/call", |_| Reply::empty(401));
    completed(call(&process, &palladin, &upstream).await);
    assert_eq!(last_bearer(&upstream), access);
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
}

/// The accepted loss: the process ends after the provider answered and before the save.
#[test]
fn a_process_killed_before_the_save_needs_a_member() {
    let _serial = SERIAL.blocking_lock();
    let runtime = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime")
    };
    let world = runtime();
    let (palladin, upstream) = world.block_on(connected());
    palladin.served().lease_life = Duration::from_secs(4);
    token_ends_in(&palladin, 60);
    let silent = ("/token-state", Reply::silence());
    palladin.served().overrides.push(silent);

    let killed = runtime();
    let process = process();
    completed(killed.block_on(call(&process, &palladin, &upstream)));
    let started = Instant::now();
    while palladin.received("/token-state").is_empty() {
        assert!(started.elapsed() < Duration::from_secs(30), "no save");
        std::thread::sleep(Duration::from_millis(5));
    }
    killed.shutdown_background();
    drop(process);
    std::thread::sleep(Duration::from_millis(4100));

    world.block_on(async {
        // The provider ended the old access token when it issued the new one.
        let outcome = failure(call(&self::process(), &palladin, &upstream).await);
        assert_eq!(outcome.code, "mcp-reconnect-required");
        assert_eq!(upstream.spent_refresh_tokens().len(), 2);
        assert_eq!(palladin.received("/reconnect-required").len(), 1);
        assert_eq!(palladin.served().state_revision, 7);
    });
}

#[tokio::test]
async fn a_cancelled_call_does_not_lose_the_answer_of_the_provider() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, -5);
    let cancellation = CancellationToken::new();
    let (cancel, provider) = (cancellation.clone(), upstream.clone());
    upstream.once("/token", move |request| {
        cancel.cancel();
        provider
            .token_answer(request)
            .after(Duration::from_millis(100))
    });
    let process = process();
    let outcome = call_as(IDENTITY_ID, &process, &palladin, &upstream, &cancellation).await;
    assert!(matches!(outcome, Err(RuntimeError::WaitCancelled)));
    process.finish_renewals().await;
    assert_eq!(palladin.served().state_revision, 8);
    assert_eq!(upstream.count("tools/call"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_access_token_is_renewed_once_for_the_call() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    upstream.once("tools/call", |_| Reply::empty(401));
    let process = process();
    completed(call(&process, &palladin, &upstream).await);
    assert_eq!(upstream.count("tools/call"), 2);
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    process.finish_renewals().await;

    // A rejection of the token renewed for this very call says nothing about the sign-in.
    token_ends_in(&palladin, 60);
    let served = Arc::clone(&palladin.served);
    upstream.always("tools/call", move |_| {
        // Only once the new token is saved could it be renewed again.
        while served.lock().expect("served").state_revision < 9 {
            std::thread::sleep(Duration::from_millis(5));
        }
        Reply::empty(401)
    });
    let outcome = failure(call(&self::process(), &palladin, &upstream).await);
    assert_eq!(outcome.code, "upstream-unauthorized");
    assert_eq!(upstream.count("tools/call"), 3);
    assert_eq!(upstream.spent_refresh_tokens().len(), 2);
    assert!(palladin.received("/reconnect-required").is_empty());
}

#[tokio::test]
async fn a_refused_renewal_waits_before_the_next_one() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    upstream.always("/token", |_| {
        Reply::json(401, &json!({ "error": "invalid_client" }))
    });
    let process = process();
    for _ in 0..3 {
        completed(call(&process, &palladin, &upstream).await);
    }
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    assert!(palladin.received("/reconnect-required").is_empty());

    token_ends_in(&palladin, -5);
    palladin.served().lease = None;
    let outcome = failure(call(&self::process(), &palladin, &upstream).await);
    assert_eq!(outcome.code, "upstream-unauthorized");
    assert!(outcome.message.contains("reconnect"));
    assert_eq!(upstream.count("tools/call"), 3);
}

#[tokio::test]
async fn a_sign_in_without_a_refresh_token_ends_with_its_access_token() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    palladin.served().token_state.as_mut().expect("state")["refreshToken"] = Value::Null;
    token_ends_in(&palladin, 60);
    completed(call(&process(), &palladin, &upstream).await);
    assert!(palladin.received("/refresh-lease").is_empty());
    token_ends_in(&palladin, -5);
    let outcome = failure(call(&process(), &palladin, &upstream).await);
    assert_eq!(outcome.code, "mcp-reconnect-required");
    let reports = palladin.received("/reconnect-required");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].body["reason"], "invalidGrant");
}

#[tokio::test]
async fn a_rejected_api_key_is_reported_with_its_revision() {
    let _serial = SERIAL.lock().await;
    for full in [false, true] {
        let (palladin, upstream) = connected_with_api_key().await;
        palladin.served().full = full;
        upstream.always("tools/call", |_| Reply::empty(401));
        let outcome = failure(call(&process(), &palladin, &upstream).await);
        assert_eq!(outcome.code, "upstream-unauthorized");
        assert_eq!(upstream.count("tools/call"), 1);
        let reports = palladin.received("/reconnect-required");
        assert_eq!(reports.len(), 1);
        let expected = json!({ "reason": "credentialRejected", "keyRevision": "5" });
        assert_eq!(reports[0].body, expected);
    }
}

#[tokio::test]
async fn a_rolled_back_or_foreign_state_of_the_lease_is_not_used() {
    let _serial = SERIAL.lock().await;
    let tampers: [fn(&FakePalladin); 2] = [
        |palladin| palladin.served().state_revision = 6,
        |palladin| {
            let mut served = palladin.served();
            served.token_state.as_mut().expect("state")["serverOrigin"] =
                json!("https://other.example.com");
        },
    ];
    for tamper in tampers {
        let (palladin, upstream) = connected().await;
        let process = process();
        completed(call(&process, &palladin, &upstream).await);
        tamper(&palladin);
        upstream.once("tools/call", |_| Reply::empty(401));
        let outcome = failure(call(&process, &palladin, &upstream).await);
        assert_eq!(outcome.code, "upstream-unauthorized");
        assert!(upstream.spent_refresh_tokens().is_empty());
    }
}

#[tokio::test]
async fn keep_alive_renews_a_sign_in_that_is_half_over() {
    let _serial = SERIAL.lock().await;
    for (age, life, expected) in [
        (40, Some(100), 0),
        (60, Some(100), 1),
        (6, None, 0),
        (8, None, 1),
    ] {
        let (palladin, upstream) = connected().await;
        let day = 86_400;
        {
            let mut served = palladin.served();
            let state = served.token_state.as_mut().expect("state");
            state["obtainedAt"] = in_seconds(-age * day);
            state["refreshTokenExpiresAt"] =
                life.map_or(Value::Null, |life| in_seconds((life - age) * day));
        }
        let process = process();
        let keep_alive = || async {
            session_of(
                IDENTITY_ID,
                &palladin,
                network(&upstream),
                RuntimeOperation::McpTools,
            )
            .keep_mcp_servers_alive(&process)
            .await
            .expect("keep-alive");
            process.finish_renewals().await;
        };
        // Only servers this process works with.
        keep_alive().await;
        assert!(upstream.requests().is_empty());
        completed(call(&process, &palladin, &upstream).await);
        assert!(upstream.spent_refresh_tokens().is_empty());
        for _ in 0..2 {
            keep_alive().await;
        }
        assert_eq!(upstream.spent_refresh_tokens().len(), expected, "{age}");
    }
}

#[tokio::test]
async fn listing_tools_renews_the_token_too() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, -5);
    let process = process();
    let outcome = session_of(
        IDENTITY_ID,
        &palladin,
        network(&upstream),
        RuntimeOperation::McpTools,
    )
    .list_mcp_tools(&process, LABEL, None, &CancellationToken::new())
    .await
    .expect("outcome");
    assert_eq!(listed(outcome).len(), 4);
    process.finish_renewals().await;
    assert_eq!(palladin.served().state_revision, 8);
}

#[tokio::test]
async fn a_registered_client_authenticates_as_registered() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    let id = stored(&palladin, "clientId");
    palladin.served().member_secret["content"]["auth"]["preRegisteredClient"] = json!({
        "clientId": id,
        "clientSecret": "synthetic-client-secret",
        "tokenEndpointAuthMethod": "client_secret_post",
    });
    let process = process();
    completed(call(&process, &palladin, &upstream).await);
    process.finish_renewals().await;
    let requests = upstream.requests();
    let sent = requests.iter().find(|request| request.path == "/token");
    let sent = sent.expect("renewal");
    let has_secret_in_body = sent.contains("client_secret=synthetic-client-secret");
    assert!(has_secret_in_body);
    assert_eq!(sent.header("authorization"), None);
}

/// A registration made by a client does not come back, unlike a client document that the
/// provider could not fetch for a moment.
#[tokio::test]
async fn a_lost_registration_needs_a_member_at_once() {
    let _serial = SERIAL.lock().await;
    for error in ["invalid_client", "unauthorized_client"] {
        let (palladin, upstream) = connected().await;
        token_ends_in(&palladin, -5);
        palladin.served().token_state.as_mut().expect("state")["clientId"] =
            json!("synthetic-registered-client");
        upstream.always("/token", move |_| {
            Reply::json(401, &json!({ "error": error }))
        });
        let process = process();
        for _ in 0..2 {
            let outcome = failure(call(&process, &palladin, &upstream).await);
            assert_eq!(outcome.code, "mcp-reconnect-required");
        }
        let reports = palladin.received("/reconnect-required");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].body["reason"], "invalidGrant");
        assert_eq!(upstream.spent_refresh_tokens().len(), 1);
        assert_eq!(upstream.count("tools/call"), 0);
    }
}

#[tokio::test]
async fn a_sign_in_that_ended_is_reported_early_and_its_access_token_used_to_the_end() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    upstream.always("/token", |_| {
        Reply::json(400, &json!({ "error": "invalid_grant" }))
    });
    let process = process();
    for _ in 0..2 {
        completed(call(&process, &palladin, &upstream).await);
    }
    assert_eq!(palladin.received("/reconnect-required").len(), 1);
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    upstream.once("tools/call", |_| Reply::empty(401));
    let outcome = failure(call(&process, &palladin, &upstream).await);
    assert_eq!(outcome.code, "upstream-unauthorized");
    assert!(outcome.message.contains("may have run"));
    assert!(outcome.message.contains("reconnect"));
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    // Known to be over, so no call asks for a lease again.
    assert_eq!(palladin.received("/refresh-lease").len(), 2);
}

/// The machine sleeps, or discovery takes long, between the lease and the request.
#[tokio::test]
async fn a_lease_about_to_end_is_extended_before_the_refresh_token_is_sent() {
    let _serial = SERIAL.lock().await;
    for taken_over in [false, true] {
        let (palladin, upstream) = connected().await;
        // The lease outlasts the delay below by less than a token timeout plus the margin, so it
        // is extended, and a busy machine still has seconds before it ends.
        palladin.served().lease_life = Duration::from_millis(5000);
        token_ends_in(&palladin, -5);
        let (access, refresh) = upstream.sign_in();
        let served = Arc::clone(&palladin.served);
        let newer = token_state(&access, &refresh);
        upstream.once("/.well-known/oauth-authorization-server", move |_| {
            let mut served = served.lock().expect("served");
            if taken_over {
                served.lease = None;
                served.token_state = Some(newer.clone());
                served.state_revision = 8;
            }
            let metadata = json!({
                "issuer": "https://auth.example.com",
                "token_endpoint": "https://auth.example.com/token",
            });
            Reply::json(200, &metadata).after(Duration::from_millis(2600))
        });
        let process = process();
        let network = upstream
            .network()
            .with_token_timeout(Duration::from_secs(3));
        completed(call_through(&process, &palladin, network).await);
        process.finish_renewals().await;
        assert_eq!(palladin.served().state_revision, 8);
        assert!(!upstream.saw_reuse());
        if taken_over {
            assert!(upstream.spent_refresh_tokens().is_empty());
            assert_eq!(last_bearer(&upstream), access);
        } else {
            assert_eq!(upstream.spent_refresh_tokens().len(), 1);
            assert_eq!(palladin.received("/refresh-lease").len(), 2);
        }
    }
}

#[tokio::test]
async fn an_answer_that_is_not_palladins_refusal_never_drops_new_tokens() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    for status in [400, 401, 403, 404, 407, 408, 418] {
        let reply = Reply::new(status, "text/html", "<html>Sign in to this network</html>");
        palladin.served().overrides.push(("/token-state", reply));
    }
    let process = process();
    completed(call(&process, &palladin, &upstream).await);
    let renewed = last_bearer(&upstream);
    process.finish_renewals().await;
    assert_eq!(stored(&palladin, "accessToken"), renewed);
    assert_eq!(palladin.received("/token-state").len(), 8);
    assert!(upstream.revoked_tokens().is_empty());
}

#[tokio::test]
async fn a_lost_grant_ends_the_save_and_the_sign_in() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    let lost = Reply::json(403, &json!({ "code": "not-granted" }));
    palladin.served().overrides.push(("/token-state", lost));
    let process = process();
    completed_unless_revoked(call(&process, &palladin, &upstream).await);
    process.finish_renewals().await;
    assert_eq!(palladin.received("/token-state").len(), 1);
    assert_eq!(upstream.revoked_tokens().len(), 1);
    assert_ne!(
        upstream.revoked_tokens()[0],
        stored(&palladin, "refreshToken")
    );
}

/// Label, Entry ID in any spelling, and Entry ID with the Vault mean one memory.
#[tokio::test]
async fn one_server_under_several_names_is_renewed_under_one_rule() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    token_ends_in(&palladin, 60);
    upstream.once("/token", |_| Reply::silence());
    let process = process();
    completed(call(&process, &palladin, &upstream).await);
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    let scope = palladin.ids().scope;
    let entry = scope.entry_id.to_string();
    let vault = scope.vault_id.to_string();
    for (server, vault) in [
        (entry.clone(), None),
        (entry.to_uppercase(), None),
        (format!("{{{entry}}}"), None),
        (entry.clone(), Some(vault.as_str())),
    ] {
        let request = McpCallRequest {
            server: &server,
            vault,
            tool: "query",
            arguments: &json!({}),
        };
        let called = session_of(
            IDENTITY_ID,
            &palladin,
            network(&upstream),
            RuntimeOperation::McpCall,
        )
        .call_mcp_tool(&process, request, &CancellationToken::new())
        .await;
        completed(called.expect("outcome"));
    }
    assert_eq!(upstream.spent_refresh_tokens().len(), 1);
    assert_eq!(palladin.received("/refresh-lease").len(), 1);
}

#[tokio::test]
async fn a_token_that_is_fresh_by_palladins_clock_is_not_renewed() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    let process = process();
    token_ends_in(&palladin, 120);
    // The lease is the first answer that tells the time, one hour behind the local clock.
    let hour_ago = OffsetDateTime::now_utc() - time::Duration::hours(1);
    let date = hour_ago
        .replace_nanosecond(0)
        .expect("time")
        .format(&time::format_description::well_known::Rfc2822)
        .expect("date")
        .replace("+0000", "GMT");
    palladin.served().date_from_lease = Some(Box::leak(date.into_boxed_str()));
    for _ in 0..3 {
        completed(call(&process, &palladin, &upstream).await);
    }
    assert!(upstream.spent_refresh_tokens().is_empty());
    assert_eq!(palladin.received("/refresh-lease").len(), 1);
}

#[tokio::test]
async fn a_failed_renewal_after_a_401_says_that_the_call_may_have_run() {
    let _serial = SERIAL.lock().await;
    for reply in [
        Reply::json(500, &Value::Null),
        Reply::json(400, &json!({ "error": "invalid_grant" })),
        Reply::json(400, &json!({ "error": "temporarily_unavailable" })),
    ] {
        let (palladin, upstream) = connected().await;
        upstream.once("tools/call", |_| Reply::empty(401));
        // Also the discovery can fail.
        let path = if format!("{reply:?}").contains("500") {
            "/.well-known/oauth-authorization-server"
        } else {
            "/token"
        };
        upstream.always(path, move |_| reply.clone());
        let outcome = failure(call(&process(), &palladin, &upstream).await);
        assert_eq!(outcome.code, "upstream-unauthorized");
        assert!(
            outcome.message.contains("may have run"),
            "{}",
            outcome.message
        );
        let calls = super::queued(&palladin);
        let last = calls.last().expect("event");
        assert_eq!(last["event"]["code"], "upstream-unauthorized");
        assert_eq!(upstream.count("tools/call"), 1);
    }
}

/// A process may hold a lease for long after a lost answer. Palladin extends it only for a limited
/// time from its first issue, which must leave room for a save.
#[tokio::test]
async fn new_tokens_are_never_fetched_under_a_lease_that_is_too_old_to_save_them() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    palladin.served().lease_life = Duration::from_millis(2500);
    token_ends_in(&palladin, 60);
    upstream.once("/token", |_| Reply::silence());
    let process = McpServers::with_timing(Timing {
        // After four fifths of the limit, so the lease is always too old for the repetition.
        retry_unknown_after: Duration::from_millis(6500),
        // A fifth of it must be left. Like in production, that is more than the request needs,
        // so a lease that is not too old is never one that cannot last through the request.
        save_limit: Duration::from_millis(7500),
        extend_before_expiry: Duration::from_millis(500),
        lease_margin: Duration::from_millis(100),
        first_backoff: Duration::from_millis(50),
        ..Timing::default()
    });
    completed(call(&process, &palladin, &upstream).await);
    // The lost answer first: a rejected call that renews by itself reports that it may have run.
    process.finish_renewals().await;
    upstream.once("tools/call", |_| Reply::empty(401));
    completed(call(&process, &palladin, &upstream).await);
    process.finish_renewals().await;
    assert_eq!(palladin.served().leases_issued, 2);
    assert_eq!(palladin.served().state_revision, 8);
    assert!(!upstream.saw_reuse());
}

/// A list that the server answers after another call renewed the sign-in may show the new token.
#[tokio::test]
async fn a_token_renewed_during_a_list_is_protected_in_its_answer() {
    let _serial = SERIAL.lock().await;
    let (palladin, upstream) = connected().await;
    let renewed = "synthetic-access-token-2";
    upstream.once("tools/list", move |request| {
        let mut query = palladin_mcp_fake::tool("query", json!({}));
        query["description"] = json!(format!("uses {renewed}"));
        Reply::result(&request.body["id"], json!({ "tools": [query] }))
            .after(Duration::from_secs(4))
    });
    let process = process();
    let renewing = async {
        while upstream.count("tools/list") == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        upstream.once("tools/call", |_| Reply::empty(401));
        completed(call(&process, &palladin, &upstream).await);
        assert_eq!(last_bearer(&upstream), renewed);
    };
    let (listed_late, ()) = tokio::join!(call(&process, &palladin, &upstream), renewing);
    assert_eq!(failure(listed_late).code, "protected-literal-detected");
}
