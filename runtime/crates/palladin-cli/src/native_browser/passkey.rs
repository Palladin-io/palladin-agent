use super::*;
use palladin_browser_bridge::local_transport::LocalSecureSession;
use palladin_browser_bridge::passkey::{
    ARM_TIMEOUT, PasskeyAnswer, PasskeyAnswered, PasskeyArm, PasskeyRequestResult,
};

/// The CLI's answer may follow a Grant approval wait; past this the page request is abandoned.
pub(super) const ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PasskeyArmCommand {
    pub(crate) protocol: String,
    #[serde(rename = "type")]
    pub(crate) message_type: String,
    pub(crate) request: PasskeyArm,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PasskeyAnswerCommand {
    pub(crate) protocol: String,
    #[serde(rename = "type")]
    pub(crate) message_type: String,
    pub(crate) request: PasskeyAnswer,
}

/// One armed passkey sign-in after `prepare`: forward the arm, return the page's request,
/// then forward exactly one answer for it. The host never sees a key, only the assertion.
pub(super) async fn serve_passkey<R, W, F, G>(
    local: &mut UnixStream,
    local_session: &mut LocalSecureSession,
    exchange: &mut super::exchange::BrowserExchange<'_, R, W>,
    lifecycle_guard: &F,
) -> Result<(), NativeBrowserError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
    F: Fn(Duration) -> Result<G, NativeBrowserError>,
{
    let frame: LocalSecureFrame = timeout(OPERATION_TIMEOUT, read_message(local))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    let arm: PasskeyArmCommand = local_session.open(&frame)?;
    if arm.protocol != LOCAL_TRANSPORT_PROTOCOL
        || arm.message_type != "passkey.arm.forward"
        || arm.request.validate().is_err()
    {
        return Err(NativeBrowserError::InvalidMessage);
    }
    let budget = ARM_TIMEOUT + HANDSHAKE_TIMEOUT;
    let lifecycle = lifecycle_guard(budget)?;
    let queued = exchange.enqueue(&arm.request, None)?;
    let request: PasskeyRequestResult = exchange.receive_within(queued, local, budget).await?;
    request
        .validate(&arm.request)
        .map_err(|_| NativeBrowserError::InvalidMessage)?;
    let sealed = local_session.seal(&request)?;
    timeout(OPERATION_TIMEOUT, write_message(local, &sealed))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    drop(lifecycle);
    let Some(page) = request.request else {
        return Ok(());
    };

    let frame: LocalSecureFrame = timeout(ANSWER_TIMEOUT, read_message(local))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    let answer: PasskeyAnswerCommand = local_session.open(&frame)?;
    if answer.protocol != LOCAL_TRANSPORT_PROTOCOL
        || answer.message_type != "passkey.answer.forward"
        || answer.request.validate().is_err()
        || answer.request.transaction_id != arm.request.transaction_id
        || answer.request.request_id != page.request_id
    {
        return Err(NativeBrowserError::InvalidMessage);
    }
    let _lifecycle = lifecycle_guard(OPERATION_TIMEOUT)?;
    let queued = exchange.enqueue(&answer.request, None)?;
    let answered: PasskeyAnswered = exchange.receive(queued, local).await?;
    answered
        .validate(&answer.request)
        .map_err(|_| NativeBrowserError::InvalidMessage)?;
    let sealed = local_session.seal(&answered)?;
    timeout(OPERATION_TIMEOUT, write_message(local, &sealed))
        .await
        .map_err(|_| NativeBrowserError::Unavailable)??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_browser::test_peer::ExtensionPeer;
    use serde_json::{Value, json};

    const FIXTURE: &str =
        include_str!("../../../../contracts/inject-provider/passkey-v1/messages.json");

    fn fixture(name: &str) -> Value {
        serde_json::from_str::<Value>(FIXTURE).unwrap()[name].clone()
    }

    /// The host forwards one arm and exactly one answer bound to the page request it returned.
    #[tokio::test]
    async fn host_forwards_one_arm_and_only_the_matching_answer() {
        for case in ["signed", "ended", "wrong-request", "wrong-reply"] {
            let identity = BrowserHostIdentity::from_secret_slice(&[51; 64]).unwrap();
            let (open, pending) = LocalClientHandshake::start(&identity).unwrap();
            let (ready, mut local_session) =
                accept_local_client(&identity, &serde_json::to_value(&open).unwrap()).unwrap();
            let mut client_session = pending
                .finish(&serde_json::to_value(&ready).unwrap())
                .unwrap();
            let (mut client, mut local) = UnixStream::pair().unwrap();
            let (mut extension_session, peer) = ExtensionPeer::start(&identity);
            let (native, mut extension) = tokio::io::duplex(32768);
            let (mut input, mut output) = tokio::io::split(native);
            let host = tokio::spawn(async move {
                let mut exchange = super::super::exchange::BrowserExchange::Direct {
                    session: &mut extension_session,
                    input: &mut input,
                    output: &mut output,
                };
                serve_passkey(&mut local, &mut local_session, &mut exchange, &|_| Ok(())).await
            });
            let peer_task = tokio::spawn(async move {
                let frame = read_message::<SecureFrame>(&mut extension).await.unwrap();
                assert_eq!(peer.open(&frame, 0), fixture("arm"));
                let reply = if case == "ended" {
                    json!({"protocol":INJECT_PROVIDER_PROTOCOL,"type":"passkey.request","transactionId":"a".repeat(32),"outcome":"navigated"})
                } else if case == "wrong-reply" {
                    let mut request = fixture("request");
                    request["transactionId"] = json!("c".repeat(32));
                    request
                } else {
                    fixture("request")
                };
                write_message(&mut extension, &peer.seal(reply, 0))
                    .await
                    .unwrap();
                if case != "signed" {
                    assert!(read_message::<SecureFrame>(&mut extension).await.is_err());
                    return;
                }
                let frame = read_message::<SecureFrame>(&mut extension).await.unwrap();
                assert_eq!(peer.open(&frame, 1), fixture("answer"));
                write_message(&mut extension, &peer.seal(fixture("answered"), 1))
                    .await
                    .unwrap();
            });
            let arm = json!({"protocol":LOCAL_TRANSPORT_PROTOCOL,"type":"passkey.arm.forward","request":fixture("arm")});
            write_message(&mut client, &client_session.seal(&arm).unwrap())
                .await
                .unwrap();
            if case == "wrong-reply" {
                assert!(host.await.unwrap().is_err());
                peer_task.await.unwrap();
                continue;
            }
            let frame: LocalSecureFrame = read_message(&mut client).await.unwrap();
            let request: PasskeyRequestResult = client_session.open(&frame).unwrap();
            if case == "ended" {
                assert!(request.request.is_none());
                drop(client);
                assert!(host.await.unwrap().is_ok());
                peer_task.await.unwrap();
                continue;
            }
            let mut answer = fixture("answer");
            if case == "wrong-request" {
                answer["requestId"] = json!("d".repeat(32));
            }
            let answer = json!({"protocol":LOCAL_TRANSPORT_PROTOCOL,"type":"passkey.answer.forward","request":answer});
            write_message(&mut client, &client_session.seal(&answer).unwrap())
                .await
                .unwrap();
            if case == "wrong-request" {
                assert!(host.await.unwrap().is_err());
                drop(client);
                peer_task.await.unwrap();
                continue;
            }
            let frame: LocalSecureFrame = read_message(&mut client).await.unwrap();
            let answered: PasskeyAnswered = client_session.open(&frame).unwrap();
            assert_eq!(
                serde_json::to_value(&answered).unwrap(),
                fixture("answered")
            );
            assert!(host.await.unwrap().is_ok());
            peer_task.await.unwrap();
        }
    }
}
