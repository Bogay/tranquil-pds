use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::StreamExt;
use presage::libsignal_service::{
    cipher::ServiceCipher,
    configuration::{ServiceConfiguration, SignalServers},
    messagepipe::{Incoming, MessagePipe},
    prelude::{MessageSenderError, PushService, ServiceError, SessionStoreExt},
    protocol::{
        Aci, CiphertextMessageType, DecryptionErrorMessage, DeviceId, IdentityKeyPair,
        IdentityKeyStore, PlaintextContent, ProtocolAddress, PublicKey, ServiceId, SessionStore,
        Timestamp, Username, extract_decryption_error_message_from_serialized_content,
        sealed_sender_decrypt_to_usmc,
    },
    sender::MessageSender,
    websocket::{Identified, SignalWebSocket, Unidentified},
};
use presage::proto::{DataMessage, Envelope, envelope::Type as EnvelopeType};
use presage::store::Store;
use sqlx::PgPool;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tranquil_comms::signal::{
    DeviceName, LinkResult, MessageBody, SendRequest, SignalClient, SignalError,
};
use tranquil_types::SignalUsername;
use url::Url;

use crate::provisioning::{self, USER_AGENT, now_millis};
use crate::registration::{RegistrationStateStore, SignalRegistration};
use crate::store::PgSignalStore;

const LINK_TIMEOUT: Duration = Duration::from_secs(120);
const SEND_TIMEOUT: Duration = Duration::from_secs(60);
const QUEUE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

fn log_panic(thread_name: &str, payload: Box<dyn std::any::Any + Send>) {
    let msg = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(|s| s.as_str()))
        .unwrap_or("unknown panic");
    tracing::error!(thread = thread_name, panic = msg, "signal thread panicked");
}

fn spawn_signal_thread(
    name: &'static str,
    f: impl FnOnce() + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            if let Err(e) = std::panic::catch_unwind(AssertUnwindSafe(f)) {
                log_panic(name, e);
            }
        })
}

fn signal_local_block_on(fut: impl std::future::Future<Output = ()>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("signal runtime");
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, fut);
}

struct LinkingGuard(Arc<AtomicBool>);

impl Drop for LinkingGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn start_worker<S: Store>(
    store: S,
    registration: SignalRegistration,
    shutdown: CancellationToken,
) -> Result<SignalClient, SignalError> {
    let (tx, rx) = mpsc::channel::<SendRequest>(64);

    spawn_signal_thread("signal-worker", move || {
        let sender = DirectSender::new(store, registration);
        signal_local_block_on(worker_loop(sender, rx, shutdown));
    })
    .map_err(|e| SignalError::Runtime(format!("failed to spawn signal worker: {e}")))?;

    Ok(SignalClient::new(tx))
}

pub(crate) async fn from_store<S: RegistrationStateStore>(
    store: S,
    shutdown: CancellationToken,
) -> Option<SignalClient> {
    let registration = store
        .load_registration()
        .await
        .inspect_err(|e| tracing::error!(error = %e, "failed to load linked signal device"))
        .ok()??;
    start_worker(store, registration, shutdown)
        .inspect_err(|e| tracing::error!(error = %e, "failed to start signal worker"))
        .ok()
}

pub(crate) async fn from_pool(db: &PgPool, shutdown: CancellationToken) -> Option<SignalClient> {
    from_store(PgSignalStore::new(db.clone()), shutdown).await
}

async fn worker_loop<S: Store>(
    mut sender: DirectSender<S>,
    mut rx: mpsc::Receiver<SendRequest>,
    shutdown: CancellationToken,
) {
    loop {
        let req = tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                tracing::info!("signal worker cancelled, shutting down");
                break;
            }
            msg = rx.recv() => match msg {
                Some(r) => r,
                None => {
                    tracing::info!("signal worker channel closed, shutting down");
                    break;
                }
            },
        };
        let result = tokio::time::timeout(SEND_TIMEOUT, sender.send(&req.recipient, &req.message))
            .await
            .unwrap_or_else(|_| {
                sender.reset_connections();
                tracing::error!(
                    recipient = %req.recipient,
                    "signal send timed out after {}s",
                    SEND_TIMEOUT.as_secs()
                );
                Err(SignalError::Runtime(format!(
                    "send timed out after {}s",
                    SEND_TIMEOUT.as_secs()
                )))
            });
        req.reply.send(result).ok();
    }
}

fn parse_decryption_error(bytes: &[u8]) -> Option<DecryptionErrorMessage> {
    let plaintext = PlaintextContent::try_from(bytes).ok()?;
    let body = plaintext.body();
    let end = body.iter().rposition(|&b| b != 0)?;
    extract_decryption_error_message_from_serialized_content(&body[..=end]).ok()
}

async fn extract_decryption_error<S: IdentityKeyStore>(
    env: &Envelope,
    store: &S,
    trust_roots: &[PublicKey],
    local_device_id: DeviceId,
) -> Option<(ProtocolAddress, PublicKey)> {
    let content = env.content.as_deref()?;
    let (sender, device, dem) = match env.r#type() {
        EnvelopeType::PlaintextContent => (
            env.parse_source_service_id()?,
            DeviceId::try_from(env.source_device_id()).ok()?,
            parse_decryption_error(content)?,
        ),
        EnvelopeType::UnidentifiedSender => {
            let usmc = sealed_sender_decrypt_to_usmc(content, store).await.ok()?;
            (usmc.msg_type().ok()? == CiphertextMessageType::Plaintext).then_some(())?;
            let cert = usmc.sender().ok()?;
            let ts = Timestamp::from_epoch_millis(env.client_timestamp());
            cert.validate_with_trust_roots(trust_roots, ts)
                .ok()?
                .then_some(())?;
            (
                ServiceId::parse_from_service_id_string(cert.sender_uuid().ok()?)?,
                cert.sender_device_id().ok()?,
                parse_decryption_error(usmc.contents().ok()?)?,
            )
        }
        _ => return None,
    };
    let ServiceId::Aci(aci) = sender else {
        return None;
    };
    (dem.device_id() == u32::from(local_device_id)).then_some(())?;
    Some((
        ProtocolAddress::new(aci.service_id_string(), device),
        *dem.ratchet_key()?,
    ))
}

async fn drain_incoming<S: IdentityKeyStore + SessionStore + SessionStoreExt>(
    ws: SignalWebSocket<Identified>,
    store: S,
    trust_roots: Vec<PublicKey>,
    local_device_id: DeviceId,
    lock: Arc<Mutex<()>>,
    ready: oneshot::Sender<()>,
) {
    let mut ready = Some(ready);
    MessagePipe::from_socket(ws)
        .stream()
        .for_each(|item| {
            if matches!(item, Ok(Incoming::QueueEmpty))
                && let Some(tx) = ready.take()
            {
                tx.send(()).ok();
            }
            async {
                let Ok(Incoming::Envelope(env)) = item else {
                    return;
                };
                let Some((address, ratchet_key)) =
                    extract_decryption_error(&env, &store, &trust_roots, local_device_id).await
                else {
                    return;
                };
                let _guard = lock.lock().await;
                let stale = match store.load_session(&address).await {
                    Ok(Some(s)) => s.current_ratchet_key_matches(&ratchet_key).unwrap_or(true),
                    Ok(None) => false,
                    Err(_) => true,
                };
                if stale && let Err(e) = store.delete_session(&address).await {
                    tracing::warn!(%address, error = %e, "failed to clear session");
                }
            }
        })
        .await;
}

struct ManagedIdentifiedSocket {
    ws: SignalWebSocket<Identified>,
    drain: tokio::task::AbortHandle,
}

impl Drop for ManagedIdentifiedSocket {
    fn drop(&mut self) {
        self.drain.abort();
    }
}

struct DirectSender<S: Store> {
    store: S,
    registration: SignalRegistration,
    push_service: PushService,
    trust_roots: Vec<PublicKey>,
    cipher: ServiceCipher<S::AciStore>,
    session_lock: Arc<Mutex<()>>,
    identified_websocket: Option<ManagedIdentifiedSocket>,
    unidentified_websocket: Option<SignalWebSocket<Unidentified>>,
}

impl<S: Store> DirectSender<S> {
    fn new(store: S, registration: SignalRegistration) -> Self {
        let trust_roots = ServiceConfiguration::from(&registration.signal_servers)
            .unidentified_sender_trust_roots;
        let cipher = ServiceCipher::new(
            store.aci_protocol_store(),
            trust_roots.clone(),
            ProtocolAddress::new(registration.aci.to_string(), registration.device_id),
        );
        Self {
            push_service: PushService::new(registration.signal_servers, None, USER_AGENT),
            store,
            registration,
            trust_roots,
            cipher,
            session_lock: Arc::new(Mutex::new(())),
            identified_websocket: None,
            unidentified_websocket: None,
        }
    }

    fn reset_connections(&mut self) {
        self.identified_websocket = None;
        self.unidentified_websocket = None;
    }

    async fn identified_websocket(&mut self) -> Result<SignalWebSocket<Identified>, SignalError> {
        if let Some(managed) = self
            .identified_websocket
            .as_ref()
            .filter(|m| !m.ws.is_closed())
        {
            return Ok(managed.ws.clone());
        }
        let basic_auth = self.registration.basic_auth_header();
        let ws = self
            .push_service
            .ws(
                "/v1/websocket/",
                "/v1/keepalive",
                &[
                    ("X-Signal-Receive-Stories", "false"),
                    ("Authorization", basic_auth.as_str()),
                ],
                None,
            )
            .await
            .map_err(|e| SignalError::Service(e.to_string()))?;
        let (ready_tx, ready_rx) = oneshot::channel();
        let drain = tokio::task::spawn_local(drain_incoming(
            ws.clone(),
            self.store.aci_protocol_store(),
            self.trust_roots.clone(),
            self.registration.device_id,
            self.session_lock.clone(),
            ready_tx,
        ))
        .abort_handle();
        self.identified_websocket = Some(ManagedIdentifiedSocket {
            ws: ws.clone(),
            drain,
        });
        let _ = tokio::time::timeout(QUEUE_DRAIN_TIMEOUT, ready_rx).await;
        if ws.is_closed() {
            self.identified_websocket = None;
            return Err(SignalError::Service(
                "identified websocket closed during queue drain".into(),
            ));
        }
        tracing::debug!("identified websocket up");
        Ok(ws)
    }

    async fn unidentified_websocket(
        &mut self,
    ) -> Result<SignalWebSocket<Unidentified>, SignalError> {
        if let Some(ws) = self
            .unidentified_websocket
            .clone()
            .filter(|ws| !ws.is_closed())
        {
            return Ok(ws);
        }
        let ws = self
            .push_service
            .ws("/v1/websocket/", "/v1/keepalive", &[], None)
            .await
            .map_err(|e| SignalError::Service(e.to_string()))?;
        self.unidentified_websocket = Some(ws.clone());
        tracing::debug!("unidentified websocket up");
        Ok(ws)
    }

    async fn lookup_username(&mut self, username: &Username) -> Result<Option<Aci>, SignalError> {
        let res = match self
            .unidentified_websocket()
            .await?
            .look_up_username(username)
            .await
        {
            Err(ServiceError::WsClosing { .. }) => {
                self.unidentified_websocket = None;
                self.unidentified_websocket()
                    .await?
                    .look_up_username(username)
                    .await
            }
            other => other,
        };
        res.map_err(|e| SignalError::UsernameLookup(e.to_string()))
    }

    async fn send_once(
        &mut self,
        aci: Aci,
        aci_identity: IdentityKeyPair,
        data_message: DataMessage,
        timestamp: u64,
    ) -> Result<Result<(), MessageSenderError>, SignalError> {
        let mut sender = MessageSender::new(
            self.identified_websocket().await?,
            self.unidentified_websocket().await?,
            self.push_service.clone(),
            self.cipher.clone(),
            self.store.aci_protocol_store(),
            self.registration.aci,
            self.registration.pni(),
            aci_identity,
            None,
            self.registration.device_id,
        );
        let result = {
            let _guard = self.session_lock.lock().await;
            sender
                .send_message(
                    &ServiceId::Aci(aci),
                    None,
                    data_message,
                    timestamp,
                    false,
                    false,
                )
                .await
                .map(|_| ())
        };
        if matches!(
            result,
            Err(MessageSenderError::ServiceError(
                ServiceError::WsClosing { .. } | ServiceError::Unauthorized
            ))
        ) {
            self.identified_websocket = None;
        }
        Ok(result)
    }

    async fn send(
        &mut self,
        recipient: &SignalUsername,
        message: &MessageBody,
    ) -> Result<(), SignalError> {
        let username = Username::new(recipient.as_str())
            .map_err(|e| SignalError::UsernameLookup(e.to_string()))?;
        let aci = self
            .lookup_username(&username)
            .await?
            .ok_or_else(|| SignalError::UsernameNotFound(recipient.to_string()))?;
        let aci_identity = self
            .store
            .aci_protocol_store()
            .get_identity_key_pair()
            .await
            .map_err(|e| SignalError::Store(e.to_string()))?;
        let timestamp = now_millis()
            .ok_or_else(|| SignalError::Runtime("system clock is before Unix epoch".into()))?;
        let data_message = DataMessage {
            body: Some(message.as_str().to_string()),
            timestamp: Some(timestamp),
            profile_key: Some(self.registration.profile_key.get_bytes().to_vec()),
            required_protocol_version: Some(0),
            ..Default::default()
        };
        let reused = self
            .identified_websocket
            .as_ref()
            .is_some_and(|m| !m.ws.is_closed());
        let result = match self
            .send_once(aci, aci_identity, data_message.clone(), timestamp)
            .await?
        {
            Err(MessageSenderError::ServiceError(ServiceError::WsClosing { .. })) if reused => {
                self.send_once(aci, aci_identity, data_message, timestamp)
                    .await?
            }
            other => other,
        };
        result.map_err(|e| SignalError::Service(e.to_string()))
    }
}

pub(crate) async fn link_device_with_store<S: RegistrationStateStore>(
    mut store: S,
    device_name: DeviceName,
    shutdown: CancellationToken,
    link_cancel: CancellationToken,
    linking_flag: Arc<AtomicBool>,
) -> Result<LinkResult, SignalError> {
    if shutdown.is_cancelled() || link_cancel.is_cancelled() {
        return Err(SignalError::LinkingCancelled);
    }
    if linking_flag.swap(true, Ordering::AcqRel) {
        return Err(SignalError::Linking(
            "device linking already in progress".into(),
        ));
    }

    let (url_tx, url_rx) = oneshot::channel::<Result<Url, SignalError>>();
    let (done_tx, done_rx) = oneshot::channel::<Result<SignalClient, SignalError>>();

    let guard_flag = linking_flag.clone();
    let spawn_result = spawn_signal_thread("signal-link", move || {
        let _guard = LinkingGuard(guard_flag);
        signal_local_block_on(async {
            if shutdown.is_cancelled() || link_cancel.is_cancelled() {
                url_tx.send(Err(SignalError::LinkingCancelled)).ok();
                return;
            }
            let mut url_tx = Some(url_tx);

            let link_result = tokio::select! {
                biased;
                _ = shutdown.cancelled() => Err(SignalError::LinkingCancelled),
                _ = link_cancel.cancelled() => Err(SignalError::LinkingCancelled),
                r = tokio::time::timeout(
                    LINK_TIMEOUT,
                    provisioning::link_device(
                        &mut store,
                        SignalServers::Production,
                        device_name,
                        |url| url_tx.take().is_some_and(|tx| tx.send(Ok(url)).is_ok()),
                    ),
                ) => match r {
                    Ok(Ok(registration)) => Ok(registration),
                    Ok(Err(e)) => Err(SignalError::Linking(e.to_string())),
                    Err(_) => Err(SignalError::LinkingTimeout),
                },
            };

            let link_result = match link_result {
                Ok(_) if shutdown.is_cancelled() || link_cancel.is_cancelled() => {
                    Err(SignalError::LinkingCancelled)
                }
                other => other,
            };

            let client_result = match link_result {
                Ok(registration) => start_worker(store, registration, shutdown),
                Err(e) => {
                    if matches!(
                        e,
                        SignalError::LinkingCancelled | SignalError::LinkingTimeout
                    ) && store.clear().await.is_err()
                    {
                        tracing::warn!("failed to clear signal store after aborted link");
                    }
                    Err(e)
                }
            };

            match client_result {
                Ok(client) => {
                    done_tx.send(Ok(client)).ok();
                }
                Err(e) => {
                    tracing::error!(error = %e, "signal device linking failed");
                    if let Some(tx) = url_tx.take() {
                        tx.send(Err(e)).ok();
                    } else {
                        done_tx.send(Err(e)).ok();
                    }
                }
            }
        });
    });

    if let Err(e) = spawn_result {
        linking_flag.store(false, Ordering::Release);
        return Err(SignalError::Runtime(format!(
            "failed to spawn link thread: {e}"
        )));
    }

    let url = url_rx
        .await
        .map_err(|_| SignalError::Runtime("signal link thread exited".into()))??;

    Ok(LinkResult {
        url,
        completion: done_rx,
    })
}

pub(crate) async fn link_device(
    db: &PgPool,
    device_name: DeviceName,
    shutdown: CancellationToken,
    link_cancel: CancellationToken,
    linking_flag: Arc<AtomicBool>,
) -> Result<LinkResult, SignalError> {
    link_device_with_store(
        PgSignalStore::new(db.clone()),
        device_name,
        shutdown,
        link_cancel,
        linking_flag,
    )
    .await
}
