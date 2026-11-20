use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use tokio::sync::{RwLock, mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tranquil_types::SignalUsername;
use url::Url;

#[derive(Debug, Clone)]
pub struct DeviceName(String);

#[derive(Debug, Clone)]
pub struct InvalidDeviceName(String);

impl fmt::Display for InvalidDeviceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid device name: {}", self.0)
    }
}

impl std::error::Error for InvalidDeviceName {}

impl DeviceName {
    pub fn new(name: String) -> Result<Self, InvalidDeviceName> {
        if name.is_empty() || name.len() > 50 || !name.is_ascii() {
            return Err(InvalidDeviceName(name));
        }
        Ok(Self(name))
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

const MAX_MESSAGE_BYTES: usize = 2000;

#[derive(Debug, Clone)]
pub struct MessageBody(String);

#[derive(Debug, Clone)]
pub struct MessageTooLong {
    pub len: usize,
    pub max: usize,
}

impl fmt::Display for MessageTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "message body is {} bytes, max {}", self.len, self.max)
    }
}

impl std::error::Error for MessageTooLong {}

impl MessageBody {
    pub fn new(body: String) -> Result<Self, MessageTooLong> {
        let len = body.len();
        if len > MAX_MESSAGE_BYTES {
            return Err(MessageTooLong {
                len,
                max: MAX_MESSAGE_BYTES,
            });
        }
        Ok(Self(body))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkGeneration(u64);

impl LinkGeneration {
    fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SignalError {
    #[error("store: {0}")]
    Store(String),
    #[error("signal service: {0}")]
    Service(String),
    #[error("username lookup failed: {0}")]
    UsernameLookup(String),
    #[error("username not found: {0}")]
    UsernameNotFound(String),
    #[error("linking: {0}")]
    Linking(String),
    #[error("linking timed out")]
    LinkingTimeout,
    #[error("linking cancelled")]
    LinkingCancelled,
    #[error("not linked")]
    NotLinked,
    #[error("runtime: {0}")]
    Runtime(String),
}

pub struct SendRequest {
    pub recipient: SignalUsername,
    pub message: MessageBody,
    pub reply: oneshot::Sender<Result<(), SignalError>>,
}

pub struct LinkResult {
    pub url: Url,
    pub completion: oneshot::Receiver<Result<SignalClient, SignalError>>,
}

pub struct SignalSlot {
    state: RwLock<SlotState>,
    linking_in_progress: Arc<AtomicBool>,
}

struct SlotState {
    client: Option<SignalClient>,
    generation: LinkGeneration,
    link_cancel: Option<CancellationToken>,
}

impl Default for SignalSlot {
    fn default() -> Self {
        Self {
            state: RwLock::new(SlotState {
                client: None,
                generation: LinkGeneration(0),
                link_cancel: None,
            }),
            linking_in_progress: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl SignalSlot {
    pub async fn client(&self) -> Option<SignalClient> {
        let client = self.state.read().await.client.clone()?;
        if client.is_alive() {
            Some(client)
        } else {
            tracing::warn!("signal worker exited unexpectedly, clearing client");
            self.state.write().await.client = None;
            None
        }
    }

    pub async fn is_linked(&self) -> bool {
        self.state
            .read()
            .await
            .client
            .as_ref()
            .is_some_and(SignalClient::is_alive)
    }

    pub async fn set_client(&self, client: SignalClient) {
        self.state.write().await.client = Some(client);
    }

    pub fn linking_flag(&self) -> Arc<AtomicBool> {
        self.linking_in_progress.clone()
    }

    pub async fn begin_link(&self) -> (LinkGeneration, CancellationToken) {
        let mut guard = self.state.write().await;
        if let Some(old) = guard.link_cancel.take() {
            old.cancel();
        }
        let token = CancellationToken::new();
        guard.link_cancel = Some(token.clone());
        (guard.generation, token)
    }

    pub async fn complete_link(&self, generation: LinkGeneration, client: SignalClient) -> bool {
        let mut guard = self.state.write().await;
        if guard.generation != generation || guard.client.is_some() {
            return false;
        }
        guard.client = Some(client);
        guard.link_cancel = None;
        true
    }

    pub async fn unlink(&self) {
        let mut guard = self.state.write().await;
        guard.client = None;
        guard.generation = guard.generation.next();
        if let Some(cancel) = guard.link_cancel.take() {
            cancel.cancel();
        }
    }
}

#[derive(Clone)]
pub struct SignalClient {
    tx: mpsc::Sender<SendRequest>,
}

impl SignalClient {
    pub fn new(tx: mpsc::Sender<SendRequest>) -> Self {
        Self { tx }
    }

    pub fn is_alive(&self) -> bool {
        !self.tx.is_closed()
    }

    pub async fn send(
        &self,
        recipient: &SignalUsername,
        message: MessageBody,
    ) -> Result<(), SignalError> {
        let (reply_tx, reply_rx) = oneshot::channel();

        self.tx
            .send(SendRequest {
                recipient: recipient.clone(),
                message,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SignalError::Runtime("signal worker thread exited".into()))?;

        reply_rx
            .await
            .map_err(|_| SignalError::Runtime("signal worker dropped request".into()))?
    }
}

#[async_trait::async_trait]
pub trait SignalStoreProvider: Send + Sync {
    async fn is_signal_linked(&self) -> bool;
    async fn clear_signal_data(&self) -> Result<(), SignalError>;
    async fn link_signal_device(
        &self,
        device_name: DeviceName,
        shutdown: CancellationToken,
        link_cancel: CancellationToken,
        linking_flag: Arc<AtomicBool>,
    ) -> Result<LinkResult, SignalError>;
    async fn load_signal_client(&self, shutdown: CancellationToken) -> Option<SignalClient>;
}
