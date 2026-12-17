mod client;
mod provisioning;
mod registration;

pub mod store;

#[cfg(feature = "fjall-store")]
pub mod fjall_store;

#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "fjall-store"))]
mod tests_fjall;

use tranquil_comms::signal::{
    DeviceName, LinkResult, SignalClient, SignalError, SignalStoreProvider,
};

pub use store::PgSignalStore;
pub use tranquil_types::{InvalidSignalUsername, SignalUsername};

pub struct PgSignalStoreProvider {
    pub pool: sqlx::PgPool,
}

#[async_trait::async_trait]
impl SignalStoreProvider for PgSignalStoreProvider {
    async fn is_signal_linked(&self) -> bool {
        PgSignalStore::new(self.pool.clone())
            .is_linked()
            .await
            .unwrap_or(false)
    }

    async fn clear_signal_data(&self) -> Result<(), SignalError> {
        PgSignalStore::new(self.pool.clone())
            .clear_all()
            .await
            .map_err(SignalError::from)
    }

    async fn link_signal_device(
        &self,
        device_name: DeviceName,
        shutdown: tokio_util::sync::CancellationToken,
        link_cancel: tokio_util::sync::CancellationToken,
        linking_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<LinkResult, SignalError> {
        client::link_device(&self.pool, device_name, shutdown, link_cancel, linking_flag).await
    }

    async fn load_signal_client(
        &self,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Option<SignalClient> {
        client::from_pool(&self.pool, shutdown).await
    }
}
