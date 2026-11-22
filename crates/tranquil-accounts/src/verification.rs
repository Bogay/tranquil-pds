use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};
use tranquil_db_traits::{ChannelVerificationStatus, CommsChannel, UserRepository};
use tranquil_pds::api::error::{ApiError, DbResultExt};
use tranquil_pds::auth::verification_token::{
    VerificationPurpose, normalize_token_input, verify_token_signature,
};
use tranquil_pds::comms::VerificationTarget;
use tranquil_pds::state::AppState;
use tranquil_pds::types::Did;
use tranquil_types::{DiscordUsername, EmailAddress, SignalUsername, TelegramUsername};

pub struct ChannelInput<'a> {
    pub email: Option<&'a str>,
    pub discord_username: Option<&'a str>,
    pub telegram_username: Option<&'a str>,
    pub signal_username: Option<&'a str>,
}

pub fn extract_verification_recipient(
    channel: CommsChannel,
    input: &ChannelInput<'_>,
) -> Result<tranquil_pds::comms::VerificationTarget, ApiError> {
    match channel {
        CommsChannel::Email => {
            let raw = trimmed(input.email).ok_or(ApiError::MissingEmail)?;
            Ok(tranquil_pds::comms::VerificationTarget::Email(
                tranquil_types::EmailAddress::new(raw)?,
            ))
        }
        CommsChannel::Signal => {
            let raw = trimmed(input.signal_username).ok_or(ApiError::MissingSignalNumber)?;
            Ok(tranquil_pds::comms::VerificationTarget::Signal(
                SignalUsername::new(raw)?,
            ))
        }
        CommsChannel::Telegram => {
            let raw = trimmed(input.telegram_username).ok_or(ApiError::MissingTelegramUsername)?;
            let identifier =
                tranquil_types::ChannelIdentifier::Telegram(TelegramUsername::new(raw)?);
            Ok(tranquil_pds::comms::VerificationTarget::ViaEmail {
                identifier,
                address: fallback_email(input.email)?,
            })
        }
        CommsChannel::Discord => {
            let raw = trimmed(input.discord_username).ok_or(ApiError::MissingDiscordId)?;
            let identifier = tranquil_types::ChannelIdentifier::Discord(DiscordUsername::new(raw)?);
            Ok(tranquil_pds::comms::VerificationTarget::ViaEmail {
                identifier,
                address: fallback_email(input.email)?,
            })
        }
    }
}

fn fallback_email(raw: Option<&str>) -> Result<tranquil_types::EmailAddress, ApiError> {
    let trimmed = trimmed(raw).ok_or(ApiError::InvalidRequest(
        "Verification over this channel couldn't happen for some reason. Try messaging the bot first".into(),
    ))?;
    tranquil_types::EmailAddress::new(trimmed).map_err(|_| ApiError::InvalidEmail)
}

fn trimmed(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|value| !value.is_empty())
}

pub async fn implicitly_verify_channel(
    user_repo: &dyn UserRepository,
    did: &Did,
    user_id: uuid::Uuid,
    preferred_channel: CommsChannel,
    context: &'static str,
) {
    let Ok(Some(prefs)) = user_repo.get_comms_prefs(user_id).await else {
        return;
    };
    let Some(recipient) = tranquil_pds::comms::recipient_for(
        &prefs,
        preferred_channel,
        tranquil_pds::comms::Secrecy::Secret,
    ) else {
        warn!(
            did = %did,
            preferred = ?preferred_channel,
            "We skipped implicit verification on {context} because the account doesn't have a valid recipient"
        );
        return;
    };
    if let Err(e) = user_repo
        .set_channel_verified(did, recipient.channel())
        .await
    {
        warn!("Implicit verification on {context} failed: {:?}", e);
    }
}

pub fn verification_blocks_login(channel_verification: &ChannelVerificationStatus) -> bool {
    !tranquil_config::get()
        .server
        .disable_account_verification_gate
        && !channel_verification.has_any_verified()
}

pub async fn resend_signup_verification(
    state: &AppState,
    row: &tranquil_db_traits::UserResendVerification,
    did: &Did,
    channel: CommsChannel,
    context: &'static str,
) -> bool {
    let Some(id) = row.identifier_on(channel) else {
        warn!(did = %did, channel = ?channel, "We skipped {context} because the account doesn't have a recipient on file");
        return false;
    };
    match VerificationTarget::parse(channel, id, signup_fallback_email(row.email.as_deref())) {
        Some(target) => {
            crate::provision::enqueue_signup_verification(state, row.id, did, channel, &target)
                .await;
            true
        }
        None => {
            warn!(did = %did, channel = ?channel, "We skipped {context} because the account doesn't have a valid recipient");
            false
        }
    }
}
fn signup_fallback_email(raw: Option<&str>) -> Option<EmailAddress> {
    raw.map(str::trim)
        .filter(|value| !value.is_empty())
        .and_then(|value| EmailAddress::new(value).ok())
}

const AUTO_VERIFY_DEBOUNCE: std::time::Duration = std::time::Duration::from_secs(120);

pub struct AutoResendResult {
    pub handle: tranquil_types::Handle,
    pub channel: tranquil_db_traits::CommsChannel,
}

pub async fn auto_resend_verification(state: &AppState, did: &Did) -> Option<AutoResendResult> {
    let debounce_key = tranquil_pds::cache_keys::auto_verify_sent_key(did);
    let debounced = state.cache.get(&debounce_key).await.is_some();
    let row = match state.repos.user.get_resend_verification_by_did(did).await {
        Ok(Some(row)) => row,
        Ok(None) => return None,
        Err(e) => {
            warn!(
                "Failed to fetch resend verification info for {}: {:?}",
                did, e
            );
            return None;
        }
    };
    if row.channel_verification.has_any_verified() {
        return None;
    }
    let result = AutoResendResult {
        handle: row.handle.clone(),
        channel: row.channel,
    };
    if row.channel.verifies_via_bot() || debounced {
        return Some(result);
    }
    if resend_signup_verification(state, &row, did, row.channel, "auto-resend verification").await {
        let _ = state
            .cache
            .set(&debounce_key, "1", AUTO_VERIFY_DEBOUNCE)
            .await;
    }
    Some(result)
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VerifyTokenInput {
    pub token: String,
    pub identifier: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VerifyTokenOutput {
    pub success: bool,
    pub did: Did,
    pub purpose: VerificationPurpose,
    pub channel: CommsChannel,
}

pub async fn verify_token(
    state: &AppState,
    input: VerifyTokenInput,
) -> Result<VerifyTokenOutput, ApiError> {
    let normalized_token = normalize_token_input(&input.token);
    let identifier = input.identifier.trim().to_lowercase();

    let token_data = verify_token_signature(&normalized_token).map_err(|e| {
        warn!(error = ?e, "Token verification failed");
        ApiError::from(e)
    })?;

    let expected_hash = tranquil_pds::auth::verification_token::hash_identifier(&identifier);
    if token_data.identifier_hash != expected_hash {
        return Err(ApiError::IdentifierMismatch);
    }

    match token_data.purpose {
        VerificationPurpose::Migration => {
            handle_migration_verification(state, &token_data.did, token_data.channel, &identifier)
                .await
        }
        VerificationPurpose::ChannelUpdate => {
            handle_channel_update(state, &token_data.did, token_data.channel, &identifier).await
        }
        VerificationPurpose::Signup => {
            handle_signup_verification(state, &token_data.did, token_data.channel, &identifier)
                .await
        }
    }
}

async fn handle_migration_verification(
    state: &AppState,
    did: &Did,
    channel: CommsChannel,
    identifier: &str,
) -> Result<VerifyTokenOutput, ApiError> {
    let row = state
        .repos
        .user
        .get_resend_verification_by_did(did)
        .await
        .log_db_err("during migration verification")?
        .ok_or(ApiError::AccountNotFound)?;

    if !row.identifier_on(channel).is_some_and(|stored| {
        tranquil_pds::auth::verification_token::hash_identifier(stored)
            == tranquil_pds::auth::verification_token::hash_identifier(identifier)
    }) {
        warn!(
            did = %did,
            channel = ?channel,
            "Migration verification identifier doesn't match channel which it's supposed to be"
        );
        return Err(ApiError::IdentifierMismatch);
    }
    if let Err(e) = state.repos.user.set_channel_verified(did, channel).await {
        error!("Failed to update verification status: {:?}", e);
        return Err(ApiError::InternalError(None));
    }

    info!(did = %did, channel = ?channel, "Migration verification completed successfully");

    Ok(VerifyTokenOutput {
        success: true,
        did: did.clone(),
        purpose: VerificationPurpose::Migration,
        channel,
    })
}

async fn handle_channel_update(
    state: &AppState,
    did: &Did,
    channel: CommsChannel,
    identifier: &str,
) -> Result<VerifyTokenOutput, ApiError> {
    let user_id = state
        .repos
        .user
        .get_id_by_did(did)
        .await
        .log_db_err("fetching user id")?
        .ok_or(ApiError::AccountNotFound)?;

    match channel {
        CommsChannel::Email => {
            let success = state
                .repos
                .user
                .verify_email_channel(user_id, identifier)
                .await
                .log_db_err("updating email channel")?;
            if !success {
                return Err(ApiError::EmailTaken);
            }
        }
        CommsChannel::Discord => {
            state
                .repos
                .user
                .verify_discord_channel(user_id, identifier)
                .await
                .log_db_err("updating discord channel")?;
        }
        CommsChannel::Telegram => {
            state
                .repos
                .user
                .verify_telegram_channel(user_id, identifier)
                .await
                .log_db_err("updating telegram channel")?;
        }
        CommsChannel::Signal => {
            state
                .repos
                .user
                .verify_signal_channel(user_id, identifier)
                .await
                .log_db_err("updating signal channel")?;
        }
    };

    info!(did = %did, channel = ?channel, "Channel verified successfully");

    if let Err(e) = tranquil_pds::comms::notify_account(
        state.repos.user.as_ref(),
        state.repos.infra.as_ref(),
        user_id,
        tranquil_pds::comms::AccountNotice::ChannelVerified { channel },
    )
    .await
    {
        tracing::warn!(error = %e, "Failed to enqueue channel verified notification");
    }

    Ok(VerifyTokenOutput {
        success: true,
        did: did.clone(),
        purpose: VerificationPurpose::ChannelUpdate,
        channel,
    })
}

async fn handle_signup_verification(
    state: &AppState,
    did: &Did,
    channel: CommsChannel,
    identifier: &str,
) -> Result<VerifyTokenOutput, ApiError> {
    let row = state
        .repos
        .user
        .get_resend_verification_by_did(did)
        .await
        .log_db_err("during signup verification")?
        .ok_or(ApiError::AccountNotFound)?;

    if row.channel_verification.has_any_verified() {
        info!(did = %did, "Account already verified");
        return Ok(VerifyTokenOutput {
            success: true,
            did: did.clone(),
            purpose: VerificationPurpose::Signup,
            channel,
        });
    }

    if !row.identifier_on(channel).is_some_and(|stored| {
        tranquil_pds::auth::verification_token::hash_identifier(stored)
            == tranquil_pds::auth::verification_token::hash_identifier(identifier)
    }) {
        warn!(
            did = %did,
            channel = ?channel,
            "Signup verification identifier doesn't match the channel it's supposed to be"
        );
        return Err(ApiError::IdentifierMismatch);
    }

    if let Err(e) = state.repos.user.set_channel_verified(did, channel).await {
        error!("Failed to update verification status: {:?}", e);
        return Err(ApiError::InternalError(None));
    }

    info!(did = %did, channel = ?channel, "Signup verified successfully");

    if let Err(e) = tranquil_pds::comms::notify_account(
        state.repos.user.as_ref(),
        state.repos.infra.as_ref(),
        row.id,
        tranquil_pds::comms::AccountNotice::ChannelVerified { channel },
    )
    .await
    {
        tracing::warn!(error = %e, "Failed to enqueue channel verified notification");
    }

    Ok(VerifyTokenOutput {
        success: true,
        did: did.clone(),
        purpose: VerificationPurpose::Signup,
        channel,
    })
}
