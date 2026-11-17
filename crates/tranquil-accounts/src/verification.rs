use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use tranquil_db_traits::{ChannelVerificationStatus, CommsChannel, UserRepository};
use tranquil_pds::api::error::{ApiError, DbResultExt};
use tranquil_pds::auth::verification_token::{
    VerificationPurpose, normalize_token_input, verify_token_signature,
};
use tranquil_pds::comms::{VerificationTarget, comms_repo};
use tranquil_pds::state::AppState;
use tranquil_pds::types::Did;
use tranquil_types::{DiscordUsername, EmailAddress, SignalUsername, TelegramUsername};

pub async fn set_channel_verified_flag(
    user_repo: &dyn UserRepository,
    user_id: uuid::Uuid,
    channel: CommsChannel,
) -> Result<(), ApiError> {
    match channel {
        CommsChannel::Email => user_repo
            .set_email_verified_flag(user_id)
            .await
            .log_db_err("updating email verified status")?,
        CommsChannel::Discord => user_repo
            .set_discord_verified_flag(user_id)
            .await
            .log_db_err("updating discord verified status")?,
        CommsChannel::Telegram => user_repo
            .set_telegram_verified_flag(user_id)
            .await
            .log_db_err("updating telegram verified status")?,
        CommsChannel::Signal => user_repo
            .set_signal_verified_flag(user_id)
            .await
            .log_db_err("updating signal verified status")?,
    };
    Ok(())
}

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
    context: &'static str,
) -> bool {
    let Some(id) = row.channel_identifier() else {
        warn!(did = %did, channel = ?row.channel, "We skipped {context} because the account doesn't have a recipient on file");
        return false;
    };
    match VerificationTarget::parse(
        row.channel,
        id,
        row.email
            .as_deref()
            .and_then(|raw| EmailAddress::new(raw).ok()),
    ) {
        Some(target) => {
            crate::provision::enqueue_signup_verification(state, row.id, did, row.channel, &target)
                .await;
            true
        }
        None => {
            warn!(did = %did, channel = ?row.channel, "We skipped {context} because the account doesn't have a valid recipient");
            false
        }
    }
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
    if resend_signup_verification(state, &row, did, "auto-resend verification").await {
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
            handle_signup_verification(state, &token_data.did, token_data.channel).await
        }
    }
}

async fn handle_migration_verification(
    state: &AppState,
    did: &Did,
    channel: CommsChannel,
    identifier: &str,
) -> Result<VerifyTokenOutput, ApiError> {
    let user = state
        .repos
        .user
        .get_verification_info(did)
        .await
        .log_db_err("during migration verification")?
        .ok_or(ApiError::AccountNotFound)?;

    match channel {
        CommsChannel::Email => {
            if user.email.as_ref().map(|e| e.to_lowercase()) != Some(identifier.to_string()) {
                return Err(ApiError::IdentifierMismatch);
            }
            if !user.channel_verification.email {
                state
                    .repos
                    .user
                    .set_email_verified_flag(user.id)
                    .await
                    .log_db_err("updating email_verified status")?;
            }
        }
        _ => set_channel_verified_flag(state.repos.user.as_ref(), user.id, channel).await?,
    };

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

    notify_channel_verified(state, user_id, channel).await;

    Ok(VerifyTokenOutput {
        success: true,
        did: did.clone(),
        purpose: VerificationPurpose::ChannelUpdate,
        channel,
    })
}

async fn notify_channel_verified(state: &AppState, user_id: uuid::Uuid, channel: CommsChannel) {
    let prefs = match state.repos.user.get_comms_prefs(user_id).await {
        Ok(Some(prefs)) => prefs,
        Ok(None) => {
            warn!(
                user_id = %user_id,
                channel = ?channel,
                "We skipped channel-verified notice because the account doesn't have comms preferences"
            );
            return;
        }
        Err(e) => {
            warn!(
                user_id = %user_id,
                channel = ?channel,
                error = ?e,
                "We skipped channel-verified notice because we couldn't load the account's comms preferences"
            );
            return;
        }
    };
    let Some(recipient) = tranquil_pds::comms::recipient_for(
        &prefs,
        channel,
        tranquil_pds::comms::Secrecy::NotSecret,
    ) else {
        warn!(
            user_id = %user_id,
            channel = ?channel,
            "We skipped channel-verified notice because the account doesn't have a valid recipient"
        );
        return;
    };
    comms_repo::try_channel_verified_notice(
        state.repos.user.as_ref(),
        state.repos.infra.as_ref(),
        user_id,
        &recipient,
        &tranquil_config::get().server.hostname,
    )
    .await;
}

async fn handle_signup_verification(
    state: &AppState,
    did: &Did,
    channel: CommsChannel,
) -> Result<VerifyTokenOutput, ApiError> {
    let user = state
        .repos
        .user
        .get_verification_info(did)
        .await
        .log_db_err("during signup verification")?
        .ok_or(ApiError::AccountNotFound)?;

    let is_verified = user.channel_verification.has_any_verified();
    if is_verified {
        info!(did = %did, "Account already verified");
        return Ok(VerifyTokenOutput {
            success: true,
            did: did.clone(),
            purpose: VerificationPurpose::Signup,
            channel,
        });
    }

    set_channel_verified_flag(state.repos.user.as_ref(), user.id, channel).await?;

    info!(did = %did, channel = ?channel, "Signup verified successfully");

    notify_channel_verified(state, user.id, channel).await;

    Ok(VerifyTokenOutput {
        success: true,
        did: did.clone(),
        purpose: VerificationPurpose::Signup,
        channel,
    })
}
