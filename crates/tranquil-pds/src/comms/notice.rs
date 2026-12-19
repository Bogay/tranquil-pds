use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use tracing::warn;
use tranquil_comms::RenderedTemplate;
use tranquil_comms::locale::{
    AccountDeletionBody, AccountDeletionSubject, ChannelVerificationBody,
    ChannelVerificationSubject, ChannelVerifiedBody, ChannelVerifiedSubject,
    EmailUpdateApprovalBody, EmailUpdateConfirmationBody, EmailUpdateSubject, LegacyLoginBody,
    LegacyLoginSubject, Locale, MigrationVerificationBody, MigrationVerificationSubject,
    NotificationStrings, PasskeyRecoveryBody, PasskeyRecoverySubject, PasswordResetBody,
    PasswordResetSubject, PlcOperationBody, PlcOperationSubject, SignupVerificationBody,
    SignupVerificationSubject, TwoFactorCodeBody, TwoFactorCodeSubject, WelcomeBody,
    WelcomeSubject, get_strings, localized_duration,
};
use tranquil_comms::{TemplateError, TemplateId, render_html};
use tranquil_db_traits::{
    CommsChannel, DbError, InfraRepository, OutboundMessage, Recipient, UserCommsPrefs,
    UserRepository,
};
use tranquil_types::{
    ChannelIdentifier, Did, DiscordUserId, DiscordUsername, EmailAddress, Handle, Hostname,
    SignalUsername, TelegramChatId, TelegramUsername,
};
use uuid::Uuid;

macro_rules! display_code {
    ($name:ident, $shape:ident) => {
        #[derive(Debug, Clone)]
        pub struct $name(String);

        impl $name {
            pub fn new(code: &str) -> Result<Self, InvalidCode> {
                $shape(code)
                    .then(|| Self(code.to_owned()))
                    .ok_or(InvalidCode)
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

display_code!(PasswordResetCode, is_human_token_code);
display_code!(TwoFactorCode, is_two_factor_code);
display_code!(DeletionCode, is_uuid_code);
display_code!(PlcToken, is_human_token_code);
display_code!(ShortToken, is_human_token_code);
display_code!(VerificationCode, is_verification_token);
display_code!(RecoveryToken, is_recovery_token);

impl PasswordResetCode {
    pub fn mint() -> Self {
        Self::new(&crate::util::generate_token_code())
            .expect("`generate_token_code` ought to mint a token that looks ok for a human")
    }
}

impl PlcToken {
    pub fn mint() -> Self {
        Self::new(&crate::util::generate_token_code())
            .expect("`generate_token_code` ought to mint a token that looks ok for a human")
    }
}

impl TwoFactorCode {
    pub fn from_challenge(code: &str) -> Self {
        Self::new(code)
            .expect("Challenge codes get minted looking like 6 digits *or* human-friendly tokens")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidCode;

#[derive(Debug)]
pub enum NotifyError {
    Db(DbError),
    Render(TemplateError),
}

impl From<DbError> for NotifyError {
    fn from(e: DbError) -> Self {
        Self::Db(e)
    }
}

impl From<TemplateError> for NotifyError {
    fn from(e: TemplateError) -> Self {
        Self::Render(e)
    }
}

impl std::fmt::Display for NotifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "DB error: {}", e),
            Self::Render(e) => write!(f, "Template rendering error: {}", e),
        }
    }
}

impl std::error::Error for NotifyError {}

// "human-friendly"
fn is_human_token_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    bytes.len() == 11
        && bytes[5] == b'-'
        && bytes[..5]
            .iter()
            .chain(bytes[6..].iter())
            .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
}

fn is_two_factor_code(code: &str) -> bool {
    is_human_token_code(code) || (code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()))
}

fn is_uuid_code(code: &str) -> bool {
    Uuid::parse_str(code).is_ok_and(|parsed| parsed.hyphenated().to_string() == code)
}

fn is_verification_token(code: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(code)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .is_some_and(|payload| {
            let mut fields = payload.split('|');
            fields.next() == Some("1") && fields.count() == 6
        })
}

fn is_recovery_token(code: &str) -> bool {
    code.len() == 32
        && code
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

pub enum AccountNotice<'a> {
    Welcome,
    PasswordReset {
        code: PasswordResetCode,
        valid_for: Duration,
    },
    TwoFactorCode {
        code: TwoFactorCode,
        valid_for: Duration,
    },
    AccountDeletion {
        code: DeletionCode,
        valid_for: Duration,
    },
    PlcOperation {
        token: PlcToken,
        valid_for: Duration,
    },
    PasskeyRecovery {
        did: &'a Did,
        token: RecoveryToken,
        valid_for: Duration,
    },
    EmailUpdate {
        code: ShortToken,
        valid_for: Duration,
    },
    LegacyLoginAlert {
        channel: CommsChannel,
        ip: &'a str,
    },
    EmailUpdateConfirmation {
        address: &'a EmailAddress,
        code: VerificationCode,
        valid_for: Duration,
    },
    ChannelVerified {
        channel: CommsChannel,
    },
}

pub enum VerificationNotice<'a> {
    SignupVerification {
        target: &'a VerificationTarget,
        code: VerificationCode,
        valid_for: Duration,
    },
    MigrationVerification {
        target: &'a VerificationTarget,
        code: VerificationCode,
        valid_for: Duration,
    },
    ChannelVerification {
        username: &'a SignalUsername,
        code: VerificationCode,
    },
}

impl AccountNotice<'_> {
    fn comms_type(&self) -> tranquil_db_traits::CommsMessageType {
        use tranquil_db_traits::CommsMessageType;
        match self {
            Self::Welcome => CommsMessageType::Welcome,
            Self::PasswordReset { .. } => CommsMessageType::PasswordReset,
            Self::TwoFactorCode { .. } => CommsMessageType::TwoFactorCode,
            Self::AccountDeletion { .. } => CommsMessageType::AccountDeletion,
            Self::PlcOperation { .. } => CommsMessageType::PlcOperation,
            Self::PasskeyRecovery { .. } => CommsMessageType::PasskeyRecovery,
            Self::EmailUpdate { .. } => CommsMessageType::EmailUpdate,
            Self::LegacyLoginAlert { .. } => CommsMessageType::LegacyLoginAlert,
            Self::EmailUpdateConfirmation { .. } => CommsMessageType::EmailUpdate,
            Self::ChannelVerified { .. } => CommsMessageType::ChannelVerified,
        }
    }

    // Yes yes I know, hardcoded, non-email-based accounts will have already bailed by now, don't worry. Emails are not special.
    fn forced_channel(&self) -> Option<CommsChannel> {
        match self {
            Self::EmailUpdate { .. } => Some(CommsChannel::Email),
            Self::LegacyLoginAlert { channel, .. } | Self::ChannelVerified { channel } => {
                Some(*channel)
            }
            Self::Welcome
            | Self::PasswordReset { .. }
            | Self::TwoFactorCode { .. }
            | Self::AccountDeletion { .. }
            | Self::PlcOperation { .. }
            | Self::PasskeyRecovery { .. }
            | Self::EmailUpdateConfirmation { .. } => None,
        }
    }

    fn recipient(&self, prefs: &UserCommsPrefs) -> Option<Recipient> {
        match self {
            Self::EmailUpdateConfirmation { address, .. } => {
                Some(Recipient::Email((*address).clone()))
            }
            Self::Welcome
            | Self::PasswordReset { .. }
            | Self::TwoFactorCode { .. }
            | Self::AccountDeletion { .. }
            | Self::PlcOperation { .. }
            | Self::PasskeyRecovery { .. }
            | Self::EmailUpdate { .. }
            | Self::LegacyLoginAlert { .. }
            | Self::ChannelVerified { .. } => {
                let secrecy = if self.comms_type().carries_secret() {
                    Secrecy::Secret
                } else {
                    Secrecy::NotSecret
                };
                recipient_for(
                    prefs,
                    self.forced_channel().unwrap_or(prefs.preferred_channel),
                    secrecy,
                )
            }
        }
    }

    fn rendered(
        &self,
        strings: &NotificationStrings,
        locale: Locale,
        handle: &Handle,
        hostname: &Hostname,
        public_url: &str,
    ) -> Result<RenderedTemplate, NotifyError> {
        let valid_for = |span: Duration| localized_duration(locale, span);
        let hostname = hostname.to_string();
        let hostname = hostname.as_str();
        match self {
            Self::Welcome => {
                let v = WelcomeBody { hostname, handle };
                Ok(RenderedTemplate {
                    subject: strings.welcome_subject(locale, &WelcomeSubject { hostname })?,
                    body: strings.welcome_body(locale, &v)?,
                    html_body: render_html(TemplateId::Welcome, locale, &v.as_vars())?,
                })
            }
            Self::PasswordReset {
                code,
                valid_for: span,
            } => {
                let v = PasswordResetBody {
                    handle,
                    code: code.as_str(),
                    valid_for: &valid_for(*span),
                };
                Ok(RenderedTemplate {
                    subject: strings
                        .password_reset_subject(locale, &PasswordResetSubject { hostname })?,
                    body: strings.password_reset_body(locale, &v)?,
                    html_body: render_html(TemplateId::PasswordReset, locale, &v.as_vars())?,
                })
            }
            Self::TwoFactorCode {
                code,
                valid_for: span,
            } => {
                let v = TwoFactorCodeBody {
                    handle,
                    code: code.as_str(),
                    valid_for: &valid_for(*span),
                };
                Ok(RenderedTemplate {
                    subject: strings
                        .two_factor_code_subject(locale, &TwoFactorCodeSubject { hostname })?,
                    body: strings.two_factor_code_body(locale, &v)?,
                    html_body: render_html(TemplateId::TwoFactorCode, locale, &v.as_vars())?,
                })
            }
            Self::AccountDeletion {
                code,
                valid_for: span,
            } => {
                let v = AccountDeletionBody {
                    handle,
                    code: code.as_str(),
                    valid_for: &valid_for(*span),
                };
                Ok(RenderedTemplate {
                    subject: strings
                        .account_deletion_subject(locale, &AccountDeletionSubject { hostname })?,
                    body: strings.account_deletion_body(locale, &v)?,
                    html_body: render_html(TemplateId::AccountDeletion, locale, &v.as_vars())?,
                })
            }
            Self::PlcOperation {
                token,
                valid_for: span,
            } => {
                let v = PlcOperationBody {
                    handle,
                    token: token.as_str(),
                    valid_for: &valid_for(*span),
                };
                Ok(RenderedTemplate {
                    subject: strings
                        .plc_operation_subject(locale, &PlcOperationSubject { hostname })?,
                    body: strings.plc_operation_body(locale, &v)?,
                    html_body: render_html(TemplateId::PlcOperation, locale, &v.as_vars())?,
                })
            }
            Self::PasskeyRecovery {
                did,
                token,
                valid_for: span,
            } => {
                let url = format!(
                    "{public_url}/app/recover-passkey?did={}&token={}",
                    urlencoding::encode(did.as_str()),
                    urlencoding::encode(token.as_str())
                );
                let v = PasskeyRecoveryBody {
                    handle,
                    url: &url,
                    valid_for: &valid_for(*span),
                };
                Ok(RenderedTemplate {
                    subject: strings
                        .passkey_recovery_subject(locale, &PasskeyRecoverySubject { hostname })?,
                    body: strings.passkey_recovery_body(locale, &v)?,
                    html_body: render_html(TemplateId::PasskeyRecovery, locale, &v.as_vars())?,
                })
            }
            Self::EmailUpdate {
                code,
                valid_for: span,
            } => {
                let verify_page = format!("{public_url}/app/settings");
                let v = EmailUpdateApprovalBody {
                    handle,
                    code: code.as_str(),
                    verify_page: &verify_page,
                    valid_for: &valid_for(*span),
                };
                Ok(RenderedTemplate {
                    subject: strings
                        .short_token_subject(locale, &EmailUpdateSubject { hostname })?,
                    body: strings.email_update_approval_body(locale, &v)?,
                    html_body: render_html(TemplateId::ShortToken, locale, &v.as_vars())?,
                })
            }
            Self::LegacyLoginAlert { ip, .. } => {
                let timestamp = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
                let v = LegacyLoginBody {
                    handle,
                    timestamp: &timestamp,
                    ip,
                    hostname,
                };
                Ok(RenderedTemplate {
                    subject: strings
                        .legacy_login_subject(locale, &LegacyLoginSubject { hostname })?,
                    body: strings.legacy_login_body(locale, &v)?,
                    html_body: render_html(TemplateId::LegacyLogin, locale, &v.as_vars())?,
                })
            }
            Self::EmailUpdateConfirmation {
                address,
                code,
                valid_for: span,
            } => {
                let verify_page = verify_page(public_url);
                let verify_link = verify_link(public_url, code.as_str(), address.as_str());
                let v = EmailUpdateConfirmationBody {
                    handle,
                    code: code.as_str(),
                    verify_page: &verify_page,
                    verify_link: &verify_link,
                    valid_for: &valid_for(*span),
                };
                Ok(RenderedTemplate {
                    subject: strings
                        .email_update_subject(locale, &EmailUpdateSubject { hostname })?,
                    body: strings.email_update_confirmation_body(locale, &v)?,
                    html_body: render_html(TemplateId::EmailUpdate, locale, &v.as_vars())?,
                })
            }
            Self::ChannelVerified { channel } => {
                let v = ChannelVerifiedBody {
                    handle,
                    channel: *channel,
                    hostname,
                };
                Ok(RenderedTemplate {
                    subject: strings
                        .channel_verified_subject(locale, &ChannelVerifiedSubject { hostname })?,
                    body: strings.channel_verified_body(locale, &v)?,
                    html_body: render_html(TemplateId::ChannelVerified, locale, &v.as_vars())?,
                })
            }
        }
    }
}

impl VerificationNotice<'_> {
    fn comms_type(&self) -> tranquil_db_traits::CommsMessageType {
        use tranquil_db_traits::CommsMessageType;
        match self {
            Self::SignupVerification { .. } => CommsMessageType::EmailVerification,
            Self::MigrationVerification { .. } => CommsMessageType::MigrationVerification,
            Self::ChannelVerification { .. } => CommsMessageType::ChannelVerification,
        }
    }

    fn recipient(&self) -> Recipient {
        match self {
            Self::SignupVerification { target, .. } => target.recipient(),
            Self::MigrationVerification { target, .. } => target.recipient(),
            Self::ChannelVerification { username, .. } => Recipient::Signal((*username).clone()),
        }
    }

    fn rendered(
        &self,
        strings: &NotificationStrings,
        locale: Locale,
        hostname: &Hostname,
        public_url: &str,
    ) -> Result<RenderedTemplate, NotifyError> {
        let valid_for = |span: Duration| localized_duration(locale, span);
        let hostname = hostname.to_string();
        let hostname = hostname.as_str();
        match self {
            Self::SignupVerification {
                target,
                code,
                valid_for: span,
            } => {
                let verify_page = verify_page(public_url);
                let verify_link = verify_link(public_url, code.as_str(), target.identifier_str());
                let v = SignupVerificationBody {
                    code: code.as_str(),
                    hostname,
                    verify_page: &verify_page,
                    verify_link: &verify_link,
                    valid_for: &valid_for(*span),
                };
                Ok(RenderedTemplate {
                    subject: strings.signup_verification_subject(
                        locale,
                        &SignupVerificationSubject { hostname },
                    )?,
                    body: strings.signup_verification_body(locale, &v)?,
                    html_body: render_html(TemplateId::SignupVerification, locale, &v.as_vars())?,
                })
            }
            Self::MigrationVerification {
                target,
                code,
                valid_for: span,
            } => {
                let verify_page = verify_page(public_url);
                let verify_link = verify_link(public_url, code.as_str(), target.identifier_str());
                let v = MigrationVerificationBody {
                    code: code.as_str(),
                    hostname,
                    verify_page: &verify_page,
                    verify_link: &verify_link,
                    valid_for: &valid_for(*span),
                };
                Ok(RenderedTemplate {
                    subject: strings.migration_verification_subject(
                        locale,
                        &MigrationVerificationSubject { hostname },
                    )?,
                    body: strings.migration_verification_body(locale, &v)?,
                    html_body: render_html(
                        TemplateId::MigrationVerification,
                        locale,
                        &v.as_vars(),
                    )?,
                })
            }
            Self::ChannelVerification { username, code } => {
                let verify_link = verify_link(public_url, code.as_str(), username.as_str());
                let v = ChannelVerificationBody {
                    code: code.as_str(),
                    verify_link: &verify_link,
                };
                Ok(RenderedTemplate {
                    subject: strings.channel_verification_subject(
                        locale,
                        &ChannelVerificationSubject { hostname },
                    )?,
                    body: strings.channel_verification_body(locale, &v)?,
                    html_body: render_html(TemplateId::ChannelVerification, locale, &v.as_vars())?,
                })
            }
        }
    }
}

// Think about the situation on Telegram and Discord where the user must message a given bot *first* in order to hydrate a chat ID into our system so that we can in fact send things.
// If we can think of a better way to simply error-out later, instead of falling back to email when say Telegram is in an aborted state, let's do that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationTarget {
    Email(EmailAddress),
    Signal(SignalUsername),
    ViaEmail {
        identifier: ChannelIdentifier,
        address: EmailAddress,
    },
}

impl VerificationTarget {
    pub fn parse(
        channel: CommsChannel,
        identifier: &str,
        fallback_email: Option<EmailAddress>,
    ) -> Option<Self> {
        match channel {
            CommsChannel::Email => EmailAddress::new(identifier).ok().map(Self::Email),
            CommsChannel::Signal => SignalUsername::new(identifier).ok().map(Self::Signal),
            CommsChannel::Telegram => Some(Self::ViaEmail {
                identifier: ChannelIdentifier::Telegram(TelegramUsername::new(identifier).ok()?),
                address: fallback_email?,
            }),
            CommsChannel::Discord => Some(Self::ViaEmail {
                identifier: ChannelIdentifier::Discord(DiscordUsername::new(identifier).ok()?),
                address: fallback_email?,
            }),
        }
    }

    pub fn identifier_str(&self) -> &str {
        match self {
            Self::Email(address) => address.as_str(),
            Self::Signal(username) => username.as_str(),
            Self::ViaEmail { identifier, .. } => identifier.as_str(),
        }
    }

    pub fn recipient(&self) -> Recipient {
        match self {
            Self::Email(address) => Recipient::Email(address.clone()),
            Self::Signal(username) => Recipient::Signal(username.clone()),
            Self::ViaEmail { address, .. } => Recipient::Email(address.clone()),
        }
    }

    pub fn channel(&self) -> CommsChannel {
        match self {
            Self::Email(_) => CommsChannel::Email,
            Self::Signal(_) => CommsChannel::Signal,
            Self::ViaEmail { identifier, .. } => identifier.channel(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Secrecy {
    Secret,
    NotSecret,
}

pub fn recipient_for(
    prefs: &UserCommsPrefs,
    channel: CommsChannel,
    secrecy: Secrecy,
) -> Option<Recipient> {
    let fallback = || email_recipient(prefs, secrecy);
    match channel {
        CommsChannel::Email => fallback(),
        CommsChannel::Telegram => telegram_recipient(prefs).or_else(fallback),
        CommsChannel::Discord => discord_recipient(prefs).or_else(fallback),
        CommsChannel::Signal => signal_recipient(prefs, secrecy).or_else(fallback),
    }
}

fn telegram_recipient(prefs: &UserCommsPrefs) -> Option<Recipient> {
    let chat_id = prefs.telegram_chat_id?;
    match TelegramChatId::from_i64(chat_id) {
        Some(id) => Some(Recipient::Telegram(id)),
        None => {
            warn!(
                chat_id,
                // I know I know; even though email isn't special I would say it's at least somewhat more likely to exist than the others.
                "Telegram chat ID isn't usable, falling back to email"
            );
            None
        }
    }
}

fn discord_recipient(prefs: &UserCommsPrefs) -> Option<Recipient> {
    let raw = prefs.discord_id.as_deref()?;
    match DiscordUserId::new(raw) {
        Ok(id) => Some(Recipient::Discord(id)),
        Err(_) => {
            warn!(
                discord_id = raw,
                "Discord user ID isn't usable, falling back to email"
            );
            None
        }
    }
}

fn signal_recipient(prefs: &UserCommsPrefs, secrecy: Secrecy) -> Option<Recipient> {
    match secrecy {
        Secrecy::Secret if !prefs.signal_verified => None,
        _ => {
            let raw = prefs.signal_username.as_deref()?;
            match SignalUsername::new(raw) {
                Ok(username) => Some(Recipient::Signal(username)),
                Err(_) => {
                    warn!(
                        signal_username = raw,
                        "Signal username isn't usable, falling back to email"
                    );
                    None
                }
            }
        }
    }
}

fn email_recipient(prefs: &UserCommsPrefs, secrecy: Secrecy) -> Option<Recipient> {
    match secrecy {
        Secrecy::Secret if !prefs.email_verified => None,
        _ => prefs
            .email
            .as_deref()
            .and_then(|email| EmailAddress::new(email).ok())
            .map(Recipient::Email),
    }
}

fn hostname() -> &'static Hostname {
    static CONFIGURED: std::sync::LazyLock<Hostname> = std::sync::LazyLock::new(|| {
        Hostname::new(tranquil_config::get().server.hostname.as_str()).expect(
            "config is supposed to ensure that hostname is a valid actual hostname at load time",
        )
    });
    &CONFIGURED
}

fn verify_page(public_url: &str) -> String {
    format!("{public_url}/app/verify")
}

fn verify_link(public_url: &str, code: &str, identifier: &str) -> String {
    let encoded_token = urlencoding::encode(code);
    let encoded_id = urlencoding::encode(identifier);
    format!("{public_url}/app/verify?token={encoded_token}&identifier={encoded_id}")
}

pub async fn notify_account(
    user_repo: &dyn UserRepository,
    infra_repo: &dyn InfraRepository,
    user_id: Uuid,
    notice: AccountNotice<'_>,
) -> Result<Option<Uuid>, NotifyError> {
    let Some(prefs) = user_repo.get_comms_prefs(user_id).await? else {
        return Err(DbError::NotFound.into());
    };
    let Some(recipient) = notice.recipient(&prefs) else {
        warn!(
            user_id = %user_id,
            channel = ?notice.forced_channel().unwrap_or(prefs.preferred_channel),
            "We skipped queuing this notice because the account doesn't have a valid recipient"
        );
        return Ok(None);
    };
    let locale = prefs.preferred_locale;
    let rendered = notice.rendered(
        get_strings(locale),
        locale,
        &prefs.handle,
        hostname(),
        &tranquil_config::get().server.public_url(),
    )?;
    infra_repo
        .enqueue_comms(OutboundMessage {
            user_id,
            recipient,
            kind: notice.comms_type(),
            subject: Some(rendered.subject),
            body: rendered.body,
            html_body: rendered.html_body,
        })
        .await
        .map(Some)
        .map_err(NotifyError::Db)
}

pub async fn notify_verification(
    user_repo: &dyn UserRepository,
    infra_repo: &dyn InfraRepository,
    user_id: Uuid,
    notice: VerificationNotice<'_>,
) -> Result<Uuid, NotifyError> {
    let locale = match user_repo.get_comms_prefs(user_id).await {
        Ok(prefs) => prefs.map(|p| p.preferred_locale).unwrap_or_default(),
        Err(e) => {
            warn!(
                user_id = %user_id,
                error = %e,
                "failed to fetch comms preferences, using defaults"
            );
            Locale::default()
        }
    };
    let rendered = notice.rendered(
        get_strings(locale),
        locale,
        hostname(),
        &tranquil_config::get().server.public_url(),
    )?;
    infra_repo
        .enqueue_comms(OutboundMessage {
            user_id,
            recipient: notice.recipient(),
            kind: notice.comms_type(),
            subject: Some(rendered.subject),
            body: rendered.body,
            html_body: rendered.html_body,
        })
        .await
        .map_err(NotifyError::Db)
}
#[cfg(test)]
mod verification_target_tests {
    use super::*;

    #[test]
    fn bot_handles_send_over_fallback_email_for_now() {
        let target = VerificationTarget::ViaEmail {
            identifier: ChannelIdentifier::Telegram(
                tranquil_types::TelegramUsername::new("oys_01").unwrap(),
            ),
            address: EmailAddress::new("user@jola.dev").unwrap(),
        };
        assert_eq!(target.recipient().channel(), CommsChannel::Email);
        assert_eq!(target.identifier_str(), "oys_01");

        let target = VerificationTarget::ViaEmail {
            identifier: ChannelIdentifier::Discord(
                tranquil_types::DiscordUsername::new("oys").unwrap(),
            ),
            address: EmailAddress::new("user@jola.dev").unwrap(),
        };
        assert_eq!(target.recipient().channel(), CommsChannel::Email);
    }

    #[test]
    fn direct_channels_deliver_to_channel() {
        let email = VerificationTarget::Email(EmailAddress::new("user@nel.pet").unwrap());
        assert_eq!(email.recipient().as_str(), "user@nel.pet");
        assert_eq!(email.channel(), CommsChannel::Email);

        let signal = VerificationTarget::Signal(SignalUsername::new("oys.01").unwrap());
        assert_eq!(signal.recipient().channel(), CommsChannel::Signal);
        assert_eq!(signal.identifier_str(), "oys.01");
    }

    #[test]
    fn parse_builds_nice_targets() {
        let email = VerificationTarget::parse(CommsChannel::Email, "user@nel.pet", None);
        assert_eq!(
            email,
            Some(VerificationTarget::Email(
                EmailAddress::new("user@nel.pet").unwrap()
            ))
        );

        let signal = VerificationTarget::parse(CommsChannel::Signal, "oys.01", None);
        assert_eq!(
            signal,
            Some(VerificationTarget::Signal(
                SignalUsername::new("oys.01").unwrap()
            ))
        );

        let fallback = EmailAddress::new("user@jola.dev").unwrap();
        let telegram =
            VerificationTarget::parse(CommsChannel::Telegram, "oys_01", Some(fallback.clone()));
        assert_eq!(
            telegram,
            Some(VerificationTarget::ViaEmail {
                identifier: ChannelIdentifier::Telegram(TelegramUsername::new("oys_01").unwrap()),
                address: fallback,
            })
        );

        assert_eq!(
            VerificationTarget::parse(CommsChannel::Telegram, "oys_01", None),
            None
        );
        assert_eq!(
            VerificationTarget::parse(CommsChannel::Discord, "not a handle", None),
            None
        );
        assert_eq!(
            VerificationTarget::parse(CommsChannel::Email, "garbage", None),
            None
        );
    }
}

#[cfg(test)]
mod recipient_for_tests {
    use super::*;

    fn undeliverable_prefs() -> UserCommsPrefs {
        UserCommsPrefs {
            email: None,
            email_verified: false,
            handle: "oys.nel.pet".parse().unwrap(),
            preferred_channel: CommsChannel::Telegram,
            preferred_locale: Locale::default(),
            telegram_chat_id: None,
            discord_id: None,
            signal_username: None,
            signal_verified: false,
        }
    }

    #[test]
    fn undeliverable_prefs_dont_resolve_on_all_channels() {
        let prefs = undeliverable_prefs();
        assert_eq!(
            recipient_for(&prefs, CommsChannel::Telegram, Secrecy::Secret),
            None
        );
        assert_eq!(
            recipient_for(&prefs, CommsChannel::Email, Secrecy::NotSecret),
            None
        );
    }

    #[test]
    fn chat_id_number_zero_falls_back_to_email_for_now() {
        let prefs = UserCommsPrefs {
            telegram_chat_id: Some(0),
            email: Some("oys@jola.dev".into()),
            email_verified: true,
            ..undeliverable_prefs()
        };
        assert_eq!(
            recipient_for(&prefs, CommsChannel::Telegram, Secrecy::Secret),
            Some(Recipient::Email(EmailAddress::new("oys@jola.dev").unwrap()))
        );
    }

    #[test]
    fn secrets_reject_unverified_email() {
        let prefs = UserCommsPrefs {
            email: Some("oys@jola.dev".into()),
            email_verified: false,
            ..undeliverable_prefs()
        };
        assert_eq!(
            recipient_for(&prefs, CommsChannel::Email, Secrecy::Secret),
            None
        );
        assert_eq!(
            recipient_for(&prefs, CommsChannel::Telegram, Secrecy::Secret),
            None
        );
        assert_eq!(
            recipient_for(&prefs, CommsChannel::Email, Secrecy::NotSecret),
            Some(Recipient::Email(EmailAddress::new("oys@jola.dev").unwrap()))
        );
    }

    #[test]
    fn secrets_reject_unverified_signal_username() {
        let prefs = UserCommsPrefs {
            signal_username: Some("oys.01".into()),
            email: Some("oys@jola.dev".into()),
            email_verified: true,
            ..undeliverable_prefs()
        };
        assert_eq!(
            recipient_for(&prefs, CommsChannel::Signal, Secrecy::NotSecret),
            Some(Recipient::Signal(SignalUsername::new("oys.01").unwrap()))
        );
        assert_eq!(
            recipient_for(&prefs, CommsChannel::Signal, Secrecy::Secret),
            Some(Recipient::Email(EmailAddress::new("oys@jola.dev").unwrap()))
        );

        let stranded = UserCommsPrefs {
            signal_username: Some("oys.01".into()),
            ..undeliverable_prefs()
        };
        assert_eq!(
            recipient_for(&stranded, CommsChannel::Signal, Secrecy::Secret),
            None
        );
    }
}

#[cfg(test)]
mod code_newtype_tests {
    use super::*;

    #[test]
    fn codes_accept_well_formed_values() {
        assert!(PasswordResetCode::new("ABCDE-FGHIJ").is_ok());
        assert!(ShortToken::new("ABCDE-FGHIJ").is_ok());
        assert!(PlcToken::new("ABCDE-FGHIJ").is_ok());
        assert!(TwoFactorCode::new("ABCDE-FGHIJ").is_ok());
        assert!(TwoFactorCode::new("042042").is_ok());
        assert!(DeletionCode::new("0f0e8d64-6d91-4c33-8f2a-9db09b86a6e0").is_ok());
        assert!(RecoveryToken::new("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6").is_ok());

        tranquil_config::ensure_test_defaults();
        let did = Did::new("did:plc:code01".to_string()).unwrap();
        let token = crate::auth::verification_token::generate_signup_token(
            &did,
            CommsChannel::Email,
            "user@nel.pet",
        );
        assert!(VerificationCode::new(&token).is_ok());
    }

    #[test]
    fn codes_reject_weird_values() {
        assert_eq!(PasswordResetCode::mint().as_str().len(), 11);
        assert_eq!(PlcToken::mint().as_str().len(), 11);
        assert_eq!(TwoFactorCode::from_challenge("042042").as_str(), "042042");
        assert!(PasswordResetCode::new("042042").is_err());
        assert!(TwoFactorCode::new("not-a-code").is_err());
        assert!(DeletionCode::new("ABCDE-FGHIJ").is_err());
        assert!(DeletionCode::new("0f0e8d646d914c338f2a9db09b86a6e0").is_err());
        assert!(VerificationCode::new("ABCDEFGHIJKLMNOP").is_err());
        assert!(RecoveryToken::new("short").is_err());
        assert!(!is_human_token_code("abcde-fghij"));
        assert!(!is_human_token_code("ABCDEFGH-I"));
    }

    #[test]
    fn no_cross_code_type_contamination() {
        let human_code = "ABCDE-FGHIJ";
        assert!(PasswordResetCode::new(human_code).is_ok());
        assert!(VerificationCode::new(human_code).is_err());
        assert!(DeletionCode::new(human_code).is_err());
    }
}

#[cfg(test)]
mod template_body_tests {
    use super::*;

    fn test_handle() -> Handle {
        "nel.nel.pet".parse().unwrap()
    }

    fn code_line(body: &str) -> String {
        body.lines()
            .skip_while(|line| !line.contains("verification code"))
            .nth(1)
            .map(|line| line.trim().to_string())
            .expect("that a code does show up, after verif code heading")
    }

    #[test]
    fn email_update_confirmation_substitutes_verify_page_and_link() {
        let strings = get_strings(Locale::En);
        let body = strings
            .email_update_confirmation_body(
                Locale::En,
                &EmailUpdateConfirmationBody {
                    handle: &test_handle(),
                    code: "abc",
                    verify_page: "https://nel.pet/app/verify",
                    verify_link: "https://nel.pet/app/verify?token=abc&identifier=nel%40jola.dev",
                    valid_for: "10 minutes",
                },
            )
            .unwrap();
        assert_eq!(code_line(&body), "abc");
        assert!(
            body.contains("https://nel.pet/app/verify?token=abc&identifier=nel%40jola.dev"),
            "{body}"
        );
        assert!(!body.contains('{'), "{body}");
    }

    #[test]
    fn verify_page_and_link_are_subbed_correctly_in_migration_verification() {
        let strings = get_strings(Locale::En);
        let body = strings
            .migration_verification_body(
                Locale::En,
                &MigrationVerificationBody {
                    code: "abc",
                    hostname: "nel.pet",
                    verify_page: "https://nel.pet/app/verify",
                    verify_link: "https://nel.pet/app/verify?token=abc&identifier=nel",
                    valid_for: "48 hours",
                },
            )
            .unwrap();
        assert_eq!(code_line(&body), "abc");
        assert!(body.contains("https://nel.pet/app/verify"), "{body}");
        assert!(
            body.contains("https://nel.pet/app/verify?token=abc&identifier=nel"),
            "{body}"
        );
        assert!(!body.contains('{'), "{body}");
    }

    #[test]
    fn verify_page_and_link_subbed_correctly_in_signup_verif() {
        let strings = get_strings(Locale::En);
        let body = strings
            .signup_verification_body(
                Locale::En,
                &SignupVerificationBody {
                    code: "abc",
                    hostname: "nel.pet",
                    verify_page: "https://nel.pet/app/verify",
                    verify_link: "https://nel.pet/app/verify?token=abc&identifier=nel",
                    valid_for: "30 minutes",
                },
            )
            .unwrap();
        assert_eq!(code_line(&body), "abc");
        assert!(body.contains("https://nel.pet/app/verify"), "{body}");
        assert!(
            body.contains("https://nel.pet/app/verify?token=abc&identifier=nel"),
            "{body}"
        );
        assert!(!body.contains('{'), "{body}");
    }

    #[test]
    fn channel_verif_too() {
        let strings = get_strings(Locale::En);
        let body = strings
            .channel_verification_body(
                Locale::En,
                &ChannelVerificationBody {
                    code: "abc",
                    verify_link: "https://nel.pet/app/verify?token=abc&identifier=nel",
                },
            )
            .unwrap();
        assert_eq!(code_line(&body), "abc");
        assert!(
            body.contains("https://nel.pet/app/verify?token=abc&identifier=nel"),
            "{body}"
        );
        assert!(!body.contains('{'), "{body}");
    }
}
