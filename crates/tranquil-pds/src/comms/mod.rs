mod notice;
mod service;

pub use notice::{
    AccountNotice, DeletionCode, InvalidCode, PasswordResetCode, PlcToken, RecoveryToken, Secrecy,
    ShortToken, TwoFactorCode, VerificationCode, VerificationNotice, VerificationTarget,
    notify_account, notify_verification, recipient_for,
};
pub use service::repo::Notice;
pub use service::{CommsService, NotificationError, repo as comms_repo};
pub use tranquil_comms::signal::{DeviceName, SignalSlot, SignalStoreProvider};
pub use tranquil_comms::{
    CommsChannel, CommsMessageType, CommsSender, CommsStatus, DEFAULT_LOCALE, DiscordSender,
    EmailSender, NotificationStrings, QueuedComms, SendError, SignalSender, TelegramSender,
    VALID_LOCALES, init_templates, is_valid_phone_number, validate_locale, validate_templates,
};
