use lettre::Message;
use lettre::message::Mailbox;
use lettre::message::header::{ContentType, MIME_VERSION_1_0};
use lettre::message::header::{Header, HeaderName, HeaderValue};
use lettre::message::{MultiPart, SinglePart};
use uuid::Uuid;

use super::types::EmailDomain;
use crate::sender::SendError;
use crate::{CommsMessageType, QueuedComms};

pub(super) fn build(
    from: &Mailbox,
    qc: &QueuedComms,
    to: &tranquil_types::EmailAddress,
    apply_atmos_categories: bool,
) -> Result<Message, SendError> {
    let to: Mailbox = to
        .as_str()
        .parse()
        .map_err(|e: lettre::address::AddressError| SendError::InvalidRecipient(e.to_string()))?;
    let subject = qc.subject.as_deref().unwrap_or("Notification");
    let message_id = format!("<{}@{}>", Uuid::new_v4(), from.email.domain());
    let builder = Message::builder()
        .from(from.clone())
        .to(to)
        .subject(subject)
        .message_id(Some(message_id))
        .header(MIME_VERSION_1_0);

    let category = apply_atmos_categories
        .then(|| atmos_category(qc.comms_type))
        .flatten();

    let builder = match category {
        Some(category) => builder.header(category),
        None => builder,
    };

    match qc.html_body.as_deref() {
        Some(html) => builder
            .multipart(
                MultiPart::alternative()
                    .singlepart(SinglePart::plain(qc.body.clone()))
                    .singlepart(SinglePart::html(html.to_string())),
            )
            .map_err(|e| SendError::MessageBuild(e.to_string())),
        None => builder
            .header(ContentType::TEXT_PLAIN)
            .body(qc.body.clone())
            .map_err(|e| SendError::MessageBuild(e.to_string())),
    }
}

pub(super) fn recipient_domain(message: &Message) -> Result<EmailDomain, SendError> {
    let envelope = message.envelope();
    let first = envelope
        .to()
        .first()
        .ok_or_else(|| SendError::MessageBuild("envelope has no recipients".to_string()))?;
    EmailDomain::parse(first.domain())
        .map_err(|e| SendError::InvalidRecipient(format!("invalid recipient domain: {e}")))
}

// for use with comail.at
#[derive(Debug, Clone, PartialEq, Eq, Copy)]
enum AtmosCategory {
    PasswordReset,
    MfaOtp,
    Verification,
}
impl AtmosCategory {
    fn as_str(self) -> &'static str {
        match self {
            Self::PasswordReset => "password-reset",
            Self::MfaOtp => "mfa-otp",
            Self::Verification => "verification",
        }
    }
}
impl Header for AtmosCategory {
    fn name() -> HeaderName {
        HeaderName::new_from_ascii_str("X-Atmos-Category")
    }
    fn parse(_s: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        //since we're never receiving email, we don't care about parsing
        Err("X-Atmos-Category is write-only".into())
    }
    fn display(&self) -> HeaderValue {
        HeaderValue::new(Self::name(), self.as_str().to_string())
    }
}

fn atmos_category(comms_type: CommsMessageType) -> Option<AtmosCategory> {
    use CommsMessageType::*;
    match comms_type {
        EmailVerification
        | ChannelVerification
        | ChannelVerified
        | MigrationVerification
        | LegacyLoginAlert
        | EmailUpdate
        | PlcOperation
        | AccountDeletion
        | Welcome => Some(AtmosCategory::Verification),
        PasswordReset | PasskeyRecovery => Some(AtmosCategory::PasswordReset),
        TwoFactorCode => Some(AtmosCategory::MfaOtp),
        AdminEmail => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CommsChannel, CommsStatus};
    use chrono::Utc;
    use uuid::Uuid;

    fn from_mailbox() -> Mailbox {
        "Test Sender <noreply@nel.pet>".parse().unwrap()
    }

    fn to(recipient: &str) -> tranquil_types::EmailAddress {
        tranquil_types::EmailAddress::new(recipient).unwrap()
    }

    fn fixture(
        recipient: &str,
        subject: Option<&str>,
        body: &str,
        html_body: Option<&str>,
    ) -> QueuedComms {
        QueuedComms {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            channel: CommsChannel::Email,
            comms_type: CommsMessageType::Welcome,
            status: CommsStatus::Pending,
            recipient: recipient.to_string(),
            subject: subject.map(String::from),
            body: body.to_string(),
            html_body: html_body.map(String::from),
            attempts: 0,
            max_attempts: 3,
            last_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scheduled_for: Utc::now(),
            processed_at: None,
        }
    }

    #[test]
    fn build_basic_message() {
        let msg = build(
            &from_mailbox(),
            &fixture("user@nel.pet", Some("Welcome"), "Hello world.", None),
            &to("user@nel.pet"),
            false,
        )
        .unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        let lower = raw.to_lowercase();
        assert!(raw.contains("From: \"Test Sender\" <noreply@nel.pet>"));
        assert!(raw.contains("To: user@nel.pet"));
        assert!(raw.contains("Subject: Welcome"));
        assert!(raw.contains("MIME-Version: 1.0"));
        assert!(lower.contains("content-type: text/plain"));
        assert!(raw.contains("Hello world."));
    }

    #[test]
    fn build_multipart_when_html_present() {
        let msg = build(
            &from_mailbox(),
            &fixture(
                "user@nel.pet",
                Some("Welcome"),
                "Hello plain.",
                Some("<p>Hello <b>html</b>.</p>"),
            ),
            &to("user@jola.dev"),
            false,
        )
        .unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        let lower = raw.to_lowercase();
        assert!(lower.contains("multipart/alternative"), "{raw}");
        assert!(lower.contains("text/plain"), "{raw}");
        assert!(lower.contains("text/html"), "{raw}");
        assert!(raw.contains("Hello plain."));
        assert!(raw.contains("<p>Hello <b>html</b>.</p>"));
    }

    fn top_level_content_types(raw: &str) -> Vec<String> {
        let (headers, _) = raw
            .split_once("\r\n\r\n")
            .expect("message has a header block");
        headers
            .lines()
            .filter(|line| line.to_lowercase().starts_with("content-type:"))
            .map(str::to_lowercase)
            .collect()
    }

    #[test]
    fn multipart_message_has_one_content_type() {
        let msg = build(
            &from_mailbox(),
            &fixture(
                "user@nel.pet",
                Some("Welcome"),
                "Hello plain.",
                Some("<p>Hello <b>html</b>.</p>"),
            ),
            &to("user@jola.dev"),
            false,
        )
        .unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        let content_types = top_level_content_types(&raw);
        assert_eq!(content_types.len(), 1, "{raw}");
        assert!(content_types[0].contains("multipart/alternative"), "{raw}");
    }

    #[test]
    fn plain_message_has_one_content_type() {
        let msg = build(
            &from_mailbox(),
            &fixture("user@nel.pet", Some("Welcome"), "Hello world.", None),
            &to("user@nel.pet"),
            false,
        )
        .unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        let content_types = top_level_content_types(&raw);
        assert_eq!(content_types.len(), 1, "{raw}");
        assert!(content_types[0].contains("text/plain"), "{raw}");
    }

    #[test]
    fn utf8_subject_is_encoded() {
        let msg = build(
            &from_mailbox(),
            &fixture("user@nel.pet", Some("héllo wörld"), "Body", None),
            &to("user@jola.dev"),
            false,
        )
        .unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        assert!(raw.contains("=?utf-8?"));
        assert!(!raw.contains("héllo"));
    }

    #[test]
    fn header_injection_rejected() {
        let result = tranquil_types::EmailAddress::new("x@jola.dev\r\nBcc: evil@x");
        assert!(result.is_err());
    }

    #[test]
    fn subject_crlf_does_not_inject_headers() {
        let msg = build(
            &from_mailbox(),
            &fixture(
                "user@nel.pet",
                Some("hi\r\nBcc: evil@nel.pet"),
                "body",
                None,
            ),
            &to("user@jola.dev"),
            false,
        )
        .expect("subject CRLF should be encoded, not rejected");
        let raw = String::from_utf8(msg.formatted()).unwrap();
        assert!(
            !raw.contains("Bcc:"),
            "CRLF in subject mustn't produce a Bcc header: {raw}"
        );
        assert!(
            raw.contains("Subject: ="),
            "subject with non-printable chars should be RFC 2047 encoded: {raw}"
        );
    }

    #[test]
    fn message_id_uses_from_domain() {
        let msg = build(
            &from_mailbox(),
            &fixture("user@nel.pet", Some("s"), "b", None),
            &to("user@jola.dev"),
            false,
        )
        .unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        let line = raw
            .lines()
            .find(|l| l.starts_with("Message-ID:") || l.starts_with("Message-Id:"))
            .expect("message-id header present");
        assert!(
            line.contains("@nel.pet>"),
            "message-id should use From domain: {line}"
        );
    }

    #[test]
    fn missing_subject_uses_default() {
        let msg = build(
            &from_mailbox(),
            &fixture("user@nel.pet", None, "Body", None),
            &to("user@nel.pet"),
            false,
        )
        .unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        assert!(raw.contains("Subject: Notification"));
    }

    #[test]
    fn recipient_domain_extracted() {
        let msg = build(
            &from_mailbox(),
            &fixture("user@Nel.PET", Some("s"), "b", None),
            &to("user@nel.pet"),
            false,
        )
        .unwrap();
        let d = recipient_domain(&msg).unwrap();
        assert_eq!(d.as_str(), "nel.pet");
    }

    #[test]
    fn atmos_category_header_present_when_enabled_and_mapped() {
        let qc = QueuedComms {
            comms_type: CommsMessageType::PasswordReset,
            ..fixture("user@nel.pet", Some("s"), "b", None)
        };
        let msg = build(&from_mailbox(), &qc, &to("user@jola.dev"), true).unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        assert!(raw.contains("X-Atmos-Category: password-reset"));
    }

    #[test]
    fn atmos_category_header_absent_when_disabled() {
        let qc = QueuedComms {
            comms_type: CommsMessageType::PasswordReset,
            ..fixture("user@nel.pet", Some("s"), "b", None)
        };
        let msg = build(&from_mailbox(), &qc, &to("user@nel.pet"), false).unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        assert!(!raw.contains("X-Atmos-Category"));
    }

    #[test]
    fn atmos_category_header_absent_when_unmapped() {
        let qc = QueuedComms {
            comms_type: CommsMessageType::AdminEmail,
            ..fixture("user@nel.pet", Some("s"), "b", None)
        };
        let msg = build(&from_mailbox(), &qc, &to("user@nel.pet"), true).unwrap();
        let raw = String::from_utf8(msg.formatted()).unwrap();
        assert!(!raw.contains("X-Atmos-Category"));
    }
}
