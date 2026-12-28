use std::future::Future;
use std::pin::Pin;

use axum::response::{IntoResponse, Response};
use chrono::{DateTime, NaiveDate, Utc};
use lettre::{
    message::Mailbox, transport::smtp::authentication::Credentials, AsyncSmtpTransport,
    AsyncTransport, Message, Tokio1Executor,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]

pub enum NotificationError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("not found")]
    NotFound,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("email error: {0}")]
    Email(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

impl IntoResponse for NotificationError {
    fn into_response(self) -> Response {
        crate::error::AppError::from(self).into_response()
    }
}

#[derive(Debug, Clone)]
pub struct OutboundEmail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

pub trait EmailSender: Send + Sync + 'static {
    fn send(
        &self,
        email: OutboundEmail,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotificationError>> + Send + '_>>;
}

#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from_address: String,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field(
                "password",
                &self
                    .password
                    .as_ref()
                    .map(|_| "[REDACTED]")
                    .unwrap_or("None"),
            )
            .field("from_address", &self.from_address)
            .finish()
    }
}

#[derive(Clone)]
pub struct LettreSmtpSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl LettreSmtpSender {
    pub fn new(config: &SmtpConfig) -> Result<Self, NotificationError> {
        let from: Mailbox = config
            .from_address
            .parse()
            .map_err(|e| NotificationError::InvalidInput(format!("invalid from address: {e}")))?;

        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)
            .map_err(|e| NotificationError::Email(format!("smtp relay init failed: {e}")))?
            .port(config.port);

        if let (Some(u), Some(p)) = (&config.username, &config.password) {
            builder = builder.credentials(Credentials::new(u.clone(), p.clone()));
        }

        Ok(Self {
            transport: builder.build(),
            from,
        })
    }
}

impl EmailSender for LettreSmtpSender {
    fn send(
        &self,
        email: OutboundEmail,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotificationError>> + Send + '_>> {
        let from = self.from.clone();
        let transport = self.transport.clone();
        Box::pin(async move {
            let to: Mailbox = email
                .to
                .parse()
                .map_err(|e| NotificationError::InvalidInput(format!("invalid recipient: {e}")))?;
            let msg = Message::builder()
                .from(from)
                .to(to)
                .subject(email.subject)
                .body(email.body)
                .map_err(|e| NotificationError::Email(format!("build message failed: {e}")))?;
            transport
                .send(msg)
                .await
                .map_err(|e| NotificationError::Email(format!("smtp send failed: {e}")))?;
            Ok(())
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NotificationRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub notification_type: String,
    pub title: String,
    pub body: String,
    pub reference_type: Option<String>,
    pub reference_id: Option<Uuid>,
    pub channel: String,
    pub email_status: String,
    pub is_read: bool,
    pub read_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NotificationPreferences {
    pub daily_reminder_enabled: bool,
    pub draft_reminder_enabled: bool,
    pub comment_mention_enabled: bool,
    pub email_enabled: bool,
    pub work_start_hour: i16,
    pub work_end_hour: i16,
    pub timezone: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListNotificationsQuery {
    #[serde(default)]
    pub unread_only: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReminderRunReport {
    pub target_date: NaiveDate,
    pub queued_count: usize,
    pub skipped_already_submitted: usize,
    pub skipped_excused_day: usize,
    pub skipped_outside_work_hours: usize,
    pub skipped_user_preference: usize,
    pub skipped_duplicate: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmailDispatchReport {
    pub sent_count: usize,
    pub failed_count: usize,
}
