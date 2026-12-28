use std::{fmt, future::Future, path::Path, pin::Pin, sync::Arc, time::Duration};

use daylog_integrations::{
    ai_provider::{
        AiCompletionRequest, AiCompletionResponse, AiProvider, AiProviderConfig, AiProviderError,
        AiVendor, HttpAiProvider,
    },
    google_oidc::{
        GoogleOidcClient, GoogleOidcConfig, DEFAULT_GOOGLE_AUTH_ENDPOINT,
        DEFAULT_GOOGLE_TOKEN_ENDPOINT, DEFAULT_GOOGLE_USERINFO_ENDPOINT,
    },
    nusawork::{HttpNusaworkClient, NusaworkConfig},
};
use object_store::{memory::InMemory, ObjectStore};
use sqlx::PgPool;
use thiserror::Error;

use crate::{
    mcp_server::McpState,
    notifications::{EmailSender, LettreSmtpSender, SmtpConfig},
    pull_and_push::PullAndPushState,
    sales_context::CrmClientConfig,
    voice::{SttError, SttProvider, SttResult},
};

/// Deployment runtime mode controlled by `DAYLOG_ENV`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnvironmentMode {
    #[default]
    Development,
    Production,
}

/// Structured log output format controlled by `LOG_FORMAT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
}

/// Fail-fast configuration validation error returned by `ServerConfig::from_env()`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingEnv(&'static str),
    #[error("invalid value for environment variable {key}: {reason}")]
    InvalidEnv { key: &'static str, reason: String },
}

/// Optional Google OIDC environment configuration.
#[derive(Clone)]
pub struct GoogleOidcEnvConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub allowed_domains: Vec<String>,
    pub allow_personal_gmail: bool,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
}

impl GoogleOidcEnvConfig {
    pub fn to_oidc_config(&self) -> GoogleOidcConfig {
        GoogleOidcConfig {
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            redirect_uri: self.redirect_uri.clone(),
            token_endpoint: self.token_endpoint.clone(),
            userinfo_endpoint: self.userinfo_endpoint.clone(),
            allowed_domains: self.allowed_domains.clone(),
            allow_personal_gmail: self.allow_personal_gmail,
        }
    }
}

impl fmt::Debug for GoogleOidcEnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOidcEnvConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("allowed_domains", &self.allowed_domains)
            .field("allow_personal_gmail", &self.allow_personal_gmail)
            .field("auth_endpoint", &self.auth_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .field("userinfo_endpoint", &self.userinfo_endpoint)
            .finish()
    }
}

/// Optional Nusawork HRIS integration configuration (OAuth2 `client_credentials` only).
#[derive(Clone)]
pub struct NusaworkEnvConfig {
    pub base_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub timeout_secs: u64,
    pub sync_interval_secs: u64,
}

impl NusaworkEnvConfig {
    pub fn to_nusawork_config(&self) -> NusaworkConfig {
        NusaworkConfig {
            base_url: self.base_url.clone(),
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            timeout: Duration::from_secs(self.timeout_secs),
        }
    }

    pub fn sync_interval(&self) -> Duration {
        Duration::from_secs(self.sync_interval_secs)
    }
}

impl fmt::Debug for NusaworkEnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NusaworkEnvConfig")
            .field("base_url", &self.base_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("timeout_secs", &self.timeout_secs)
            .field("sync_interval_secs", &self.sync_interval_secs)
            .finish()
    }
}

/// Object storage configuration (`local` filesystem or `s3`-compatible bucket).
#[derive(Clone)]
pub enum ObjectStoreEnvConfig {
    Local {
        root: String,
    },
    S3 {
        bucket: String,
        endpoint: Option<String>,
        region: String,
        access_key_id: String,
        secret_access_key: String,
    },
}

impl Default for ObjectStoreEnvConfig {
    fn default() -> Self {
        Self::Local {
            root: "./data/uploads".to_string(),
        }
    }
}

impl fmt::Debug for ObjectStoreEnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local { root } => f.debug_struct("Local").field("root", root).finish(),
            Self::S3 {
                bucket,
                endpoint,
                region,
                ..
            } => f
                .debug_struct("S3")
                .field("bucket", bucket)
                .field("endpoint", endpoint)
                .field("region", region)
                .field("access_key_id", &"[REDACTED]")
                .field("secret_access_key", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Optional SMTP mailer configuration for `lettre`.
#[derive(Clone)]
pub struct SmtpEnvConfig {
    pub host: String,
    pub port: u16,
    pub from: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl SmtpEnvConfig {
    pub fn to_smtp_config(&self) -> SmtpConfig {
        SmtpConfig {
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            password: self.password.clone(),
            from_address: self.from.clone(),
        }
    }
}

impl fmt::Debug for SmtpEnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpEnvConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("from", &self.from)
            .field("username", &self.username)
            .field(
                "password",
                &self
                    .password
                    .as_ref()
                    .map(|_| "[REDACTED]")
                    .unwrap_or("None"),
            )
            .finish()
    }
}

/// Server runtime configuration loaded from environment variables (`.env`).
#[derive(Clone)]
pub struct ServerConfig {
    pub env: EnvironmentMode,
    pub log_format: LogFormat,
    pub host: String,
    pub port: u16,
    pub database_url: String,
    pub db_max_connections: u32,
    pub session_secret: Option<String>,
    pub default_timezone: String,
    pub cors_allowed_origins: Vec<String>,
    pub metrics_bearer_token: Option<String>,
    pub google_oidc: Option<GoogleOidcEnvConfig>,
    pub nusawork: Option<NusaworkEnvConfig>,
    pub object_store: ObjectStoreEnvConfig,
    pub smtp: Option<SmtpEnvConfig>,
    pub ai_provider: Option<AiProviderConfig>,
    pub crm_config: Option<CrmClientConfig>,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("env", &self.env)
            .field("log_format", &self.log_format)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database_url", &"[REDACTED]")
            .field("db_max_connections", &self.db_max_connections)
            .field(
                "session_secret",
                &self
                    .session_secret
                    .as_ref()
                    .map(|_| "[REDACTED]")
                    .unwrap_or("None"),
            )
            .field("default_timezone", &self.default_timezone)
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field(
                "metrics_bearer_token",
                &self
                    .metrics_bearer_token
                    .as_ref()
                    .map(|_| "[REDACTED]")
                    .unwrap_or("None"),
            )
            .field("google_oidc", &self.google_oidc)
            .field("nusawork", &self.nusawork)
            .field("object_store", &self.object_store)
            .field("smtp", &self.smtp)
            .field("ai_provider", &self.ai_provider)
            .field(
                "crm_config",
                &self.crm_config.as_ref().map(|_| "[CONFIGURED]"),
            )
            .finish()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            env: EnvironmentMode::Development,
            log_format: LogFormat::Pretty,
            host: "127.0.0.1".to_string(),
            port: 8080,
            database_url: "postgres://daylog:daylog@localhost:5432/daylog".to_string(),
            db_max_connections: 10,
            session_secret: None,
            default_timezone: "Asia/Jakarta".to_string(),
            cors_allowed_origins: Vec::new(),
            metrics_bearer_token: None,
            google_oidc: None,
            nusawork: None,
            object_store: ObjectStoreEnvConfig::default(),
            smtp: None,
            ai_provider: None,
            crm_config: None,
        }
    }
}

const DEV_FALLBACK_SESSION_SECRET: &str = "daylog-local-development-session-secret-not-for-prod";

fn is_default_session_secret(secret: &str) -> bool {
    let lower = secret.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "change-me-in-production" | "changeme" | "change-me" | "default" | "secret"
    ) || lower.contains("change-me-in-production")
}

fn validate_production_session_secret(secret: Option<&str>) -> Result<&str, ConfigError> {
    match secret {
        None => Err(ConfigError::MissingEnv("SESSION_SECRET")),
        Some(secret) if is_default_session_secret(secret) => Err(ConfigError::InvalidEnv {
            key: "SESSION_SECRET",
            reason: "must not use default placeholder value in production".to_string(),
        }),
        Some(secret) if secret.len() < 32 => Err(ConfigError::InvalidEnv {
            key: "SESSION_SECRET",
            reason: "must be at least 32 characters in production".to_string(),
        }),
        Some(secret) => Ok(secret),
    }
}

fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &'static str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl ServerConfig {
    /// Loads and fail-fast validates server configuration from process environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Loads and fail-fast validates server configuration from an injectable lookup closure.
    pub fn from_lookup<F>(get: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let env = match non_empty(&get, "DAYLOG_ENV")
            .unwrap_or_else(|| "development".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "prod" | "production" => EnvironmentMode::Production,
            "dev" | "development" | "test" => EnvironmentMode::Development,
            other => {
                return Err(ConfigError::InvalidEnv {
                    key: "DAYLOG_ENV",
                    reason: format!("expected development|production, got '{other}'"),
                });
            }
        };

        let log_format = match non_empty(&get, "LOG_FORMAT").map(|s| s.to_ascii_lowercase()) {
            Some(ref s) if s == "json" => LogFormat::Json,
            Some(ref s) if s == "pretty" => LogFormat::Pretty,
            Some(other) => {
                return Err(ConfigError::InvalidEnv {
                    key: "LOG_FORMAT",
                    reason: format!("expected json|pretty, got '{other}'"),
                });
            }
            None => match env {
                EnvironmentMode::Production => LogFormat::Json,
                EnvironmentMode::Development => LogFormat::Pretty,
            },
        };

        if non_empty(&get, "DAYLOG_BIND_ADDR").is_some() {
            return Err(ConfigError::InvalidEnv {
                key: "DAYLOG_BIND_ADDR",
                reason: "deprecated; use DAYLOG_HOST and DAYLOG_PORT instead".to_string(),
            });
        }

        let host = match non_empty(&get, "DAYLOG_HOST") {
            Some(raw) => {
                let unbracketed = raw
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(&raw);
                let has_whitespace = raw.chars().any(char::is_whitespace);
                let invalid_colon =
                    unbracketed.contains(':') && unbracketed.parse::<std::net::IpAddr>().is_err();
                if has_whitespace || invalid_colon {
                    return Err(ConfigError::InvalidEnv {
                        key: "DAYLOG_HOST",
                        reason: format!(
                            "invalid host '{raw}'; set host without port and use DAYLOG_PORT for the port"
                        ),
                    });
                }
                raw
            }
            None => "127.0.0.1".to_string(),
        };
        let port = match non_empty(&get, "DAYLOG_PORT") {
            Some(raw) => {
                let p = raw.parse::<u16>().map_err(|_| ConfigError::InvalidEnv {
                    key: "DAYLOG_PORT",
                    reason: format!("invalid TCP port '{raw}'"),
                })?;
                if p == 0 {
                    return Err(ConfigError::InvalidEnv {
                        key: "DAYLOG_PORT",
                        reason: "must be between 1 and 65535".to_string(),
                    });
                }
                p
            }
            None => 8080,
        };

        let database_url = match non_empty(&get, "DATABASE_URL") {
            Some(url) => {
                if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
                    return Err(ConfigError::InvalidEnv {
                        key: "DATABASE_URL",
                        reason: "must start with postgres:// or postgresql://".to_string(),
                    });
                }
                url
            }
            None if env == EnvironmentMode::Production => {
                return Err(ConfigError::MissingEnv("DATABASE_URL"));
            }
            None => "postgres://daylog:daylog@localhost:5432/daylog".to_string(),
        };

        let db_max_connections = match non_empty(&get, "DATABASE_MAX_CONNECTIONS") {
            Some(raw) => {
                let n = raw.parse::<u32>().map_err(|_| ConfigError::InvalidEnv {
                    key: "DATABASE_MAX_CONNECTIONS",
                    reason: format!("expected positive integer, got '{raw}'"),
                })?;
                if !(1..=200).contains(&n) {
                    return Err(ConfigError::InvalidEnv {
                        key: "DATABASE_MAX_CONNECTIONS",
                        reason: "must be between 1 and 200".to_string(),
                    });
                }
                n
            }
            None => 10,
        };

        let session_secret = non_empty(&get, "SESSION_SECRET");
        if env == EnvironmentMode::Production {
            validate_production_session_secret(session_secret.as_deref())?;
        }

        let cors_allowed_origins = non_empty(&get, "CORS_ALLOWED_ORIGINS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let metrics_bearer_token = non_empty(&get, "METRICS_BEARER_TOKEN");

        let default_timezone =
            non_empty(&get, "DAYLOG_TIMEZONE").unwrap_or_else(|| "Asia/Jakarta".to_string());
        if default_timezone.parse::<chrono_tz::Tz>().is_err() {
            return Err(ConfigError::InvalidEnv {
                key: "DAYLOG_TIMEZONE",
                reason: format!("unknown IANA timezone '{default_timezone}'"),
            });
        }

        let g_id = non_empty(&get, "GOOGLE_CLIENT_ID");
        let g_secret = non_empty(&get, "GOOGLE_CLIENT_SECRET");
        let g_redirect = non_empty(&get, "GOOGLE_REDIRECT_URI");
        let g_allowed_domains = non_empty(&get, "GOOGLE_ALLOWED_DOMAINS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let g_allow_personal_gmail = match non_empty(&get, "GOOGLE_ALLOW_PERSONAL_GMAIL") {
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(ConfigError::InvalidEnv {
                        key: "GOOGLE_ALLOW_PERSONAL_GMAIL",
                        reason: format!("expected true|false, got '{raw}'"),
                    });
                }
            },
            None => false,
        };
        let g_auth_endpoint = non_empty(&get, "GOOGLE_AUTH_ENDPOINT")
            .unwrap_or_else(|| DEFAULT_GOOGLE_AUTH_ENDPOINT.to_string());
        let g_token_endpoint = non_empty(&get, "GOOGLE_TOKEN_ENDPOINT")
            .unwrap_or_else(|| DEFAULT_GOOGLE_TOKEN_ENDPOINT.to_string());
        let g_userinfo_endpoint = non_empty(&get, "GOOGLE_USERINFO_ENDPOINT")
            .unwrap_or_else(|| DEFAULT_GOOGLE_USERINFO_ENDPOINT.to_string());
        let google_oidc = match (g_id, g_secret, g_redirect) {
            (None, None, None) => None,
            (Some(client_id), Some(client_secret), Some(redirect_uri)) => {
                Some(GoogleOidcEnvConfig {
                    client_id,
                    client_secret,
                    redirect_uri,
                    allowed_domains: g_allowed_domains,
                    allow_personal_gmail: g_allow_personal_gmail,
                    auth_endpoint: g_auth_endpoint,
                    token_endpoint: g_token_endpoint,
                    userinfo_endpoint: g_userinfo_endpoint,
                })
            }
            (None, _, _) => return Err(ConfigError::MissingEnv("GOOGLE_CLIENT_ID")),
            (_, None, _) => return Err(ConfigError::MissingEnv("GOOGLE_CLIENT_SECRET")),
            (_, _, None) => return Err(ConfigError::MissingEnv("GOOGLE_REDIRECT_URI")),
        };

        let nw_url = non_empty(&get, "NUSAWORK_BASE_URL");
        let nw_client_id = non_empty(&get, "NUSAWORK_CLIENT_ID");
        let nw_client_secret = non_empty(&get, "NUSAWORK_CLIENT_SECRET");
        let nw_timeout_secs = match non_empty(&get, "NUSAWORK_TIMEOUT_SECS") {
            Some(raw) => {
                let secs = raw.parse::<u64>().map_err(|_| ConfigError::InvalidEnv {
                    key: "NUSAWORK_TIMEOUT_SECS",
                    reason: format!("expected positive integer, got '{raw}'"),
                })?;
                if !(1..=300).contains(&secs) {
                    return Err(ConfigError::InvalidEnv {
                        key: "NUSAWORK_TIMEOUT_SECS",
                        reason: "must be between 1 and 300".to_string(),
                    });
                }
                secs
            }
            None => 30,
        };
        let nw_sync_interval_secs = match non_empty(&get, "NUSAWORK_SYNC_INTERVAL_SECS") {
            Some(raw) => {
                let secs = raw.parse::<u64>().map_err(|_| ConfigError::InvalidEnv {
                    key: "NUSAWORK_SYNC_INTERVAL_SECS",
                    reason: format!("expected positive integer, got '{raw}'"),
                })?;
                if !(60..=86_400).contains(&secs) {
                    return Err(ConfigError::InvalidEnv {
                        key: "NUSAWORK_SYNC_INTERVAL_SECS",
                        reason: "must be between 60 and 86400".to_string(),
                    });
                }
                secs
            }
            None => 3600,
        };
        let nusawork = match (nw_url, nw_client_id, nw_client_secret) {
            (None, None, None) => None,
            (Some(base_url), Some(client_id), Some(client_secret)) => Some(NusaworkEnvConfig {
                base_url,
                client_id,
                client_secret,
                timeout_secs: nw_timeout_secs,
                sync_interval_secs: nw_sync_interval_secs,
            }),
            (None, _, _) => return Err(ConfigError::MissingEnv("NUSAWORK_BASE_URL")),
            (_, None, _) => return Err(ConfigError::MissingEnv("NUSAWORK_CLIENT_ID")),
            (_, _, None) => return Err(ConfigError::MissingEnv("NUSAWORK_CLIENT_SECRET")),
        };

        let object_store = match non_empty(&get, "OBJECT_STORE_BACKEND")
            .unwrap_or_else(|| "local".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "local" => ObjectStoreEnvConfig::Local {
                root: non_empty(&get, "OBJECT_STORE_LOCAL_DIR")
                    .unwrap_or_else(|| "./data/uploads".to_string()),
            },
            "s3" => {
                let bucket =
                    non_empty(&get, "S3_BUCKET").ok_or(ConfigError::MissingEnv("S3_BUCKET"))?;
                let access_key_id = non_empty(&get, "S3_ACCESS_KEY_ID")
                    .ok_or(ConfigError::MissingEnv("S3_ACCESS_KEY_ID"))?;
                let secret_access_key = non_empty(&get, "S3_SECRET_ACCESS_KEY")
                    .ok_or(ConfigError::MissingEnv("S3_SECRET_ACCESS_KEY"))?;
                let region =
                    non_empty(&get, "S3_REGION").unwrap_or_else(|| "us-east-1".to_string());
                let endpoint = non_empty(&get, "S3_ENDPOINT");
                ObjectStoreEnvConfig::S3 {
                    bucket,
                    endpoint,
                    region,
                    access_key_id,
                    secret_access_key,
                }
            }
            other => {
                return Err(ConfigError::InvalidEnv {
                    key: "OBJECT_STORE_BACKEND",
                    reason: format!("expected local|s3, got '{other}'"),
                });
            }
        };

        let smtp = match non_empty(&get, "SMTP_HOST") {
            None => None,
            Some(host) => {
                let port = match non_empty(&get, "SMTP_PORT") {
                    Some(raw) => raw.parse::<u16>().map_err(|_| ConfigError::InvalidEnv {
                        key: "SMTP_PORT",
                        reason: format!("invalid TCP port '{raw}'"),
                    })?,
                    None => 587,
                };
                let from =
                    non_empty(&get, "SMTP_FROM").ok_or(ConfigError::MissingEnv("SMTP_FROM"))?;
                Some(SmtpEnvConfig {
                    host,
                    port,
                    from,
                    username: non_empty(&get, "SMTP_USERNAME"),
                    password: non_empty(&get, "SMTP_PASSWORD"),
                })
            }
        };

        let ai_base_url = non_empty(&get, "AI_PROVIDER_BASE_URL");
        let ai_api_key = non_empty(&get, "AI_PROVIDER_API_KEY");
        let ai_model = non_empty(&get, "AI_MODEL_NAME");
        let ai_vendor = match non_empty(&get, "AI_PROVIDER_VENDOR") {
            Some(raw) => raw
                .parse::<AiVendor>()
                .map_err(|reason| ConfigError::InvalidEnv {
                    key: "AI_PROVIDER_VENDOR",
                    reason,
                })?,
            None => AiVendor::OpenAi,
        };
        let ai_timeout_secs = match non_empty(&get, "AI_PROVIDER_TIMEOUT_SECS") {
            Some(raw) => {
                let secs = raw.parse::<u64>().map_err(|_| ConfigError::InvalidEnv {
                    key: "AI_PROVIDER_TIMEOUT_SECS",
                    reason: format!("expected positive integer, got '{raw}'"),
                })?;
                if !(1..=300).contains(&secs) {
                    return Err(ConfigError::InvalidEnv {
                        key: "AI_PROVIDER_TIMEOUT_SECS",
                        reason: "must be between 1 and 300".to_string(),
                    });
                }
                secs
            }
            None => 30,
        };
        let ai_provider = match (ai_base_url, ai_api_key, ai_model) {
            (Some(base_url), Some(api_key), Some(model)) => Some(AiProviderConfig {
                vendor: ai_vendor,
                base_url,
                api_key: Some(api_key),
                model,
                timeout_secs: ai_timeout_secs,
            }),
            _ => None,
        };

        Ok(Self {
            env,
            log_format,
            host,
            port,
            database_url,
            db_max_connections,
            session_secret,
            default_timezone,
            cors_allowed_origins,
            metrics_bearer_token,
            google_oidc,
            nusawork,
            object_store,
            smtp,
            ai_provider,
            crm_config: None,
        })
    }

    pub fn bind_addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Builds an `HttpAiProvider` when AI provider credentials are fully configured,
    /// falling back to `UnconfiguredAiProvider` (which yields 503) otherwise.
    pub fn build_ai_provider(&self) -> Arc<dyn AiProvider> {
        match &self.ai_provider {
            Some(ai_cfg) => match HttpAiProvider::new(ai_cfg.clone()) {
                Ok(provider) => Arc::new(provider),
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        vendor = ai_cfg.vendor.as_str(),
                        model = %ai_cfg.model,
                        "failed to initialize HttpAiProvider; falling back to UnconfiguredAiProvider"
                    );
                    Arc::new(UnconfiguredAiProvider)
                }
            },
            None => Arc::new(UnconfiguredAiProvider),
        }
    }

    /// Builds an `HttpNusaworkClient` when Nusawork OAuth2 credentials are configured,
    /// returning `None` (sync explicitly disabled) when unconfigured.
    pub fn build_nusawork_client(&self) -> Option<Arc<HttpNusaworkClient>> {
        let nw_cfg = self.nusawork.as_ref()?;
        match HttpNusaworkClient::new(nw_cfg.to_nusawork_config()) {
            Ok(client) => Some(Arc::new(client)),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    base_url = %nw_cfg.base_url,
                    "failed to initialize HttpNusaworkClient; disabling Nusawork sync"
                );
                None
            }
        }
    }

    /// Builds a `GoogleOidcClient` when Google OIDC credentials are configured,
    /// returning `None` (explicitly disabled) when unconfigured.
    pub fn build_google_oidc_client(&self) -> Option<Arc<GoogleOidcClient>> {
        self.google_oidc
            .as_ref()
            .map(|cfg| Arc::new(GoogleOidcClient::new(cfg.to_oidc_config())))
    }

    /// Returns whether session cookies must carry the `Secure` attribute.
    ///
    /// Enabled in every non-development environment (e.g. `production`).
    pub fn session_cookie_secure(&self) -> bool {
        self.env != EnvironmentMode::Development
    }

    /// Returns the session signing secret for `tower-sessions`.
    ///
    /// In `Development`, falls back to a deterministic local-only dev secret if unset.
    /// In `Production`, panics if `ServerConfig` was constructed bypassing `from_env()`
    /// with a missing, short, or default placeholder `SESSION_SECRET`.
    pub fn session_secret_for_signing(&self) -> &str {
        if self.env == EnvironmentMode::Production {
            validate_production_session_secret(self.session_secret.as_deref())
                .expect("production ServerConfig requires a valid non-default SESSION_SECRET")
        } else {
            self.session_secret
                .as_deref()
                .unwrap_or(DEV_FALLBACK_SESSION_SECRET)
        }
    }

    /// Builds a `LettreSmtpSender` when `SMTP_*` credentials are configured,
    /// returning `None` (email notifications explicitly disabled) when unconfigured.
    pub fn build_email_sender(&self) -> Option<Arc<dyn EmailSender>> {
        let smtp_cfg = self.smtp.as_ref()?;
        match LettreSmtpSender::new(&smtp_cfg.to_smtp_config()) {
            Ok(sender) => Some(Arc::new(sender)),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    host = %smtp_cfg.host,
                    port = smtp_cfg.port,
                    "failed to initialize LettreSmtpSender; disabling email notifications"
                );
                None
            }
        }
    }
}

/// Fallback AI provider returned when no external LLM credentials are configured.
#[derive(Debug, Default)]
pub struct UnconfiguredAiProvider;

impl AiProvider for UnconfiguredAiProvider {
    fn vendor(&self) -> AiVendor {
        AiVendor::OpenAi
    }

    fn model(&self) -> &str {
        "unconfigured"
    }

    fn complete(
        &self,
        _request: AiCompletionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<AiCompletionResponse, AiProviderError>> + Send + '_>>
    {
        Box::pin(async {
            Err(AiProviderError::Unavailable(
                "AI provider is not configured".to_string(),
            ))
        })
    }
}

/// Fallback STT provider returned when no voice transcription credentials are configured.
#[derive(Debug, Default)]
pub struct UnconfiguredSttProvider;

impl SttProvider for UnconfiguredSttProvider {
    fn transcribe<'a>(
        &'a self,
        _temp_audio_path: &'a Path,
        _mime_type: &'a str,
        _language_hint: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<SttResult, SttError>> + Send + 'a>> {
        Box::pin(async {
            Err(SttError::ProviderUnavailable(
                "STT provider is not configured".to_string(),
            ))
        })
    }
}

/// Unified application state shared across all server routers and services.
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub ai_provider: Arc<dyn AiProvider>,
    pub stt_provider: Arc<dyn SttProvider>,
    pub object_store: Arc<dyn ObjectStore>,
    pub nusawork_client: Option<Arc<HttpNusaworkClient>>,
    pub google_oidc: Option<Arc<GoogleOidcClient>>,
    pub email_sender: Option<Arc<dyn EmailSender>>,
    pub config: ServerConfig,
    pub mcp_state: McpState,
    pub pull_and_push_state: PullAndPushState,
}

impl AppState {
    pub fn new(
        pool: PgPool,
        ai_provider: Arc<dyn AiProvider>,
        stt_provider: Arc<dyn SttProvider>,
        object_store: Arc<dyn ObjectStore>,
        config: ServerConfig,
    ) -> Self {
        let nusawork_client = config.build_nusawork_client();
        let google_oidc = config.build_google_oidc_client();
        let email_sender = config.build_email_sender();
        Self {
            pool,
            ai_provider,
            stt_provider,
            object_store,
            nusawork_client,
            google_oidc,
            email_sender,
            config,
            mcp_state: McpState::default(),
            pull_and_push_state: PullAndPushState::default(),
        }
    }

    /// Creates a default `AppState` wired to a `PgPool` with safe unconfigured external providers.
    pub fn from_pool(pool: PgPool) -> Self {
        Self::new(
            pool,
            Arc::new(UnconfiguredAiProvider),
            Arc::new(UnconfiguredSttProvider),
            Arc::new(InMemory::new()),
            ServerConfig::default(),
        )
    }

    pub fn with_config(mut self, config: ServerConfig) -> Self {
        self.nusawork_client = config.build_nusawork_client();
        self.google_oidc = config.build_google_oidc_client();
        self.email_sender = config.build_email_sender();
        self.config = config;
        self
    }

    pub fn with_email_sender(mut self, email_sender: Option<Arc<dyn EmailSender>>) -> Self {
        self.email_sender = email_sender;
        self
    }

    pub fn with_nusawork_client(
        mut self,
        nusawork_client: Option<Arc<HttpNusaworkClient>>,
    ) -> Self {
        self.nusawork_client = nusawork_client;
        self
    }

    pub fn with_google_oidc(mut self, google_oidc: Option<Arc<GoogleOidcClient>>) -> Self {
        self.google_oidc = google_oidc;
        self
    }

    pub fn with_ai_provider(mut self, ai_provider: Arc<dyn AiProvider>) -> Self {
        self.ai_provider = ai_provider;
        self
    }

    pub fn with_stt_provider(mut self, stt_provider: Arc<dyn SttProvider>) -> Self {
        self.stt_provider = stt_provider;
        self
    }

    pub fn with_object_store(mut self, object_store: Arc<dyn ObjectStore>) -> Self {
        self.object_store = object_store;
        self
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn development_defaults_succeed_and_use_pretty_logs() {
        let cfg = ServerConfig::from_lookup(lookup(&[])).unwrap();
        assert_eq!(cfg.env, EnvironmentMode::Development);
        assert_eq!(cfg.log_format, LogFormat::Pretty);
        assert_eq!(cfg.db_max_connections, 10);
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 8080);
        assert_eq!(cfg.bind_addr(), "127.0.0.1:8080");
        assert_eq!(ServerConfig::default().bind_addr(), "127.0.0.1:8080");
    }

    #[test]
    fn bind_host_and_port_env_defaults_valid_empty_and_invalid_cases() {
        let empty =
            ServerConfig::from_lookup(lookup(&[("DAYLOG_HOST", "   "), ("DAYLOG_PORT", "")]))
                .unwrap();
        assert_eq!(empty.host, "127.0.0.1");
        assert_eq!(empty.port, 8080);
        assert_eq!(empty.bind_addr(), "127.0.0.1:8080");

        let explicit = ServerConfig::from_lookup(lookup(&[
            ("DAYLOG_HOST", "0.0.0.0"),
            ("DAYLOG_PORT", "9090"),
        ]))
        .unwrap();
        assert_eq!(explicit.bind_addr(), "0.0.0.0:9090");

        let ipv6 =
            ServerConfig::from_lookup(lookup(&[("DAYLOG_HOST", "::1"), ("DAYLOG_PORT", "8080")]))
                .unwrap();
        assert_eq!(ipv6.bind_addr(), "[::1]:8080");

        for bad_host in ["127.0.0.1:8080", "127.0.0.1 8080"] {
            let err = ServerConfig::from_lookup(lookup(&[("DAYLOG_HOST", bad_host)])).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::InvalidEnv {
                        key: "DAYLOG_HOST",
                        ..
                    }
                ),
                "expected InvalidEnv for DAYLOG_HOST='{bad_host}', got {err:?}"
            );
        }

        for bad_port in ["0", "70000", "abc"] {
            let err = ServerConfig::from_lookup(lookup(&[("DAYLOG_PORT", bad_port)])).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::InvalidEnv {
                        key: "DAYLOG_PORT",
                        ..
                    }
                ),
                "expected InvalidEnv for DAYLOG_PORT='{bad_port}', got {err:?}"
            );
        }

        let deprecated =
            ServerConfig::from_lookup(lookup(&[("DAYLOG_BIND_ADDR", "127.0.0.1:8080")]))
                .unwrap_err();
        assert!(matches!(
            deprecated,
            ConfigError::InvalidEnv {
                key: "DAYLOG_BIND_ADDR",
                ..
            }
        ));
    }

    #[test]
    fn production_requires_database_url_and_long_session_secret() {
        let err = ServerConfig::from_lookup(lookup(&[("DAYLOG_ENV", "production")])).unwrap_err();
        assert_eq!(err, ConfigError::MissingEnv("DATABASE_URL"));

        let err = ServerConfig::from_lookup(lookup(&[
            ("DAYLOG_ENV", "production"),
            ("DATABASE_URL", "postgres://u:p@localhost:5432/daylog"),
        ]))
        .unwrap_err();
        assert_eq!(err, ConfigError::MissingEnv("SESSION_SECRET"));

        let err = ServerConfig::from_lookup(lookup(&[
            ("DAYLOG_ENV", "production"),
            ("DATABASE_URL", "postgres://u:p@localhost:5432/daylog"),
            ("SESSION_SECRET", "too-short"),
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidEnv {
                key: "SESSION_SECRET",
                ..
            }
        ));

        let ok = ServerConfig::from_lookup(lookup(&[
            ("DAYLOG_ENV", "production"),
            ("DATABASE_URL", "postgres://u:p@localhost:5432/daylog"),
            (
                "SESSION_SECRET",
                "this-is-a-secure-production-secret-at-least-32-chars",
            ),
        ]))
        .unwrap();
        assert_eq!(ok.log_format, LogFormat::Json);
    }

    #[test]
    fn validates_optional_integration_env_groups_fail_fast() {
        let err =
            ServerConfig::from_lookup(lookup(&[("DATABASE_MAX_CONNECTIONS", "0")])).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidEnv {
                key: "DATABASE_MAX_CONNECTIONS",
                ..
            }
        ));

        let err = ServerConfig::from_lookup(lookup(&[("GOOGLE_CLIENT_ID", "cid")])).unwrap_err();
        assert_eq!(err, ConfigError::MissingEnv("GOOGLE_CLIENT_SECRET"));

        let err = ServerConfig::from_lookup(lookup(&[("NUSAWORK_BASE_URL", "https://nw.test")]))
            .unwrap_err();
        assert_eq!(err, ConfigError::MissingEnv("NUSAWORK_CLIENT_ID"));

        let err = ServerConfig::from_lookup(lookup(&[("OBJECT_STORE_BACKEND", "s3")])).unwrap_err();
        assert_eq!(err, ConfigError::MissingEnv("S3_BUCKET"));

        let err =
            ServerConfig::from_lookup(lookup(&[("SMTP_HOST", "smtp.example.com")])).unwrap_err();
        assert_eq!(err, ConfigError::MissingEnv("SMTP_FROM"));
    }

    #[test]
    fn debug_output_redacts_all_secrets() {
        let cfg = ServerConfig::from_lookup(lookup(&[
            ("DAYLOG_ENV", "production"),
            (
                "DATABASE_URL",
                "postgres://admin:super_db_pass@db:5432/daylog",
            ),
            (
                "SESSION_SECRET",
                "super_session_secret_value_more_than_32_bytes",
            ),
            ("GOOGLE_CLIENT_ID", "google-id"),
            ("GOOGLE_CLIENT_SECRET", "super_google_secret"),
            ("GOOGLE_REDIRECT_URI", "https://app.test/callback"),
            ("NUSAWORK_BASE_URL", "https://nw.test"),
            ("NUSAWORK_CLIENT_ID", "nw-client-id"),
            ("NUSAWORK_CLIENT_SECRET", "super_nusawork_token"),
            ("OBJECT_STORE_BACKEND", "s3"),
            ("S3_BUCKET", "daylog-bucket"),
            ("S3_ACCESS_KEY_ID", "super_s3_key"),
            ("S3_SECRET_ACCESS_KEY", "super_s3_secret"),
            ("SMTP_HOST", "smtp.test"),
            ("SMTP_FROM", "noreply@test"),
            ("SMTP_PASSWORD", "super_smtp_pass"),
        ]))
        .unwrap();

        let dbg = format!("{cfg:?}");
        for secret in [
            "super_db_pass",
            "super_session_secret_value_more_than_32_bytes",
            "super_google_secret",
            "super_nusawork_token",
            "super_s3_key",
            "super_s3_secret",
            "super_smtp_pass",
        ] {
            assert!(
                !dbg.contains(secret),
                "Debug output leaked secret: {secret}"
            );
        }
        assert!(dbg.contains("[REDACTED]"));
    }
    #[test]
    fn ai_provider_env_parses_complete_empty_and_partial_cases() {
        let empty = ServerConfig::from_lookup(lookup(&[])).unwrap();
        assert!(empty.ai_provider.is_none());
        assert_eq!(empty.build_ai_provider().model(), "unconfigured");

        for partial in [
            &[("AI_PROVIDER_BASE_URL", "https://api.openai.com")][..],
            &[
                ("AI_PROVIDER_BASE_URL", "https://api.openai.com"),
                ("AI_PROVIDER_API_KEY", "sk-secret"),
            ][..],
            &[
                ("AI_PROVIDER_BASE_URL", "https://api.openai.com"),
                ("AI_MODEL_NAME", "gpt-4o-mini"),
            ][..],
            &[
                ("AI_PROVIDER_API_KEY", "sk-secret"),
                ("AI_MODEL_NAME", "gpt-4o-mini"),
            ][..],
        ] {
            let cfg = ServerConfig::from_lookup(lookup(partial)).unwrap();
            assert!(
                cfg.ai_provider.is_none(),
                "partial AI env must fall back to None"
            );
            assert_eq!(cfg.build_ai_provider().model(), "unconfigured");
        }

        let complete = ServerConfig::from_lookup(lookup(&[
            ("AI_PROVIDER_BASE_URL", "https://api.openai.com"),
            ("AI_PROVIDER_API_KEY", "sk-secret-key"),
            ("AI_MODEL_NAME", "gpt-4o-mini"),
            ("AI_PROVIDER_VENDOR", "gemini"),
            ("AI_PROVIDER_TIMEOUT_SECS", "45"),
        ]))
        .unwrap();
        let ai = complete
            .ai_provider
            .as_ref()
            .expect("complete AI env must populate ai_provider");
        assert_eq!(ai.vendor, AiVendor::Gemini);
        assert_eq!(ai.base_url, "https://api.openai.com");
        assert_eq!(ai.api_key.as_deref(), Some("sk-secret-key"));
        assert_eq!(ai.model, "gpt-4o-mini");
        assert_eq!(ai.timeout_secs, 45);
        assert_eq!(complete.build_ai_provider().model(), "gpt-4o-mini");

        let bad_vendor =
            ServerConfig::from_lookup(lookup(&[("AI_PROVIDER_VENDOR", "unknown-llm")]))
                .unwrap_err();
        assert!(matches!(
            bad_vendor,
            ConfigError::InvalidEnv {
                key: "AI_PROVIDER_VENDOR",
                ..
            }
        ));
    }

    #[test]
    fn debug_output_redacts_ai_provider_api_key() {
        let cfg = ServerConfig::from_lookup(lookup(&[
            ("AI_PROVIDER_BASE_URL", "https://api.openai.com"),
            ("AI_PROVIDER_API_KEY", "sk-super-secret-ai-key-999"),
            ("AI_MODEL_NAME", "gpt-4o-mini"),
        ]))
        .unwrap();

        let cfg_dbg = format!("{cfg:?}");
        let ai_dbg = format!("{:?}", cfg.ai_provider.as_ref().unwrap());
        assert!(!cfg_dbg.contains("sk-super-secret-ai-key-999"));
        assert!(!ai_dbg.contains("sk-super-secret-ai-key-999"));
        assert!(ai_dbg.contains("[REDACTED]"));
        assert!(ai_dbg.contains("gpt-4o-mini"));
    }

    #[test]
    fn nusawork_env_parses_complete_empty_partial_and_redacts_secret() {
        let empty = ServerConfig::from_lookup(lookup(&[])).unwrap();
        assert!(empty.nusawork.is_none());
        assert!(empty.build_nusawork_client().is_none());

        let missing_secret = ServerConfig::from_lookup(lookup(&[
            ("NUSAWORK_BASE_URL", "https://hris.example.com"),
            ("NUSAWORK_CLIENT_ID", "nw-client"),
        ]))
        .unwrap_err();
        assert_eq!(
            missing_secret,
            ConfigError::MissingEnv("NUSAWORK_CLIENT_SECRET")
        );

        let bad_interval =
            ServerConfig::from_lookup(lookup(&[("NUSAWORK_SYNC_INTERVAL_SECS", "10")]))
                .unwrap_err();
        assert!(matches!(
            bad_interval,
            ConfigError::InvalidEnv {
                key: "NUSAWORK_SYNC_INTERVAL_SECS",
                ..
            }
        ));

        let complete = ServerConfig::from_lookup(lookup(&[
            ("NUSAWORK_BASE_URL", "https://hris.example.com"),
            ("NUSAWORK_CLIENT_ID", "nw-client"),
            ("NUSAWORK_CLIENT_SECRET", "top-secret-nw-999"),
            ("NUSAWORK_TIMEOUT_SECS", "20"),
            ("NUSAWORK_SYNC_INTERVAL_SECS", "1800"),
        ]))
        .unwrap();
        let nw = complete.nusawork.as_ref().expect("nusawork configured");
        assert_eq!(nw.base_url, "https://hris.example.com");
        assert_eq!(nw.client_id, "nw-client");
        assert_eq!(nw.timeout_secs, 20);
        assert_eq!(nw.sync_interval_secs, 1800);

        let client = complete
            .build_nusawork_client()
            .expect("client built from env");
        for dbg in [
            format!("{complete:?}"),
            format!("{nw:?}"),
            format!("{:?}", nw.to_nusawork_config()),
            format!("{client:?}"),
        ] {
            assert!(!dbg.contains("top-secret-nw-999"));
            assert!(dbg.contains("[REDACTED]"));
        }
    }

    #[test]
    fn google_oidc_env_parses_defaults_domains_endpoints_and_redacts_secret() {
        let empty = ServerConfig::from_lookup(lookup(&[])).unwrap();
        assert!(empty.google_oidc.is_none());
        assert!(empty.build_google_oidc_client().is_none());

        let complete = ServerConfig::from_lookup(lookup(&[
            ("GOOGLE_CLIENT_ID", "daylog-google-client"),
            ("GOOGLE_CLIENT_SECRET", "top-secret-google-oidc-999"),
            (
                "GOOGLE_REDIRECT_URI",
                "https://daylog.co.id/api/v1/auth/google/callback",
            ),
            ("GOOGLE_ALLOWED_DOMAINS", "Daylog.co.id, subsidiary.co.id"),
            ("GOOGLE_ALLOW_PERSONAL_GMAIL", "false"),
            ("GOOGLE_AUTH_ENDPOINT", "https://accounts.test/auth"),
            ("GOOGLE_TOKEN_ENDPOINT", "https://oauth2.test/token"),
            ("GOOGLE_USERINFO_ENDPOINT", "https://oidc.test/userinfo"),
        ]))
        .unwrap();

        let g = complete
            .google_oidc
            .as_ref()
            .expect("google_oidc must be populated");
        assert_eq!(g.client_id, "daylog-google-client");
        assert_eq!(g.allowed_domains, vec!["daylog.co.id", "subsidiary.co.id"]);
        assert!(!g.allow_personal_gmail);
        assert_eq!(g.auth_endpoint, "https://accounts.test/auth");
        assert_eq!(g.token_endpoint, "https://oauth2.test/token");
        assert_eq!(g.userinfo_endpoint, "https://oidc.test/userinfo");

        let client = complete
            .build_google_oidc_client()
            .expect("client must be constructed");
        for dbg in [
            format!("{complete:?}"),
            format!("{g:?}"),
            format!("{:?}", g.to_oidc_config()),
            format!("{client:?}"),
        ] {
            assert!(!dbg.contains("top-secret-google-oidc-999"));
            assert!(dbg.contains("[REDACTED]"));
        }

        let bad_flag =
            ServerConfig::from_lookup(lookup(&[("GOOGLE_ALLOW_PERSONAL_GMAIL", "maybe")]))
                .unwrap_err();
        assert!(matches!(
            bad_flag,
            ConfigError::InvalidEnv {
                key: "GOOGLE_ALLOW_PERSONAL_GMAIL",
                ..
            }
        ));
    }

    #[test]
    fn production_rejects_default_placeholder_session_secret_even_if_long() {
        for bad_secret in [
            "change-me-in-production",
            "CHANGE-ME-IN-PRODUCTION",
            "change-me-in-production-extra-padding-chars",
        ] {
            let err = ServerConfig::from_lookup(lookup(&[
                ("DAYLOG_ENV", "production"),
                ("DATABASE_URL", "postgres://u:p@localhost:5432/daylog"),
                ("SESSION_SECRET", bad_secret),
            ]))
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::InvalidEnv {
                        key: "SESSION_SECRET",
                        ..
                    }
                ),
                "expected InvalidEnv for '{bad_secret}', got {err:?}"
            );
        }

        let dev_cfg = ServerConfig::from_lookup(lookup(&[])).unwrap();
        assert!(!dev_cfg.session_cookie_secure());

        let prod_cfg = ServerConfig::from_lookup(lookup(&[
            ("DAYLOG_ENV", "production"),
            ("DATABASE_URL", "postgres://u:p@localhost:5432/daylog"),
            ("SESSION_SECRET", "k8f92mP4qR7sT1uV3wX6yZ0aB2cD5eF8gH9jK1lM"),
        ]))
        .unwrap();
        assert!(prod_cfg.session_cookie_secure());
        assert_eq!(
            prod_cfg.session_secret_for_signing(),
            "k8f92mP4qR7sT1uV3wX6yZ0aB2cD5eF8gH9jK1lM"
        );
    }

    #[test]
    fn smtp_env_builds_sender_when_configured_disabled_when_empty_and_redacts_password() {
        let empty = ServerConfig::from_lookup(lookup(&[])).unwrap();
        assert!(empty.smtp.is_none());
        assert!(empty.build_email_sender().is_none());

        let bad_port = ServerConfig::from_lookup(lookup(&[
            ("SMTP_HOST", "smtp.example.com"),
            ("SMTP_PORT", "not-a-port"),
            ("SMTP_FROM", "noreply@example.com"),
        ]))
        .unwrap_err();
        assert!(matches!(
            bad_port,
            ConfigError::InvalidEnv {
                key: "SMTP_PORT",
                ..
            }
        ));

        let complete = ServerConfig::from_lookup(lookup(&[
            ("SMTP_HOST", "smtp.example.com"),
            ("SMTP_PORT", "587"),
            ("SMTP_USERNAME", "mailer-user"),
            ("SMTP_PASSWORD", "super-secret-smtp-pass-999"),
            ("SMTP_FROM", "noreply@example.com"),
        ]))
        .unwrap();
        let smtp = complete.smtp.as_ref().expect("smtp configured");
        assert!(complete.build_email_sender().is_some());

        for dbg in [
            format!("{complete:?}"),
            format!("{smtp:?}"),
            format!("{:?}", smtp.to_smtp_config()),
        ] {
            assert!(!dbg.contains("super-secret-smtp-pass-999"));
            assert!(dbg.contains("[REDACTED]"));
        }
    }
}
