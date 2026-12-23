use std::fmt;

use openidconnect::{AuthorizationCode, ClientId, ClientSecret, RedirectUrl};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_GOOGLE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_GOOGLE_USERINFO_ENDPOINT: &str =
    "https://openidconnect.googleapis.com/v1/userinfo";

#[derive(Clone)]
pub struct GoogleOidcConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub allowed_domains: Vec<String>,
    pub allow_personal_gmail: bool,
}

impl fmt::Debug for GoogleOidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOidcConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("token_endpoint", &self.token_endpoint)
            .field("userinfo_endpoint", &self.userinfo_endpoint)
            .field("allowed_domains", &self.allowed_domains)
            .field("allow_personal_gmail", &self.allow_personal_gmail)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedGoogleIdentity {
    pub sub: String,
    pub email: String,
    pub email_verified: bool,
    pub hd: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Error)]
pub enum GoogleOidcError {
    #[error("OIDC configuration invalid: {0}")]
    InvalidConfig(String),
    #[error("OIDC HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("OIDC provider returned error status {0}")]
    ProviderStatus(u16),
    #[error("Google account email is not verified")]
    EmailNotVerified,
    #[error("personal Gmail accounts are not permitted")]
    PersonalGmailForbidden,
    #[error("hosted domain `{0:?}` is not in the allowed Workspace domains")]
    DomainNotAllowed(Option<String>),
    #[error("OIDC response missing required subject or email")]
    MissingClaims,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct UserInfoResponse {
    sub: Option<String>,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
    hd: Option<String>,
    name: Option<String>,
}

pub struct GoogleOidcClient {
    config: GoogleOidcConfig,
    http: reqwest::Client,
}

impl fmt::Debug for GoogleOidcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOidcClient")
            .field("config", &self.config)
            .finish()
    }
}

impl GoogleOidcClient {
    pub fn new(config: GoogleOidcConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
        }
    }

    pub fn config(&self) -> &GoogleOidcConfig {
        &self.config
    }

    pub fn authorization_url(
        &self,
        auth_endpoint: &str,
        state: &str,
    ) -> Result<String, GoogleOidcError> {
        let mut url = reqwest::Url::parse(auth_endpoint)
            .map_err(|e| GoogleOidcError::InvalidConfig(format!("invalid auth endpoint: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("client_id", &self.config.client_id)
                .append_pair("redirect_uri", &self.config.redirect_uri)
                .append_pair("response_type", "code")
                .append_pair("scope", "openid email profile")
                .append_pair("state", state)
                .append_pair("access_type", "online")
                .append_pair("prompt", "select_account");
            if self.config.allowed_domains.len() == 1 {
                pairs.append_pair("hd", &self.config.allowed_domains[0]);
            }
        }
        Ok(url.into())
    }

    pub async fn exchange_and_verify(
        &self,
        authorization_code: &str,
    ) -> Result<VerifiedGoogleIdentity, GoogleOidcError> {
        let client_id = ClientId::new(self.config.client_id.clone());
        let client_secret = ClientSecret::new(self.config.client_secret.clone());
        let redirect_url = RedirectUrl::new(self.config.redirect_uri.clone())
            .map_err(|e| GoogleOidcError::InvalidConfig(e.to_string()))?;
        let auth_code = AuthorizationCode::new(authorization_code.to_string());

        let token_resp = self
            .http
            .post(&self.config.token_endpoint)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", auth_code.secret().as_str()),
                ("client_id", client_id.as_str()),
                ("client_secret", client_secret.secret().as_str()),
                ("redirect_uri", redirect_url.as_str()),
            ])
            .send()
            .await?;

        if !token_resp.status().is_success() {
            return Err(GoogleOidcError::ProviderStatus(
                token_resp.status().as_u16(),
            ));
        }

        let token: TokenResponse = token_resp.json().await?;

        let userinfo_resp = self
            .http
            .get(&self.config.userinfo_endpoint)
            .bearer_auth(&token.access_token)
            .send()
            .await?;

        if !userinfo_resp.status().is_success() {
            return Err(GoogleOidcError::ProviderStatus(
                userinfo_resp.status().as_u16(),
            ));
        }

        let info: UserInfoResponse = userinfo_resp.json().await?;
        let sub = info
            .sub
            .filter(|s| !s.trim().is_empty())
            .ok_or(GoogleOidcError::MissingClaims)?;
        let email = info
            .email
            .filter(|e| !e.trim().is_empty())
            .ok_or(GoogleOidcError::MissingClaims)?;

        if !info.email_verified {
            return Err(GoogleOidcError::EmailNotVerified);
        }

        let hd = info.hd.map(|d| d.trim().to_ascii_lowercase());
        if hd.is_none() && !self.config.allow_personal_gmail {
            return Err(GoogleOidcError::PersonalGmailForbidden);
        }

        if !self.config.allowed_domains.is_empty() {
            let allowed = hd.as_ref().is_some_and(|domain| {
                self.config
                    .allowed_domains
                    .iter()
                    .any(|allowed_domain| allowed_domain.eq_ignore_ascii_case(domain))
            });
            if !allowed {
                return Err(GoogleOidcError::DomainNotAllowed(hd));
            }
        }

        Ok(VerifiedGoogleIdentity {
            sub,
            email: email.to_ascii_lowercase(),
            email_verified: info.email_verified,
            hd,
            name: info.name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> GoogleOidcConfig {
        GoogleOidcConfig {
            client_id: "daylog-client-id".to_string(),
            client_secret: "super-secret-google-oidc-value".to_string(),
            redirect_uri: "https://daylog.co.id/api/v1/auth/google/callback".to_string(),
            token_endpoint: DEFAULT_GOOGLE_TOKEN_ENDPOINT.to_string(),
            userinfo_endpoint: DEFAULT_GOOGLE_USERINFO_ENDPOINT.to_string(),
            allowed_domains: vec!["daylog.co.id".to_string()],
            allow_personal_gmail: false,
        }
    }

    #[test]
    fn debug_redacts_client_secret() {
        let cfg = sample_config();
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("super-secret-google-oidc-value"));
        assert!(cfg_dbg.contains("[REDACTED]"));
        assert!(cfg_dbg.contains("daylog-client-id"));

        let client = GoogleOidcClient::new(cfg);
        let client_dbg = format!("{client:?}");
        assert!(!client_dbg.contains("super-secret-google-oidc-value"));
        assert!(client_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn authorization_url_includes_expected_params_and_never_secret() {
        let client = GoogleOidcClient::new(sample_config());
        let url = client
            .authorization_url(DEFAULT_GOOGLE_AUTH_ENDPOINT, "csrf-state-123")
            .expect("build authorization URL");

        assert!(url.starts_with(DEFAULT_GOOGLE_AUTH_ENDPOINT));
        assert!(url.contains("client_id=daylog-client-id"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("state=csrf-state-123"));
        assert!(url.contains("hd=daylog.co.id"));
        assert!(!url.contains("super-secret-google-oidc-value"));
    }
}
