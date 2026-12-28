use std::fmt;
use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone)]
pub struct NusaworkConfig {
    pub base_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub timeout: Duration,
}

impl fmt::Debug for NusaworkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NusaworkConfig")
            .field("base_url", &self.base_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NusaworkEmployee {
    pub external_id: String,
    pub nik: String,
    pub email: String,
    pub full_name: String,
    pub job_title: Option<String>,
    pub status: String,
    pub timezone: Option<String>,
    pub branch_external_id: Option<String>,
    pub branch_name: Option<String>,
    pub department_external_id: Option<String>,
    pub department_name: Option<String>,
    pub manager_external_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NusaworkLeave {
    pub employee_external_id: String,
    pub leave_date: NaiveDate,
    pub leave_type: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NusaworkPresence {
    pub employee_external_id: String,
    pub presence_date: NaiveDate,
    pub presence_status: String,
    pub check_in_at: Option<DateTime<Utc>>,
    pub check_out_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NusaworkSnapshot {
    pub employees: Vec<NusaworkEmployee>,
    pub leaves: Vec<NusaworkLeave>,
    pub presences: Vec<NusaworkPresence>,
}

#[derive(Debug, Error)]
pub enum NusaworkError {
    #[error("Nusawork HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Nusawork endpoint returned HTTP status {0}")]
    UpstreamStatus(u16),
}

pub trait NusaworkConnector: Send + Sync {
    fn fetch_snapshot(
        &self,
    ) -> impl Future<Output = Result<NusaworkSnapshot, NusaworkError>> + Send;
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct DataEnvelope<T> {
    data: Vec<T>,
}

pub struct HttpNusaworkClient {
    config: NusaworkConfig,
    http: reqwest::Client,
}

impl fmt::Debug for HttpNusaworkClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpNusaworkClient")
            .field("config", &self.config)
            .finish()
    }
}

impl HttpNusaworkClient {
    pub fn new(config: NusaworkConfig) -> Result<Self, NusaworkError> {
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .use_rustls_tls()
            .build()?;
        Ok(Self { config, http })
    }

    pub fn config(&self) -> &NusaworkConfig {
        &self.config
    }

    async fn fetch_app_token(&self) -> Result<String, NusaworkError> {
        let url = format!(
            "{}/auth/api/oauth/token",
            self.config.base_url.trim_end_matches('/')
        );
        // Strictly OAuth2 client_credentials (never password grant — BR-010).
        let resp = self
            .http
            .post(url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", self.config.client_id.as_str()),
                ("client_secret", self.config.client_secret.as_str()),
            ])
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(NusaworkError::UpstreamStatus(resp.status().as_u16()));
        }

        let token: OAuthTokenResponse = resp.json().await?;
        Ok(token.access_token)
    }

    async fn get_data<T: serde::de::DeserializeOwned>(
        &self,
        token: &str,
        endpoint: &str,
    ) -> Result<Vec<T>, NusaworkError> {
        let url = format!("{}{}", self.config.base_url.trim_end_matches('/'), endpoint);
        let resp = self.http.get(url).bearer_auth(token).send().await?;

        if !resp.status().is_success() {
            return Err(NusaworkError::UpstreamStatus(resp.status().as_u16()));
        }

        let envelope: DataEnvelope<T> = resp.json().await?;
        Ok(envelope.data)
    }
}

impl NusaworkConnector for HttpNusaworkClient {
    async fn fetch_snapshot(&self) -> Result<NusaworkSnapshot, NusaworkError> {
        let token = self.fetch_app_token().await?;

        let employees = self
            .get_data::<NusaworkEmployee>(&token, "/emp/api/v4.1/client/employee/all")
            .await?;
        let leaves = self
            .get_data::<NusaworkLeave>(&token, "/api/v2/requests/time-offs/schedule")
            .await?;
        let presences = self
            .get_data::<NusaworkPresence>(&token, "/attendance/api/client/list-presence")
            .await?;

        Ok(NusaworkSnapshot {
            employees,
            leaves,
            presences,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn debug_redacts_client_secret() {
        let cfg = NusaworkConfig {
            base_url: "https://hris.example.com".to_string(),
            client_id: "nw-client-id".to_string(),
            client_secret: "super-secret-nusawork-value".to_string(),
            timeout: Duration::from_secs(15),
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("super-secret-nusawork-value"));
        assert!(cfg_dbg.contains("[REDACTED]"));
        assert!(cfg_dbg.contains("nw-client-id"));

        let client = HttpNusaworkClient::new(cfg).expect("build client");
        let client_dbg = format!("{client:?}");
        assert!(!client_dbg.contains("super-secret-nusawork-value"));
        assert!(client_dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn fetch_snapshot_uses_client_credentials_and_handles_timeout() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/api/oauth/token"))
            .and(body_string_contains("grant_type=client_credentials"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "nw-access-token"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/emp/api/v4.1/client/employee/all"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{
                    "external_id": "NW-1",
                    "nik": "EMP-001",
                    "email": "budi@daylog.co.id",
                    "full_name": "Budi",
                    "job_title": "Engineer",
                    "status": "active",
                    "timezone": "Asia/Jakarta"
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/requests/time-offs/schedule"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": [] })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/attendance/api/client/list-presence"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": [] })))
            .mount(&server)
            .await;

        let client = HttpNusaworkClient::new(NusaworkConfig {
            base_url: server.uri(),
            client_id: "nw-id".to_string(),
            client_secret: "nw-secret".to_string(),
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        let snap = client.fetch_snapshot().await.expect("fetch snapshot");
        assert_eq!(snap.employees.len(), 1);
        assert_eq!(snap.employees[0].nik, "EMP-001");

        // Timeout case
        let slow_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/auth/api/oauth/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(250))
                    .set_body_json(json!({ "access_token": "late" })),
            )
            .mount(&slow_server)
            .await;

        let fast_timeout_client = HttpNusaworkClient::new(NusaworkConfig {
            base_url: slow_server.uri(),
            client_id: "nw-id".to_string(),
            client_secret: "nw-secret".to_string(),
            timeout: Duration::from_millis(50),
        })
        .unwrap();
        let err = fast_timeout_client
            .fetch_snapshot()
            .await
            .expect_err("expected timeout");
        match err {
            NusaworkError::Http(e) => assert!(e.is_timeout(), "expected timeout error, got {e}"),
            other => panic!("expected Http timeout error, got {other:?}"),
        }
    }
}
