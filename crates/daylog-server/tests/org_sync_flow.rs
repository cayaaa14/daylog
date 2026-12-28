use std::sync::Arc;
use std::time::Duration as StdDuration;

use apalis::prelude::Storage;
use axum::http::{Request, StatusCode};
use chrono::{Duration, NaiveDate, Utc};
use daylog_db::{CreateUser, UserRepository};
use daylog_integrations::nusawork::{HttpNusaworkClient, NusaworkConfig};
use daylog_server::auth::{AuthPolicy, AuthService};
use daylog_server::org_sync::{
    admin_org_sync_router, init_apalis_sync_storage, NusaworkSyncJob, NusaworkSyncService,
    OrgManagementService, SyncStatus, SyncTriggerKind,
};
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;
use tower_sessions::Session;
use tower_sessions_sqlx_store::PostgresStore;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn setup_session_store(pool: &PgPool) -> PostgresStore {
    let store = PostgresStore::new(pool.clone());
    store.migrate().await.expect("migrate tower_sessions table");
    store
}

async fn mount_nusawork_mocks(
    server: &MockServer,
    employees: serde_json::Value,
    leaves: serde_json::Value,
    presences: serde_json::Value,
) {
    Mock::given(method("POST"))
        .and(path("/auth/api/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "nw-app-token",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/emp/api/v4.1/client/employee/all"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": employees })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v2/requests/time-offs/schedule"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": leaves })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/attendance/api/client/list-presence"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": presences })))
        .mount(server)
        .await;
}

fn nusawork_client(server: &MockServer, timeout: StdDuration) -> HttpNusaworkClient {
    HttpNusaworkClient::new(NusaworkConfig {
        base_url: server.uri(),
        client_id: "nw-client-id".to_string(),
        client_secret: "nw-client-secret".to_string(),
        timeout,
    })
    .expect("create nusawork client")
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn nusawork_sync_maps_units_by_external_id_and_syncs_hierarchy_leaves_presence(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let server = MockServer::start().await;

    mount_nusawork_mocks(
        &server,
        json!([
            {
                "external_id": "nw-mgr-1",
                "nik": "NW-001",
                "email": "mgr@daylog.co.id",
                "full_name": "Budi Manager",
                "job_title": "Engineering Manager",
                "status": "active",
                "timezone": "Asia/Jakarta",
                "branch_external_id": "BR-MDN",
                "branch_name": "Medan HQ",
                "department_external_id": "DEPT-ENG",
                "department_name": "Engineering",
                "manager_external_id": null
            },
            {
                "external_id": "nw-emp-1",
                "nik": "NW-002",
                "email": "dev@daylog.co.id",
                "full_name": "Sinta Developer",
                "job_title": "Rust Engineer",
                "status": "active",
                "timezone": "Asia/Jakarta",
                "branch_external_id": "BR-MDN",
                "branch_name": "Medan HQ",
                "department_external_id": "DEPT-ENG",
                "department_name": "Engineering",
                "manager_external_id": "nw-mgr-1"
            }
        ]),
        json!([
            {
                "employee_external_id": "nw-emp-1",
                "leave_date": "2026-12-21",
                "leave_type": "annual_leave",
                "status": "approved"
            }
        ]),
        json!([
            {
                "employee_external_id": "nw-emp-1",
                "presence_date": "2026-12-18",
                "presence_status": "present",
                "check_in_at": null,
                "check_out_at": null
            }
        ]),
    )
    .await;

    let client = nusawork_client(&server, StdDuration::from_secs(5));
    let sync = NusaworkSyncService::new(&pool, &store);

    let report = sync
        .sync_once(&client, SyncTriggerKind::Scheduled)
        .await
        .expect("initial sync should succeed");
    assert_eq!(report.status, SyncStatus::Succeeded);
    assert!(!report.using_cached_data);
    assert_eq!(report.employees_synced, 2);
    assert_eq!(report.leaves_synced, 1);
    assert_eq!(report.presences_synced, 1);

    // Second sync renames the department while keeping the same external_id ("DEPT-ENG")
    let server2 = MockServer::start().await;
    mount_nusawork_mocks(
        &server2,
        json!([
            {
                "external_id": "nw-emp-1",
                "nik": "NW-002",
                "email": "dev@daylog.co.id",
                "full_name": "Sinta Developer",
                "job_title": "Senior Rust Engineer",
                "status": "active",
                "timezone": "Asia/Jakarta",
                "branch_external_id": "BR-MDN",
                "branch_name": "Medan HQ",
                "department_external_id": "DEPT-ENG",
                "department_name": "Platform Engineering",
                "manager_external_id": "nw-mgr-1"
            }
        ]),
        json!([]),
        json!([]),
    )
    .await;

    let client2 = nusawork_client(&server2, StdDuration::from_secs(5));
    sync.sync_once(&client2, SyncTriggerKind::Manual)
        .await
        .expect("second sync should update unit in place");

    let dept_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM organizational_units WHERE type = 'department' AND external_id = 'DEPT-ENG'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        dept_count, 1,
        "unit must be mapped by stable external_id, not name"
    );

    let dept_name: String = sqlx::query_scalar(
        "SELECT name FROM organizational_units WHERE type = 'department' AND external_id = 'DEPT-ENG'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(dept_name, "Platform Engineering");
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn nusawork_sync_updates_manager_and_deactivates_exited_employee_with_session_revocation(
    pool: PgPool,
) {
    let store = setup_session_store(&pool).await;
    let server1 = MockServer::start().await;
    mount_nusawork_mocks(
        &server1,
        json!([
            {
                "external_id": "nw-m1",
                "nik": "NW-101",
                "email": "m1@daylog.co.id",
                "full_name": "Manager One",
                "job_title": "Manager",
                "status": "active",
                "timezone": "Asia/Jakarta",
                "branch_external_id": null,
                "branch_name": null,
                "department_external_id": null,
                "department_name": null,
                "manager_external_id": null
            },
            {
                "external_id": "nw-m2",
                "nik": "NW-102",
                "email": "m2@daylog.co.id",
                "full_name": "Manager Two",
                "job_title": "Manager",
                "status": "active",
                "timezone": "Asia/Jakarta",
                "branch_external_id": null,
                "branch_name": null,
                "department_external_id": null,
                "department_name": null,
                "manager_external_id": null
            },
            {
                "external_id": "nw-e1",
                "nik": "NW-103",
                "email": "e1@daylog.co.id",
                "full_name": "Employee One",
                "job_title": "Engineer",
                "status": "active",
                "timezone": "Asia/Jakarta",
                "branch_external_id": null,
                "branch_name": null,
                "department_external_id": null,
                "department_name": null,
                "manager_external_id": "nw-m1"
            }
        ]),
        json!([]),
        json!([]),
    )
    .await;

    let sync = NusaworkSyncService::new(&pool, &store);
    sync.sync_once(
        &nusawork_client(&server1, StdDuration::from_secs(5)),
        SyncTriggerKind::Scheduled,
    )
    .await
    .expect("initial sync");

    // Create an active local session for Employee One
    let users = UserRepository::new(&pool);
    let e1 = users.find_by_nik("NW-103").await.unwrap().unwrap();
    let m1 = users.find_by_nik("NW-101").await.unwrap().unwrap();
    let m2 = users.find_by_nik("NW-102").await.unwrap().unwrap();

    let auth = AuthService::new(&pool, &store, AuthPolicy::default());
    auth.set_local_password(e1.id, "NW-103", "SecretPass!2026")
        .await
        .unwrap();
    let session = Session::new(None, Arc::new(store.clone()), None);
    auth.login_with_local_nik("NW-103", "SecretPass!2026", None, &session)
        .await
        .expect("e1 logs in");
    let sid = session.id().unwrap().to_string();
    assert!(auth.is_session_active(&sid).await.unwrap());

    // Second sync: e1 changes manager to m2 AND m1 exits (inactive)
    let server2 = MockServer::start().await;
    mount_nusawork_mocks(
        &server2,
        json!([
            {
                "external_id": "nw-m1",
                "nik": "NW-101",
                "email": "m1@daylog.co.id",
                "full_name": "Manager One",
                "job_title": "Manager",
                "status": "active",
                "timezone": "Asia/Jakarta",
                "branch_external_id": null,
                "branch_name": null,
                "department_external_id": null,
                "department_name": null,
                "manager_external_id": null
            },
            {
                "external_id": "nw-m2",
                "nik": "NW-102",
                "email": "m2@daylog.co.id",
                "full_name": "Manager Two",
                "job_title": "Manager",
                "status": "active",
                "timezone": "Asia/Jakarta",
                "branch_external_id": null,
                "branch_name": null,
                "department_external_id": null,
                "department_name": null,
                "manager_external_id": null
            },
            {
                "external_id": "nw-e1",
                "nik": "NW-103",
                "email": "e1@daylog.co.id",
                "full_name": "Employee One",
                "job_title": "Engineer",
                "status": "inactive",
                "timezone": "Asia/Jakarta",
                "branch_external_id": null,
                "branch_name": null,
                "department_external_id": null,
                "department_name": null,
                "manager_external_id": "nw-m2"
            }
        ]),
        json!([]),
        json!([]),
    )
    .await;

    let report2 = sync
        .sync_once(
            &nusawork_client(&server2, StdDuration::from_secs(5)),
            SyncTriggerKind::Scheduled,
        )
        .await
        .expect("second sync");
    assert_eq!(report2.employees_deactivated, 1);
    assert!(
        !auth.is_session_active(&sid).await.unwrap(),
        "exited employee session must be revoked immediately"
    );

    let org = OrgManagementService::new(&pool);
    let now = Utc::now() + Duration::seconds(1);
    let m1_subs = org.list_active_subordinates_at(m1.id, now).await.unwrap();
    let m2_subs = org.list_active_subordinates_at(m2.id, now).await.unwrap();
    assert!(!m1_subs.contains(&e1.id), "old manager loses direct report");
    assert!(m2_subs.contains(&e1.id), "new manager gains direct report");
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn nusawork_503_and_timeout_degrade_gracefully_without_blocking_login(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let users = UserRepository::new(&pool);
    let cached_user = users
        .create(CreateUser {
            nik: "NW-201".to_string(),
            email: "cached@daylog.co.id".to_string(),
            full_name: "Cached Employee".to_string(),
            job_title: None,
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .unwrap();

    let auth = AuthService::new(&pool, &store, AuthPolicy::default());
    auth.set_local_password(cached_user.id, "NW-201", "LocalPass!2026")
        .await
        .unwrap();

    // 1. Simulate HTTP 503 from Nusawork
    let down_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/api/oauth/token"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&down_server)
        .await;

    let sync = NusaworkSyncService::new(&pool, &store);
    let r503 = sync
        .sync_once(
            &nusawork_client(&down_server, StdDuration::from_secs(2)),
            SyncTriggerKind::Scheduled,
        )
        .await
        .expect("503 should gracefully degrade, not crash");
    assert_eq!(r503.status, SyncStatus::Degraded);
    assert!(r503.using_cached_data);

    // 2. Simulate timeout from Nusawork
    let slow_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/api/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_delay(StdDuration::from_millis(400)))
        .mount(&slow_server)
        .await;

    let r_timeout = sync
        .sync_once(
            &nusawork_client(&slow_server, StdDuration::from_millis(80)),
            SyncTriggerKind::Manual,
        )
        .await
        .expect("timeout should gracefully degrade");
    assert_eq!(r_timeout.status, SyncStatus::Degraded);
    assert!(r_timeout.using_cached_data);

    // Local login must continue working seamlessly using cached user data (Edge Case #15)
    let session = Session::new(None, Arc::new(store.clone()), None);
    let logged_in = auth
        .login_with_local_nik("NW-201", "LocalPass!2026", None, &session)
        .await
        .expect("local login must keep working when Nusawork is down");
    assert_eq!(logged_in.id, cached_user.id);
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn multi_team_crud_date_ranged_delegation_and_work_calendar(pool: PgPool) {
    let users = UserRepository::new(&pool);
    let emp = users
        .create(CreateUser {
            nik: "NW-301".to_string(),
            email: "emp301@daylog.co.id".to_string(),
            full_name: "Employee 301".to_string(),
            job_title: None,
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .unwrap();
    let delegate = users
        .create(CreateUser {
            nik: "NW-302".to_string(),
            email: "delegate@daylog.co.id".to_string(),
            full_name: "Acting Manager".to_string(),
            job_title: None,
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .unwrap();

    let org = OrgManagementService::new(&pool);

    // Multi-team membership
    let t1 = org
        .create_team("Backend Guild", "backend-guild", Some("Rust services"))
        .await
        .unwrap();
    let t2 = org
        .create_team("Incident Response", "incident-response", None)
        .await
        .unwrap();

    org.add_team_member(t1.id, emp.id, "member").await.unwrap();
    org.add_team_member(t2.id, emp.id, "lead").await.unwrap();

    let emp_teams = org.list_user_teams(emp.id).await.unwrap();
    assert_eq!(emp_teams.len(), 2);

    // Temporary date-ranged manager delegation
    let now = Utc::now();
    let start = now + Duration::days(1);
    let end = now + Duration::days(7);
    let delegation = org
        .create_delegation(emp.id, delegate.id, start, end)
        .await
        .expect("create temporary delegation");
    assert_eq!(delegation.relationship_type, "delegation");
    assert_eq!(delegation.source, "admin_override");

    assert!(
        !org.list_active_subordinates_at(delegate.id, now)
            .await
            .unwrap()
            .contains(&emp.id),
        "delegation must not be active before effective_from"
    );
    assert!(
        org.list_active_subordinates_at(delegate.id, now + Duration::days(3))
            .await
            .unwrap()
            .contains(&emp.id),
        "delegation must be active within effective window"
    );
    assert!(
        !org.list_active_subordinates_at(delegate.id, now + Duration::days(8))
            .await
            .unwrap()
            .contains(&emp.id),
        "delegation must expire after effective_to"
    );

    // Work calendar CRUD
    let holiday = NaiveDate::from_ymd_opt(2026, 12, 25).unwrap();
    let saved_day = org
        .upsert_work_calendar_day(holiday, true, false, Some("Hari Raya Natal"))
        .await
        .unwrap();
    assert!(saved_day.is_holiday);
    assert!(!saved_day.is_workday);

    let range = org
        .list_work_calendar_range(
            NaiveDate::from_ymd_opt(2026, 12, 24).unwrap(),
            NaiveDate::from_ymd_opt(2026, 12, 26).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(range.len(), 1);
    assert_eq!(range[0].calendar_date, holiday);
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn apalis_storage_enqueue_and_manual_admin_sync_endpoint(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let mut storage = init_apalis_sync_storage(&pool)
        .await
        .expect("init apalis PostgresStorage");

    storage
        .push(NusaworkSyncJob {
            trigger_kind: SyncTriggerKind::Scheduled,
            requested_by: None,
            requested_at: Utc::now(),
        })
        .await
        .expect("enqueue scheduled Nusawork sync job in apalis-sql");

    let server = MockServer::start().await;
    mount_nusawork_mocks(&server, json!([]), json!([]), json!([])).await;
    let client = Arc::new(nusawork_client(&server, StdDuration::from_secs(5)));

    let app = admin_org_sync_router(pool.clone(), store, client);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/integrations/nusawork/sync")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .expect("manual admin trigger response");

    assert_eq!(resp.status(), StatusCode::OK);
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn wired_nusawork_env_apalis_job_and_build_app_route_deactivate_exited_user(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let mut storage = init_apalis_sync_storage(&pool)
        .await
        .expect("init apalis sync storage");

    // 1. Sync active employee via wired ServerConfig -> build_nusawork_client -> build_app
    let server_active = MockServer::start().await;
    mount_nusawork_mocks(
        &server_active,
        json!([
            {
                "external_id": "NW-WIRE-1",
                "nik": "EMP-WIRE-01",
                "email": "wired.user@daylog.co.id",
                "full_name": "Wired Employee",
                "job_title": "Engineer",
                "status": "active",
                "timezone": "Asia/Jakarta"
            }
        ]),
        json!([]),
        json!([]),
    )
    .await;

    let base_url_active = server_active.uri();
    let cfg_active = daylog_server::state::ServerConfig::from_lookup(|key| match key {
        "NUSAWORK_BASE_URL" => Some(base_url_active.clone()),
        "NUSAWORK_CLIENT_ID" => Some("nw-wired-id".to_string()),
        "NUSAWORK_CLIENT_SECRET" => Some("nw-wired-secret".to_string()),
        "NUSAWORK_TIMEOUT_SECS" => Some("5".to_string()),
        _ => None,
    })
    .expect("valid active Nusawork ServerConfig");
    let app_active = daylog_server::router::build_app(
        daylog_server::state::AppState::from_pool(pool.clone()).with_config(cfg_active),
    );

    let resp = app_active
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/integrations/nusawork/sync")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Establish an active local session for the synced employee
    let auth = AuthService::new(&pool, &store, AuthPolicy::default());
    let user_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE nik = 'EMP-WIRE-01'")
        .fetch_one(&pool)
        .await
        .expect("synced user exists");
    auth.set_local_password(user_id, "EMP-WIRE-01", "WiredPass!123")
        .await
        .expect("set local password");
    let session = Session::new(None, Arc::new(store.clone()), None);
    auth.login_with_local_nik("EMP-WIRE-01", "WiredPass!123", None, &session)
        .await
        .expect("active user can log in");
    let sid = session.id().expect("session id").to_string();
    assert!(auth.is_session_active(&sid).await.unwrap());

    // 2. Scheduled apalis job sees employee deactivated in Nusawork -> revokes session & blocks login
    let server_inactive = MockServer::start().await;
    mount_nusawork_mocks(
        &server_inactive,
        json!([
            {
                "external_id": "NW-WIRE-1",
                "nik": "EMP-WIRE-01",
                "email": "wired.user@daylog.co.id",
                "full_name": "Wired Employee",
                "job_title": "Engineer",
                "status": "resigned",
                "timezone": "Asia/Jakarta"
            }
        ]),
        json!([]),
        json!([]),
    )
    .await;

    let base_url_inactive = server_inactive.uri();
    let cfg_inactive = daylog_server::state::ServerConfig::from_lookup(|key| match key {
        "NUSAWORK_BASE_URL" => Some(base_url_inactive.clone()),
        "NUSAWORK_CLIENT_ID" => Some("nw-wired-id".to_string()),
        "NUSAWORK_CLIENT_SECRET" => Some("nw-wired-secret".to_string()),
        "NUSAWORK_TIMEOUT_SECS" => Some("5".to_string()),
        _ => None,
    })
    .expect("valid inactive Nusawork ServerConfig");
    let client_inactive = cfg_inactive
        .build_nusawork_client()
        .expect("build Nusawork client");

    let job = NusaworkSyncJob {
        trigger_kind: SyncTriggerKind::Scheduled,
        requested_by: None,
        requested_at: chrono::Utc::now(),
    };
    daylog_server::org_sync::enqueue_nusawork_sync_job(&mut storage, job.clone())
        .await
        .expect("enqueue scheduled job in apalis");
    let report = daylog_server::org_sync::execute_nusawork_sync_job(
        &pool,
        &store,
        client_inactive.as_ref(),
        job,
    )
    .await
    .expect("execute scheduled job");
    assert_eq!(report.status, SyncStatus::Succeeded);
    assert_eq!(report.employees_deactivated, 1);

    assert!(
        !auth.is_session_active(&sid).await.unwrap(),
        "deactivated user session must be revoked"
    );
    let login_err = auth
        .login_with_local_nik(
            "EMP-WIRE-01",
            "WiredPass!123",
            None,
            &Session::new(None, Arc::new(store.clone()), None),
        )
        .await
        .expect_err("deactivated user must be rejected");
    assert!(matches!(
        login_err,
        daylog_server::auth::AuthError::AccountInactive
    ));
}
