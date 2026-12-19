use std::collections::HashMap;

use chrono::NaiveDate;
use daylog_server::external_idp::{
    dry_run_identity_migration, ExternalIdpService, IdentityMigrationError, MigrationMappingEntry,
};
use sqlx::PgPool;
use uuid::Uuid;

#[test]
fn dry_run_detects_duplicate_target_subject_conflict() {
    let u1 = Uuid::new_v4();
    let u2 = Uuid::new_v4();

    let clean = dry_run_identity_migration(
        &HashMap::new(),
        &[
            MigrationMappingEntry {
                user_id: u1,
                email: "alice@corp.test".to_string(),
                target_provider: "oidc".to_string(),
                target_subject: "oidc-alice".to_string(),
            },
            MigrationMappingEntry {
                user_id: u2,
                email: "bob@corp.test".to_string(),
                target_provider: "oidc".to_string(),
                target_subject: "oidc-bob".to_string(),
            },
        ],
    );
    assert!(clean.can_commit);
    assert_eq!(clean.matched_users, 2);
    assert!(clean.conflicts.is_empty());

    let dup = dry_run_identity_migration(
        &HashMap::new(),
        &[
            MigrationMappingEntry {
                user_id: u1,
                email: "alice@corp.test".to_string(),
                target_provider: "oidc".to_string(),
                target_subject: "shared-sub".to_string(),
            },
            MigrationMappingEntry {
                user_id: u2,
                email: "bob@corp.test".to_string(),
                target_provider: "oidc".to_string(),
                target_subject: "shared-sub".to_string(),
            },
        ],
    );
    assert!(!dup.can_commit);
    assert_eq!(dup.conflicts.len(), 1);
}

#[sqlx::test(migrations = "../../crates/daylog-db/migrations")]
async fn migration_preserves_diary_ownership_and_rolls_back_on_conflict(pool: PgPool) {
    let service = ExternalIdpService::new(pool.clone());

    sqlx::query(
        r#"
        INSERT INTO installation_settings (organization_name, identity_mode)
        VALUES ('Migration Corp', 'nusawork')
        ON CONFLICT (singleton_key) DO NOTHING
        "#,
    )
    .execute(&pool)
    .await
    .unwrap();

    let u1: Uuid = sqlx::query_scalar(
        r#"INSERT INTO users (nik, email, full_name) VALUES ('M-01', 'u1@corp.test', 'User 1') RETURNING id"#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let u2: Uuid = sqlx::query_scalar(
        r#"INSERT INTO users (nik, email, full_name) VALUES ('M-02', 'u2@corp.test', 'User 2') RETURNING id"#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let date = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
    sqlx::query(
        r#"
        INSERT INTO diary_entries (user_id, entry_date, content_html, status)
        VALUES ($1, $2, '<p>Owner U1</p>', 'published')
        "#,
    )
    .bind(u1)
    .bind(date)
    .execute(&pool)
    .await
    .unwrap();

    // Conflicting migration (duplicate target_subject) must roll back cleanly (Edge Case #20)
    let conflict_err = service
        .migrate_identities_atomic(
            "external_idp",
            &[
                MigrationMappingEntry {
                    user_id: u1,
                    email: "u1@corp.test".to_string(),
                    target_provider: "oidc".to_string(),
                    target_subject: "dup-sub".to_string(),
                },
                MigrationMappingEntry {
                    user_id: u2,
                    email: "u2@corp.test".to_string(),
                    target_provider: "oidc".to_string(),
                    target_subject: "dup-sub".to_string(),
                },
            ],
        )
        .await;
    assert!(matches!(
        conflict_err,
        Err(IdentityMigrationError::Conflict(_))
    ));

    let mode_after_fail: String = sqlx::query_scalar(
        r#"SELECT identity_mode FROM installation_settings WHERE singleton_key = TRUE"#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(mode_after_fail, "nusawork");

    // Clean migration preserves 100% of diary_entries ownership under original user_id
    service
        .migrate_identities_atomic(
            "external_idp",
            &[
                MigrationMappingEntry {
                    user_id: u1,
                    email: "u1@corp.test".to_string(),
                    target_provider: "oidc".to_string(),
                    target_subject: "oidc-u1".to_string(),
                },
                MigrationMappingEntry {
                    user_id: u2,
                    email: "u2@corp.test".to_string(),
                    target_provider: "oidc".to_string(),
                    target_subject: "oidc-u2".to_string(),
                },
            ],
        )
        .await
        .unwrap();

    let mode_after_ok: String = sqlx::query_scalar(
        r#"SELECT identity_mode FROM installation_settings WHERE singleton_key = TRUE"#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(mode_after_ok, "external_idp");

    let owner_id: Uuid =
        sqlx::query_scalar(r#"SELECT user_id FROM diary_entries WHERE entry_date = $1"#)
            .bind(date)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(owner_id, u1);
}
