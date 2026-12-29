//! Creates missing tables and upgrades databases made by earlier releases. Never drops data.
use sqlx::MySqlPool;

const COLUMNS: &[(&str, &str, &str)] = &[
    ("users", "role", "role VARCHAR(20) NOT NULL DEFAULT 'USER'"),
    ("users", "token_version", "token_version BIGINT NOT NULL DEFAULT 0"),
    ("users", "mfa_enabled", "mfa_enabled TINYINT(1) NOT NULL DEFAULT 0"),
    ("users", "mfa_secret_enc", "mfa_secret_enc VARBINARY(512) NULL"),
    ("users", "mfa_last_used_step", "mfa_last_used_step BIGINT NOT NULL DEFAULT 0"),
    ("wallet_accounts", "is_frozen", "is_frozen BOOLEAN NOT NULL DEFAULT FALSE"),
    ("wallet_transfers", "reversal_of", "reversal_of BIGINT NULL, ADD UNIQUE KEY unique_wallet_reversal(reversal_of), ADD CONSTRAINT fk_wallet_reversal_original FOREIGN KEY(reversal_of) REFERENCES wallet_transfers(id) ON DELETE RESTRICT"),
];

pub async fn run(db: &MySqlPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(include_str!("../schema.sql")).execute(db).await?;
    for (table, column, definition) in COLUMNS {
        let found: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?")
            .bind(table).bind(column).fetch_one(db).await?;
        if found == 0 {
            sqlx::raw_sql(&format!("ALTER TABLE {table} ADD COLUMN {definition}"))
                .execute(db)
                .await?;
        }
    }
    if let Ok(email) = std::env::var("ADMIN_EMAIL") {
        sqlx::query("UPDATE users SET role='ADMIN' WHERE email=?")
            .bind(email.trim().to_lowercase())
            .execute(db)
            .await?;
    }
    Ok(())
}
