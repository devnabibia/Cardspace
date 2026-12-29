//! Database settings: DATABASE_DSN (the format the Go service used), DATABASE_URL, or separate values.
use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions};
use std::{env, time::Duration};

fn var(key: &str, fallback: &str) -> String {
    env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| fallback.into())
}

fn options(user: &str, password: &str, address: &str, database: &str) -> MySqlConnectOptions {
    let (host, port) = match address.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().unwrap_or(3306)),
        None => (address, 3306),
    };
    MySqlConnectOptions::new()
        .username(user)
        .password(password)
        .host(host)
        .port(port)
        .database(database)
}
/// `user:password@tcp(host:port)/database?params`
pub fn parse_dsn(dsn: &str) -> Option<MySqlConnectOptions> {
    let (login, rest) = dsn.rsplit_once("@tcp(")?;
    let (address, rest) = rest.split_once(")/")?;
    let database = rest.split('?').next().unwrap_or_default();
    let (user, password) = login.split_once(':').unwrap_or((login, ""));
    Some(options(user, password, address, database))
}
pub async fn connect_to(dsn: &str) -> Result<MySqlPool, Box<dyn std::error::Error>> {
    let o = if dsn.starts_with("mysql://") {
        dsn.parse()?
    } else {
        parse_dsn(dsn).ok_or("database DSN must look like user:password@tcp(host:port)/name")?
    };
    pool(o).await
}
async fn pool(o: MySqlConnectOptions) -> Result<MySqlPool, Box<dyn std::error::Error>> {
    Ok(MySqlPoolOptions::new()
        .max_connections(20)
        .max_lifetime(Duration::from_secs(300))
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(o)
        .await?)
}
#[allow(dead_code)] // the importer binary only uses connect_to
pub async fn connect() -> Result<MySqlPool, Box<dyn std::error::Error>> {
    let dsn = var("DATABASE_DSN", &var("DATABASE_URL", ""));
    if !dsn.is_empty() {
        return connect_to(&dsn).await;
    }
    pool(options(
        &var("DATABASE_USERNAME", "user"),
        &var("DATABASE_PASSWORD", "password"),
        &var("DATABASE_ADDRESS", "127.0.0.1:3306"),
        &var("DATABASE_NAME", "cardapp_go"),
    ))
    .await
}
