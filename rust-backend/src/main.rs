mod account;
mod admin;
mod auth;
mod cards;
mod mfa;
mod rest;
mod tx;
mod wallet;
use axum::{body::Bytes, extract::State, http::{header, HeaderValue, Method, StatusCode}, middleware, response::{IntoResponse, Response}, routing::{get, post}, Json, Router};
use serde_json::{json, Value};
use std::{collections::HashMap, env, net::{IpAddr, SocketAddr}, sync::{Arc, Mutex}, time::Instant};

pub struct App { pub db: sqlx::MySqlPool, pub key: String, pub hits: Mutex<HashMap<IpAddr, (u32, Instant)>> }
pub type S = State<Arc<App>>;
pub struct Error(pub StatusCode, pub String);
pub type R<T = Response> = Result<T, Error>;
impl IntoResponse for Error { fn into_response(self) -> Response { (self.0, Json(json!({"error": self.1}))).into_response() } }
impl From<sqlx::Error> for Error { fn from(e: sqlx::Error) -> Self { eprintln!("database: {e}"); err(500, "database error") } }
pub fn err(code: u16, msg: &str) -> Error { Error(StatusCode::from_u16(code).unwrap(), msg.into()) }
pub fn reply(code: u16, v: impl serde::Serialize) -> R { Ok((StatusCode::from_u16(code).unwrap(), Json(v)).into_response()) }
pub fn body<T: serde::de::DeserializeOwned>(b: &Bytes) -> R<T> { serde_json::from_slice(b).map_err(|e| err(400, &format!("invalid request body: {e}"))) }
pub async fn audit(a: &App, user: i64, action: &str, kind: &str, id: i64, details: Value) {
    let r = sqlx::query("INSERT INTO audit_logs(actor_user_id,action,entity_type,entity_id,details) VALUES(?,?,?,?,?)")
        .bind(user).bind(action).bind(kind).bind(id).bind(details.to_string()).execute(&a.db).await;
    if let Err(e) = r { eprintln!("audit: {e}") }
}
async fn health(State(a): S) -> R {
    sqlx::query("SELECT 1").execute(&a.db).await.map_err(|_| err(503, "database unavailable"))?;
    reply(200, json!({"status":"ok","service":"card-application-rust","database":"connected","time":chrono::Utc::now()}))
}
async fn headers(req: axum::extract::Request, next: middleware::Next) -> Response {
    let mut res = if req.method() == Method::OPTIONS { StatusCode::NO_CONTENT.into_response() } else { next.run(req).await };
    let origin = env::var("CORS_ORIGIN").unwrap_or_else(|_| "*".into());
    let h = res.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&origin) { h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v); }
    for (k, v) in [("access-control-allow-headers", "Authorization, Content-Type, Idempotency-Key"), ("access-control-allow-methods", "GET, POST, PUT, DELETE, OPTIONS"),
        ("x-content-type-options", "nosniff"), ("x-frame-options", "DENY"), ("referrer-policy", "strict-origin-when-cross-origin"), ("permissions-policy", "camera=(self), microphone=(), geolocation=()")] {
        h.insert(k, HeaderValue::from_static(v));
    }
    res
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // DATABASE_URL format: mysql://user:password@host:3306/name
    let db = sqlx::mysql::MySqlPoolOptions::new().max_connections(20).connect(&env::var("DATABASE_URL")?).await?;
    sqlx::raw_sql(include_str!("../schema.sql")).execute(&db).await?;
    if let Ok(email) = env::var("ADMIN_EMAIL") {
        sqlx::query("UPDATE users SET role='ADMIN' WHERE email=?").bind(email.trim().to_lowercase()).execute(&db).await?;
    }
    let key = env::var("JWT_SECRET")?;
    if key.len() < 32 { return Err("JWT_SECRET must contain at least 32 characters".into()) }
    let app = Arc::new(App { db, key, hits: Default::default() });
    let router = Router::new()
        .route("/", get(|| async { axum::response::Html(include_str!("../../go-backend/cmd/api/web/index.html")) }))
        .route("/app.js", get(|| async { ([(header::CONTENT_TYPE, "text/javascript")], include_str!("../../go-backend/cmd/api/web/app.js")) }))
        .route("/health", get(health))
        .route("/api/v1/auth/register", post(auth::register))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/users/me", get(auth::me))
        .route("/api/v1/auth/mfa/setup", post(mfa::setup))
        .route("/api/v1/auth/mfa/enable", post(mfa::enable))
        .route("/api/v1/auth/mfa/disable", post(mfa::disable))
        .route("/api/v1/cards", get(cards::list).post(cards::create))
        .route("/api/v1/cards/:id", get(cards::one).put(cards::update).delete(cards::remove))
        .route("/api/v1/cards/:id/activate", post(cards::activate))
        .route("/api/v1/cards/:id/deactivate", post(cards::deactivate))
        .route("/api/v1/transactions", get(tx::list).post(tx::create))
        .route("/api/v1/transactions/summary", get(tx::summary))
        .route("/api/v1/wallet", get(wallet::balance))
        .route("/api/v1/wallet/transfers", get(wallet::history).post(wallet::send))
        .route("/api/v1/wallet/pin", get(wallet::has_pin).put(wallet::set_pin))
        .route("/api/v1/approvals", get(admin::my_approvals).post(admin::request_approval))
        .route("/api/v1/cards/:id/limit", get(admin::get_limit))
        .route("/api/v1/admin/users", get(admin::users))
        .route("/api/v1/admin/users/:id/role", axum::routing::put(admin::set_role))
        .route("/api/v1/admin/cards/:id/limit", axum::routing::put(admin::set_limit))
        .route("/api/v1/admin/approvals", get(admin::approvals))
        .route("/api/v1/admin/approvals/:id/approve", post(admin::approve))
        .route("/api/v1/admin/approvals/:id/reject", post(admin::reject))
        .route("/api/v1/admin/audit-logs", get(admin::audit_logs))
        .route("/api/v1/admin/security-events", get(admin::security_events))
        .route("/api/v1/admin/metrics", get(admin::metrics))
        .route("/api/v1/admin/risk-alerts", get(admin::risk_alerts))
        .route("/api/v1/admin/risk-alerts/:id", axum::routing::put(admin::update_alert))
        .route("/api/v1/wallet/statements", get(wallet::statement))
        .route("/api/v1/auth/password/change", post(account::change_password))
        .route("/api/v1/notifications", get(account::notifications))
        .route("/api/v1/notifications/read-all", post(account::read_all))
        .route("/api/v1/notifications/:id/read", post(account::read_one))
        .route("/api/v1/wallet/profile", get(wallet::profile).put(wallet::set_profile))
        .route("/api/v1/wallet/recipients/resolve", post(wallet::resolve))
        .route("/api/v1/auth/activity", get(rest::activity))
        .route("/api/v1/wallet/sessions", get(rest::sessions))
        .route("/api/v1/wallet/sessions/:id", axum::routing::delete(rest::revoke_session))
        .route("/api/v1/wallet/limits", get(rest::limits))
        .route("/api/v1/wallet/disputes", get(rest::my_disputes).post(rest::dispute))
        .route("/api/v1/wallet/transfers/:id/receipt", get(wallet::receipt))
        .route("/api/v1/wallet/merchant/me", get(rest::merchant_me))
        .route("/api/v1/wallet/merchant/register", post(rest::register_merchant))
        .route("/api/v1/wallet/merchant/resolve", post(rest::resolve_merchant))
        .route("/api/v1/wallet/merchant/pay", post(rest::pay_merchant))
        .route("/api/v1/transactions/trend", get(rest::trend))
        .route("/api/v1/transactions/report", get(rest::report))
        .route("/api/v1/transactions/:id", get(rest::transaction))
        .route("/api/v1/admin/wallets/:id/limits", axum::routing::put(rest::set_limits))
        .route("/api/v1/admin/wallets/:id/freeze", axum::routing::put(rest::freeze))
        .route("/api/v1/admin/wallets/:id/unfreeze", axum::routing::put(rest::unfreeze))
        .route("/api/v1/admin/wallet/disputes", get(rest::all_disputes))
        .route("/api/v1/admin/wallet/disputes/:id", axum::routing::put(rest::review_dispute))
        .route("/api/v1/admin/wallet/risk-events", get(rest::risk_events))
        .route("/api/v1/admin/wallet/reconciliation", get(rest::reconcile))
        .route("/api/v1/admin/wallet/transfers/:id/reverse", post(rest::reverse))
        .layer(middleware::from_fn(headers))
        .with_state(app);
    let port = env::var("PORT").unwrap_or_else(|_| "8080".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    println!("Cardspace (Rust) listening on :{port}");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
