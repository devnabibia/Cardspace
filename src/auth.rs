use crate::*;
use axum::{
    async_trait,
    extract::{ConnectInfo, FromRequestParts},
    http::{request::Parts, HeaderMap},
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Claims {
    user_id: i64,
    token_version: i64,
    #[serde(default)]
    session_id: String,
    exp: i64,
    iat: i64,
    iss: String,
}
pub struct User(pub i64);

#[async_trait]
impl FromRequestParts<Arc<App>> for User {
    type Rejection = Error;
    async fn from_request_parts(p: &mut Parts, a: &Arc<App>) -> R<Self> {
        let token = p
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| err(401, "bearer token required"))?;
        let c = decode::<Claims>(
            token.trim(),
            &DecodingKey::from_secret(a.key.as_bytes()),
            &Validation::default(),
        )
        .map_err(|_| err(401, "invalid or expired token"))?
        .claims;
        if c.user_id < 1 {
            return Err(err(401, "invalid token claims"));
        }
        let version: Option<i64> = sqlx::query_scalar("SELECT token_version FROM users WHERE id=?")
            .bind(c.user_id)
            .fetch_optional(&a.db)
            .await?;
        if version != Some(c.token_version) {
            return Err(err(401, "session has been revoked; sign in again"));
        }
        let active: Option<i64> = sqlx::query_scalar("SELECT 1 FROM login_sessions WHERE session_id=? AND user_id=? AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP()")
            .bind(&c.session_id).bind(c.user_id).fetch_optional(&a.db).await?;
        if active.is_none() {
            return Err(err(
                401,
                "this device session has been revoked or expired; sign in again",
            ));
        }
        sqlx::query("UPDATE login_sessions SET last_seen_at=UTC_TIMESTAMP() WHERE session_id=?")
            .bind(&c.session_id)
            .execute(&a.db)
            .await?;
        Ok(User(c.user_id))
    }
}
pub fn valid_email(email: &str) -> bool {
    email
        .split_once('@')
        .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty() && !d.contains('@'))
        && !email.contains(|c: char| c.is_whitespace() || "<>,;:()[]\\\"".contains(c))
}
async fn token(a: &App, id: i64, addr: SocketAddr, h: &HeaderMap) -> R<String> {
    let version: i64 = sqlx::query_scalar("SELECT token_version FROM users WHERE id=?")
        .bind(id)
        .fetch_one(&a.db)
        .await?;
    let session: String = rand::random::<[u8; 32]>().iter().map(|b| format!("{b:02x}")).collect();
    let now = chrono::Utc::now();
    let exp = now + chrono::Duration::hours(24);
    sqlx::query("INSERT INTO login_sessions(session_id,user_id,user_agent,ip_address,expires_at) VALUES(?,?,?,?,?)")
        .bind(&session)
        .bind(id)
        .bind(
            h.get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .chars()
                .take(255)
                .collect::<String>(),
        )
        .bind(addr.to_string())
        .bind(exp)
        .execute(&a.db)
        .await?;
    let c = Claims {
        user_id: id,
        token_version: version,
        session_id: session,
        exp: exp.timestamp(),
        iat: now.timestamp(),
        iss: "card-application".into(),
    };
    encode(&Header::default(), &c, &EncodingKey::from_secret(a.key.as_bytes()))
        .map_err(|_| err(500, "could not create session"))
}
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Creds {
    email: String,
    password: String,
    #[serde(default, rename = "mfa_code")]
    mfa: String,
}

pub async fn register(State(a): S, ConnectInfo(addr): ConnectInfo<SocketAddr>, h: HeaderMap, b: Bytes) -> R {
    let c: Creds = body(&b)?;
    let email = c.email.trim().to_lowercase();
    if !valid_email(&email) || email.len() > 190 || !(8..=72).contains(&c.password.len()) {
        return Err(err(400, "valid email and password of 8–72 characters are required"));
    }
    let hash = bcrypt::hash(&c.password, 10).map_err(|_| err(500, "could not secure password"))?;
    let mut t = a.db.begin().await?;
    let id = sqlx::query("INSERT INTO users(email,password_hash) VALUES(?,?)")
        .bind(&email)
        .bind(hash)
        .execute(&mut *t)
        .await
        .map_err(|_| err(409, "an account with this email already exists"))?
        .last_insert_id() as i64;
    sqlx::query("INSERT INTO cards(label,card_no,status,user_id) VALUES('SYSTEM CARD',?,'PASSIVE',?)")
        .bind(format!("SYS-{id:010}"))
        .bind(id)
        .execute(&mut *t)
        .await?;
    t.commit().await?;
    let now = chrono::Utc::now();
    reply(
        201,
        json!({"user":{"id":id,"email":email,"role":"USER","date_created":now,"date_modified":now,"mfa_enabled":false},"access_token":token(&a, id, addr, &h).await?,"token_type":"bearer"}),
    )
}
pub async fn login(State(a): S, ConnectInfo(addr): ConnectInfo<SocketAddr>, h: HeaderMap, b: Bytes) -> R {
    let c: Creds = body(&b)?;
    let email = c.email.trim().to_lowercase();
    let row: Option<(i64, String, String, bool)> =
        sqlx::query_as("SELECT id,password_hash,role,mfa_enabled FROM users WHERE email=?")
            .bind(&email)
            .fetch_optional(&a.db)
            .await?;
    let found = row.filter(|r| bcrypt::verify(&c.password, &r.1).unwrap_or(false));
    if found.is_none() {
        sqlx::query("INSERT INTO security_events(email,ip_address,event_type) VALUES(?,?,'LOGIN_FAILED')")
            .bind(&email)
            .bind(addr.to_string())
            .execute(&a.db)
            .await?;
    }
    let (id, _, role, mfa) = found.ok_or_else(|| err(401, "invalid email or password"))?;
    if mfa {
        if c.mfa.trim().is_empty() {
            return reply(200, json!({"mfa_required": true}));
        }
        let secret: Option<Vec<u8>> = sqlx::query_scalar("SELECT mfa_secret_enc FROM users WHERE id=?")
            .bind(id)
            .fetch_one(&a.db)
            .await?;
        let secret = secret.ok_or_else(|| err(401, "authenticator is not configured correctly; contact support"))?;
        if !crate::mfa::consume(&a, id, &secret, &c.mfa).await? {
            sqlx::query("INSERT INTO security_events(email,ip_address,event_type) VALUES(?,?,'LOGIN_MFA_FAILED')")
                .bind(&email)
                .bind(addr.to_string())
                .execute(&a.db)
                .await?;
            return Err(err(401, "authenticator code is invalid"));
        }
    }
    sqlx::query("INSERT INTO security_events(email,ip_address,event_type) VALUES(?,?,'LOGIN_SUCCESS')")
        .bind(&email)
        .bind(addr.to_string())
        .execute(&a.db)
        .await?;
    sqlx::query("UPDATE cards SET status='ACTIVE' WHERE user_id=? AND label='SYSTEM CARD'")
        .bind(id)
        .execute(&a.db)
        .await?;
    reply(
        200,
        json!({"access_token":token(&a, id, addr, &h).await?,"token_type":"bearer","role":role}),
    )
}
pub async fn logout(State(a): S, User(id): User) -> R {
    sqlx::query("UPDATE users SET token_version=token_version+1 WHERE id=?")
        .bind(id)
        .execute(&a.db)
        .await?;
    sqlx::query("UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL")
        .bind(id)
        .execute(&a.db)
        .await?;
    reply(
        200,
        json!({"status":"signed_out","message":"All active sessions have been revoked"}),
    )
}
pub async fn me(State(a): S, User(id): User) -> R {
    let (email, role, created, updated, mfa): (
        String,
        String,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        bool,
    ) = sqlx::query_as("SELECT email,role,created_at,updated_at,mfa_enabled FROM users WHERE id=?")
        .bind(id)
        .fetch_one(&a.db)
        .await?;
    reply(
        200,
        json!({"id":id,"email":email,"role":role,"date_created":created,"date_modified":updated,"mfa_enabled":mfa}),
    )
}
/// Session id of an already-authenticated request.
pub fn session_of(a: &App, h: &axum::http::HeaderMap) -> String {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(|t| {
            decode::<Claims>(
                t.trim(),
                &DecodingKey::from_secret(a.key.as_bytes()),
                &Validation::default(),
            )
            .ok()
        })
        .map(|d| d.claims.session_id)
        .unwrap_or_default()
}
