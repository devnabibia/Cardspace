use crate::{auth::User, *};
use axum::extract::ConnectInfo;
use chrono::{DateTime, Utc};

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Change {
    current_password: String,
    new_password: String,
}

pub async fn change_password(State(a): S, ConnectInfo(addr): ConnectInfo<SocketAddr>, User(u): User, b: Bytes) -> R {
    let i: Change = body(&b)?;
    if !(10..=72).contains(&i.new_password.len()) {
        return Err(err(400, "new password must be 10–72 characters"));
    }
    if i.current_password == i.new_password {
        return Err(err(400, "new password must be different from your current password"));
    }
    let (hash, email): (String, String) = sqlx::query_as("SELECT password_hash,email FROM users WHERE id=?")
        .bind(u)
        .fetch_one(&a.db)
        .await?;
    if !bcrypt::verify(&i.current_password, &hash).unwrap_or(false) {
        return Err(err(401, "current password is incorrect"));
    }
    let new = bcrypt::hash(&i.new_password, 10).map_err(|_| err(500, "could not secure new password"))?;
    let mut t = a.db.begin().await?;
    sqlx::query("UPDATE users SET password_hash=?,token_version=token_version+1 WHERE id=?")
        .bind(new)
        .bind(u)
        .execute(&mut *t)
        .await?;
    sqlx::query("UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP() WHERE user_id=? AND revoked_at IS NULL")
        .bind(u)
        .execute(&mut *t)
        .await?;
    sqlx::query("INSERT INTO security_events(email,ip_address,event_type) VALUES(?,?,'PASSWORD_CHANGED')")
        .bind(email)
        .bind(addr.to_string())
        .execute(&mut *t)
        .await?;
    t.commit().await?;
    reply(
        200,
        json!({"status": "password_changed", "message": "Password changed. All devices have been signed out; sign in again."}),
    )
}
#[derive(serde::Serialize, sqlx::FromRow)]
struct Note {
    id: i64,
    kind: String,
    title: String,
    message: String,
    reference: String,
    read_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

pub async fn notifications(State(a): S, User(u): User) -> R {
    let unread: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notifications WHERE user_id=? AND read_at IS NULL")
        .bind(u)
        .fetch_one(&a.db)
        .await?;
    let items: Vec<Note> = sqlx::query_as("SELECT id,kind,title,message,reference,read_at,created_at FROM notifications WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 50").bind(u).fetch_all(&a.db).await?;
    reply(200, json!({"items": items, "unread_count": unread}))
}
pub async fn read_one(State(a): S, User(u): User, Id(id): Id) -> R {
    // sqlx reports matched rows, so re-reading an already read notification still succeeds.
    let n = sqlx::query("UPDATE notifications SET read_at=COALESCE(read_at,UTC_TIMESTAMP()) WHERE id=? AND user_id=?")
        .bind(id)
        .bind(u)
        .execute(&a.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(err(404, "notification not found"));
    }
    reply(200, json!({"status": "read"}))
}
pub async fn read_all(State(a): S, User(u): User) -> R {
    sqlx::query("UPDATE notifications SET read_at=UTC_TIMESTAMP() WHERE user_id=? AND read_at IS NULL")
        .bind(u)
        .execute(&a.db)
        .await?;
    reply(200, json!({"status": "read"}))
}
