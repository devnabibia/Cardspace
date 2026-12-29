use crate::{auth::User, *};
use axum::{async_trait, extract::FromRequestParts, http::request::Parts};
use chrono::{DateTime, Utc};

/// A signed-in user whose role is ADMIN, checked on every request.
pub struct Admin(pub i64);
#[async_trait]
impl FromRequestParts<Arc<App>> for Admin {
    type Rejection = Error;
    async fn from_request_parts(p: &mut Parts, a: &Arc<App>) -> R<Self> {
        let User(id) = User::from_request_parts(p, a).await?;
        let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id=?")
            .bind(id)
            .fetch_one(&a.db)
            .await?;
        if role == "ADMIN" {
            Ok(Admin(id))
        } else {
            Err(err(403, "administrator role required"))
        }
    }
}
macro_rules! rows {
    ($handler:ident, $who:ident, $name:ident { $($f:ident: $t:ty),* }, $sql:expr $(, $bind:ident)?) => {
        #[derive(serde::Serialize, sqlx::FromRow)]
        struct $name { $($f: $t),* }
        pub async fn $handler(State(a): S, $who(_id): $who) -> R {
            let out: Vec<$name> = sqlx::query_as($sql)$(.bind({ let $bind = _id; $bind }))?.fetch_all(&a.db).await?;
            reply(200, out)
        }
    };
}
rows!(my_approvals, User, Mine { id: i64, card_id: i64, amount: i64, description: String, status: String, requested_at: DateTime<Utc>, review_note: String },
    "SELECT id,card_id,amount,description,status,requested_at,review_note FROM approval_requests WHERE user_id=? ORDER BY requested_at DESC LIMIT 200", u);
rows!(approvals, Admin, Approval { id: i64, user_id: i64, card_id: i64, amount: i64, description: String, status: String, requested_at: DateTime<Utc> },
    "SELECT id,user_id,card_id,amount,description,status,requested_at FROM approval_requests ORDER BY (status='PENDING') DESC,requested_at DESC LIMIT 500");
rows!(users, Admin, Account { id: i64, email: String, role: String, date_created: DateTime<Utc>, date_modified: DateTime<Utc> },
    "SELECT id,email,role,created_at date_created,updated_at date_modified FROM users ORDER BY id DESC LIMIT 500");
rows!(risk_alerts, Admin, Alert { id: i64, user_id: i64, card_id: i64, approval_id: Option<i64>, alert_type: String, severity: String, message: String, status: String, created_at: DateTime<Utc> },
    "SELECT id,user_id,card_id,approval_id,alert_type,severity,message,status,created_at FROM risk_alerts ORDER BY (status='OPEN') DESC,created_at DESC LIMIT 500");
rows!(audit_logs, Admin, Log { id: i64, actor_user_id: Option<i64>, action: String, entity_type: String, entity_id: i64, details: String, ip_address: String, created_at: DateTime<Utc> },
    "SELECT id,actor_user_id,action,entity_type,entity_id,CAST(COALESCE(details,JSON_OBJECT()) AS CHAR) details,ip_address,created_at FROM audit_logs ORDER BY created_at DESC LIMIT 500");
rows!(security_events, Admin, Event { id: i64, email: String, ip_address: String, event_type: String, created_at: DateTime<Utc> },
    "SELECT id,email,ip_address,event_type,created_at FROM security_events ORDER BY id DESC LIMIT 100");

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Note {
    #[serde(default)]
    note: String,
}

async fn review(a: &App, admin: i64, id: i64, b: &Bytes, decision: &str) -> R {
    let note = if b.is_empty() { Note::default() } else { body(b)? };
    let note = note.note.trim();
    if note.len() > 500 {
        return Err(err(400, "note must be at most 500 characters"));
    }
    let mut t = a.db.begin().await?;
    // The row lock means two reviewers cannot both post the transaction.
    let (user, card, amount, description, status): (i64, i64, i64, String, String) =
        sqlx::query_as("SELECT user_id,card_id,amount,description,status FROM approval_requests WHERE id=? FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *t)
            .await?
            .ok_or_else(|| err(404, "approval request not found"))?;
    if status != "PENDING" {
        return Err(err(409, "approval request has already been reviewed"));
    }
    if decision == "APPROVED" {
        let state: Option<String> = sqlx::query_scalar("SELECT status FROM cards WHERE id=? AND user_id=? FOR UPDATE")
            .bind(card)
            .bind(user)
            .fetch_optional(&mut *t)
            .await?;
        if state.as_deref() != Some("ACTIVE") {
            return Err(err(409, "card is no longer active"));
        }
        sqlx::query("INSERT INTO transactions(card_id,amount,description) VALUES(?,?,?)")
            .bind(card)
            .bind(amount)
            .bind(description)
            .execute(&mut *t)
            .await?;
    }
    sqlx::query(
        "UPDATE approval_requests SET status=?,reviewed_by=?,review_note=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?",
    )
    .bind(decision)
    .bind(admin)
    .bind(note)
    .bind(id)
    .execute(&mut *t)
    .await?;
    t.commit().await?;
    audit(
        a,
        admin,
        &format!("APPROVAL_{decision}"),
        "APPROVAL",
        id,
        json!({"note": note}),
    )
    .await;
    reply(200, json!({"approval_id": id, "status": decision}))
}
pub async fn approve(State(a): S, Admin(u): Admin, Id(id): Id, b: Bytes) -> R {
    review(&a, u, id, &b, "APPROVED").await
}
pub async fn reject(State(a): S, Admin(u): Admin, Id(id): Id, b: Bytes) -> R {
    review(&a, u, id, &b, "REJECTED").await
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Request {
    card_id: i64,
    amount: i64,
    description: String,
}
pub async fn request_approval(State(a): S, User(u): User, b: Bytes) -> R {
    let i: Request = body(&b)?;
    let text = i.description.trim();
    if i.card_id < 1 || i.amount <= 0 || text.is_empty() || text.len() > 200 {
        return Err(err(400, "card_id, positive amount and description are required"));
    }
    let status: String = sqlx::query_scalar("SELECT status FROM cards WHERE id=? AND user_id=?")
        .bind(i.card_id)
        .bind(u)
        .fetch_optional(&a.db)
        .await?
        .ok_or_else(|| err(404, "card not found"))?;
    if status != "ACTIVE" {
        return Err(err(409, "card must be active to request approval"));
    }
    let id = sqlx::query("INSERT INTO approval_requests(user_id,card_id,amount,description) VALUES(?,?,?,?)")
        .bind(u)
        .bind(i.card_id)
        .bind(i.amount)
        .bind(text)
        .execute(&a.db)
        .await?
        .last_insert_id() as i64;
    audit(
        &a,
        u,
        "APPROVAL_REQUESTED",
        "APPROVAL",
        id,
        json!({"card_id": i.card_id, "amount": i.amount}),
    )
    .await;
    let threshold: i64 = std::env::var("RISK_ALERT_THRESHOLD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    if threshold > 0 && i.amount >= threshold {
        sqlx::query("INSERT INTO risk_alerts(user_id,card_id,approval_id,alert_type,severity,message) VALUES(?,?,?,'HIGH_VALUE_REQUEST','HIGH',?)").bind(u).bind(i.card_id).bind(id)
            .bind(format!("High-value request of {} requires review", i.amount)).execute(&a.db).await?;
    }
    reply(
        202,
        json!({"approval_id": id, "status": "PENDING", "message": "request submitted for administrator review"}),
    )
}
async fn exists(a: &App, sql: &str, id: i64) -> R<bool> {
    Ok(sqlx::query_scalar::<_, i64>(sql)
        .bind(id)
        .fetch_optional(&a.db)
        .await?
        .is_some())
}

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Role {
    role: String,
}
pub async fn set_role(State(a): S, Admin(u): Admin, Id(id): Id, b: Bytes) -> R {
    let role = body::<Role>(&b)?.role.trim().to_uppercase();
    if role != "ADMIN" && role != "USER" {
        return Err(err(400, "role must be ADMIN or USER"));
    }
    if id == u && role != "ADMIN" {
        return Err(err(409, "you cannot remove your own administrator access"));
    }
    if !exists(&a, "SELECT 1 FROM users WHERE id=?", id).await? {
        return Err(err(404, "user not found"));
    }
    sqlx::query("UPDATE users SET role=? WHERE id=?")
        .bind(&role)
        .bind(id)
        .execute(&a.db)
        .await?;
    audit(&a, u, "USER_ROLE_UPDATED", "USER", id, json!({"role": role})).await;
    reply(200, json!({"user_id": id, "role": role}))
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Limit {
    limit_amount: i64,
    period: String,
}
pub async fn set_limit(State(a): S, Admin(u): Admin, Id(id): Id, b: Bytes) -> R {
    let i: Limit = body(&b)?;
    let period = i.period.trim().to_uppercase();
    if i.limit_amount <= 0 || (period != "DAILY" && period != "MONTHLY") {
        return Err(err(
            400,
            "positive limit_amount and DAILY or MONTHLY period are required",
        ));
    }
    if !exists(&a, "SELECT 1 FROM cards WHERE id=?", id).await? {
        return Err(err(404, "card not found"));
    }
    sqlx::query("INSERT INTO card_limits(card_id,limit_amount,period,created_by) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE limit_amount=VALUES(limit_amount),period=VALUES(period),created_by=VALUES(created_by)")
        .bind(id).bind(i.limit_amount).bind(&period).bind(u).execute(&a.db).await?;
    audit(
        &a,
        u,
        "CARD_LIMIT_SET",
        "CARD",
        id,
        json!({"limit_amount": i.limit_amount, "period": period}),
    )
    .await;
    reply(
        200,
        json!({"card_id": id, "limit_amount": i.limit_amount, "period": period}),
    )
}
pub async fn get_limit(State(a): S, User(u): User, Id(id): Id) -> R {
    let owned: Option<i64> = sqlx::query_scalar("SELECT id FROM cards WHERE id=? AND user_id=?")
        .bind(id)
        .bind(u)
        .fetch_optional(&a.db)
        .await?;
    if owned.is_none() {
        return Err(err(404, "card not found"));
    }
    let row: Option<(i64, String)> = sqlx::query_as("SELECT limit_amount,period FROM card_limits WHERE card_id=?")
        .bind(id)
        .fetch_optional(&a.db)
        .await?;
    let (amount, period) = row.unzip();
    reply(200, json!({"card_id": id, "limit_amount": amount, "period": period}))
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Status {
    status: String,
}
pub async fn update_alert(State(a): S, Admin(u): Admin, Id(id): Id, b: Bytes) -> R {
    let status = body::<Status>(&b)?.status.trim().to_uppercase();
    if status != "REVIEWED" && status != "DISMISSED" {
        return Err(err(400, "status must be REVIEWED or DISMISSED"));
    }
    if !exists(&a, "SELECT 1 FROM risk_alerts WHERE id=?", id).await? {
        return Err(err(404, "risk alert not found"));
    }
    sqlx::query("UPDATE risk_alerts SET status=? WHERE id=?")
        .bind(&status)
        .bind(id)
        .execute(&a.db)
        .await?;
    audit(
        &a,
        u,
        &format!("RISK_ALERT_{status}"),
        "RISK_ALERT",
        id,
        json!({"status": status}),
    )
    .await;
    reply(200, json!({"alert_id": id, "status": status}))
}
pub async fn metrics(State(a): S, Admin(_): Admin) -> R {
    let started = Instant::now();
    let (users, cards, txs, pending, open): (i64, i64, i64, i64, i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM users),(SELECT COUNT(*) FROM cards),(SELECT COUNT(*) FROM transactions),(SELECT COUNT(*) FROM approval_requests WHERE status='PENDING'),(SELECT COUNT(*) FROM risk_alerts WHERE status='OPEN')")
        .fetch_one(&a.db).await?;
    reply(
        200,
        json!({"status": "healthy", "database": "connected", "registered_users": users, "cards": cards, "transactions": txs, "pending_approvals": pending, "open_risk_alerts": open,
        "database_check_ms": started.elapsed().as_millis() as u64, "observed_at": chrono::Utc::now()}),
    )
}
