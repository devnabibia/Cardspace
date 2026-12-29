use crate::{auth::User, *};
use axum::{extract::Query, http::HeaderMap};
use chrono::{DateTime, NaiveDate, Utc};

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct Tx {
    id: i64,
    card_id: i64,
    amount: i64,
    description: String,
    #[serde(rename = "date_created")]
    created_at: DateTime<Utc>,
}

pub async fn list(State(a): S, User(u): User, Query(q): Query<HashMap<String, String>>) -> R {
    let date = |k: &str| {
        q.get(k)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(|v| {
                NaiveDate::parse_from_str(v, "%Y-%m-%d")
                    .map_err(|_| err(400, &format!("{k} must use YYYY-MM-DD format")))
            })
            .transpose()
    };
    let (from, to) = (date("from")?, date("to")?);
    if matches!((from, to), (Some(f), Some(t)) if f > t) {
        return Err(err(400, "from date must not be after to date"));
    }
    let word = q
        .get("keyword")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(|v| format!("%{v}%"));
    let rows: Vec<Tx> = sqlx::query_as("SELECT t.id,t.card_id,t.amount,t.description,t.created_at FROM transactions t JOIN cards c ON c.id=t.card_id WHERE c.user_id=? AND (? IS NULL OR t.description LIKE ?) AND (? IS NULL OR t.created_at>=?) AND (? IS NULL OR t.created_at<DATE_ADD(?, INTERVAL 1 DAY)) ORDER BY t.created_at DESC LIMIT 500")
        .bind(u).bind(&word).bind(&word).bind(from).bind(from).bind(to).bind(to).fetch_all(&a.db).await?;
    reply(200, rows)
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Input {
    card_id: i64,
    amount: i64,
    description: String,
}

pub async fn create(State(a): S, User(u): User, h: HeaderMap, b: Bytes) -> R {
    let i: Input = body(&b)?;
    let text = i.description.trim();
    let key = h
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty());
    if key.is_some_and(|k| !(8..=128).contains(&k.len())) {
        return Err(err(400, "Idempotency-Key must contain 8 to 128 characters"));
    }
    if i.card_id < 1 || i.amount <= 0 || text.is_empty() || text.len() > 200 {
        return Err(err(400, "card_id, positive amount and description are required"));
    }
    let exceeded = "spending limit exceeded; request sent for administrator approval";
    let mut t = a.db.begin().await?;
    // Locking the card first serializes concurrent spends, so a limit cannot be overshot.
    let status: String = sqlx::query_scalar("SELECT status FROM cards WHERE id=? AND user_id=? FOR UPDATE")
        .bind(i.card_id)
        .bind(u)
        .fetch_optional(&mut *t)
        .await?
        .ok_or_else(|| err(404, "card not found"))?;
    if let Some(k) = key {
        let saved: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
            "SELECT transaction_id,approval_id FROM transaction_idempotency WHERE user_id=? AND idempotency_key=?",
        )
        .bind(u)
        .bind(k)
        .fetch_optional(&mut *t)
        .await?;
        if let Some((tid, aid)) = saved {
            if let Some(tid) = tid {
                return reply(200, load(&mut t, tid).await?);
            }
            let s: String = sqlx::query_scalar("SELECT status FROM approval_requests WHERE id=? AND user_id=?")
                .bind(aid)
                .bind(u)
                .fetch_one(&mut *t)
                .await?;
            return reply(202, json!({"approval_id": aid, "status": s, "message": exceeded}));
        }
    }
    if status != "ACTIVE" {
        return Err(err(409, "card is not active"));
    }
    let cap: Option<(i64, String)> = sqlx::query_as("SELECT limit_amount,period FROM card_limits WHERE card_id=?")
        .bind(i.card_id)
        .fetch_optional(&mut *t)
        .await?;
    if let Some((max, period)) = cap {
        let since = if period == "MONTHLY" {
            "DATE_FORMAT(UTC_DATE(),'%Y-%m-01')"
        } else {
            "UTC_DATE()"
        };
        let spent: i64 = sqlx::query_scalar(&format!(
            "SELECT CAST(COALESCE(SUM(amount),0) AS SIGNED) FROM transactions WHERE card_id=? AND created_at>={since}"
        ))
        .bind(i.card_id)
        .fetch_one(&mut *t)
        .await?;
        if i.amount > max.saturating_sub(spent) {
            let aid = sqlx::query("INSERT INTO approval_requests(user_id,card_id,amount,description) VALUES(?,?,?,?)")
                .bind(u)
                .bind(i.card_id)
                .bind(i.amount)
                .bind(text)
                .execute(&mut *t)
                .await?
                .last_insert_id() as i64;
            if let Some(k) = key {
                sqlx::query("INSERT INTO transaction_idempotency(user_id,idempotency_key,approval_id) VALUES(?,?,?)")
                    .bind(u)
                    .bind(k)
                    .bind(aid)
                    .execute(&mut *t)
                    .await?;
            }
            sqlx::query("INSERT INTO risk_alerts(user_id,card_id,approval_id,alert_type,severity,message) VALUES(?,?,?,'SPENDING_LIMIT_EXCEEDED','HIGH',?)").bind(u).bind(i.card_id).bind(aid)
                .bind(format!("Attempted spend of {} exceeds the {} card limit", i.amount, period.to_lowercase())).execute(&mut *t).await?;
            t.commit().await?;
            audit(
                &a,
                u,
                "SPENDING_LIMIT_EXCEPTION_REQUESTED",
                "APPROVAL",
                aid,
                json!({"card_id": i.card_id, "limit": max, "spent": spent, "requested": i.amount}),
            )
            .await;
            return reply(
                202,
                json!({"approval_id": aid, "status": "PENDING", "message": exceeded}),
            );
        }
    }
    let id = sqlx::query("INSERT INTO transactions(card_id,amount,description) VALUES(?,?,?)")
        .bind(i.card_id)
        .bind(i.amount)
        .bind(text)
        .execute(&mut *t)
        .await?
        .last_insert_id() as i64;
    if let Some(k) = key {
        sqlx::query("INSERT INTO transaction_idempotency(user_id,idempotency_key,transaction_id) VALUES(?,?,?)")
            .bind(u)
            .bind(k)
            .bind(id)
            .execute(&mut *t)
            .await?;
    }
    let created = load(&mut t, id).await?;
    t.commit().await?;
    audit(
        &a,
        u,
        "TRANSACTION_CREATED",
        "TRANSACTION",
        id,
        json!({"card_id": i.card_id, "amount": i.amount}),
    )
    .await;
    reply(201, created)
}
async fn load(c: &mut sqlx::MySqlConnection, id: i64) -> R<Tx> {
    Ok(
        sqlx::query_as("SELECT id,card_id,amount,description,created_at FROM transactions WHERE id=?")
            .bind(id)
            .fetch_one(c)
            .await?,
    )
}
pub async fn summary(State(a): S, User(u): User) -> R {
    let (ac, at, pc, pt): (i64, i64, i64, i64) = sqlx::query_as("SELECT CAST(COALESCE(SUM(c.status='ACTIVE'),0) AS SIGNED),CAST(COALESCE(SUM(IF(c.status='ACTIVE',t.total,0)),0) AS SIGNED),CAST(COALESCE(SUM(c.status='PASSIVE'),0) AS SIGNED),CAST(COALESCE(SUM(IF(c.status='PASSIVE',t.total,0)),0) AS SIGNED) FROM cards c LEFT JOIN (SELECT card_id,SUM(amount) total FROM transactions GROUP BY card_id) t ON t.card_id=c.id WHERE c.user_id=?")
        .bind(u).fetch_one(&a.db).await?;
    reply(
        200,
        json!({"active_card_count": ac, "active_card_total_spending": at, "passive_card_count": pc, "passive_card_total_spending": pt}),
    )
}
