use crate::{admin::Admin, auth::User, *};
use axum::{
    extract::{Path, Query},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
type Time = DateTime<Utc>;

macro_rules! row { ($n:ident { $($f:ident: $t:ty),* }) => { #[derive(serde::Serialize, sqlx::FromRow)] struct $n { $($f: $t),* } } }
macro_rules! input { ($n:ident { $($f:ident: $t:ty),* }) => { #[derive(serde::Deserialize, Default)] #[serde(default, deny_unknown_fields)] struct $n { $($f: $t),* } } }

row!(Event {
    event_type: String,
    ip_address: String,
    created_at: Time
});
pub async fn activity(State(a): S, User(u): User) -> R {
    let v: Vec<Event> = sqlx::query_as("SELECT e.event_type,e.ip_address,e.created_at FROM security_events e JOIN users u ON u.email=e.email WHERE u.id=? ORDER BY e.id DESC LIMIT 20").bind(u).fetch_all(&a.db).await?;
    reply(200, v)
}
row!(Session {
    id: String,
    user_agent: String,
    ip_address: String,
    created_at: Time,
    last_seen_at: Time,
    expires_at: Time,
    revoked: bool,
    current: bool
});
pub async fn sessions(State(a): S, User(u): User, h: HeaderMap) -> R {
    let current = crate::auth::session_of(&a, &h);
    let v: Vec<Session> = sqlx::query_as("SELECT session_id id,user_agent,ip_address,created_at,last_seen_at,expires_at,revoked_at IS NOT NULL revoked,session_id=? current FROM login_sessions WHERE user_id=? ORDER BY last_seen_at DESC LIMIT 50")
        .bind(current).bind(u).fetch_all(&a.db).await?;
    reply(200, v)
}
pub async fn revoke_session(State(a): S, User(u): User, Path(id): Path<String>) -> R {
    let id = id.trim();
    if id.len() != 64 {
        return Err(err(400, "invalid session identifier"));
    }
    let n = sqlx::query(
        "UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP() WHERE session_id=? AND user_id=? AND revoked_at IS NULL",
    )
    .bind(id)
    .bind(u)
    .execute(&a.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(err(404, "active device session not found"));
    }
    reply(200, json!({"status": "revoked"}))
}
row!(Detail {
    id: i64,
    card_id: i64,
    amount: i64,
    description: String,
    date_created: Time,
    card_label: String,
    card_no: String
});
pub async fn transaction(State(a): S, User(u): User, Id(id): Id) -> R {
    let v: Option<Detail> = sqlx::query_as("SELECT t.id,t.card_id,t.amount,t.description,t.created_at date_created,c.label card_label,c.card_no FROM transactions t JOIN cards c ON c.id=t.card_id WHERE t.id=? AND c.user_id=?").bind(id).bind(u).fetch_optional(&a.db).await?;
    reply(200, v.ok_or_else(|| err(404, "transaction not found"))?)
}
async fn daily(a: &App, u: i64, from: NaiveDate, to: NaiveDate) -> R<Vec<(NaiveDate, i64, i64)>> {
    let found: Vec<(NaiveDate, i64, i64)> = sqlx::query_as("SELECT DATE(t.created_at) d,COUNT(*),CAST(SUM(t.amount) AS SIGNED) FROM transactions t JOIN cards c ON c.id=t.card_id WHERE c.user_id=? AND t.created_at>=? AND t.created_at<DATE_ADD(?, INTERVAL 1 DAY) GROUP BY d")
        .bind(u).bind(from).bind(to).fetch_all(&a.db).await?;
    Ok(from
        .iter_days()
        .take_while(|d| *d <= to)
        .map(|d| found.iter().find(|x| x.0 == d).copied().unwrap_or((d, 0, 0)))
        .collect())
}
pub async fn trend(State(a): S, User(u): User) -> R {
    let to = Utc::now().date_naive();
    let out: Vec<_> = daily(&a, u, to - chrono::Duration::days(6), to)
        .await?
        .into_iter()
        .map(|(d, _, sum)| json!({"date": d.to_string(), "label": d.format("%a").to_string(), "amount": sum}))
        .collect();
    reply(200, out)
}
row!(ByCard {
    card_id: i64,
    card_label: String,
    card_no: String,
    transaction_count: i64,
    total_amount: i64
});
pub async fn report(State(a): S, User(u): User, Query(q): Query<HashMap<String, String>>) -> R {
    let date = |k: &str, or: NaiveDate| {
        q.get(k).filter(|v| !v.is_empty()).map_or(Ok(or), |v| {
            NaiveDate::parse_from_str(v, "%Y-%m-%d").map_err(|_| err(400, &format!("{k} must use YYYY-MM-DD format")))
        })
    };
    let today = Utc::now().date_naive();
    let (from, to) = (date("from", today - chrono::Duration::days(29))?, date("to", today)?);
    if from > to {
        return Err(err(400, "from date must not be after to date"));
    }
    if (to - from).num_days() > 366 {
        return Err(err(400, "report range cannot exceed 367 calendar days"));
    }
    let cards: Vec<ByCard> = sqlx::query_as("SELECT c.id card_id,c.label card_label,c.card_no,COUNT(t.id) transaction_count,CAST(COALESCE(SUM(t.amount),0) AS SIGNED) total_amount FROM cards c LEFT JOIN transactions t ON t.card_id=c.id AND t.created_at>=? AND t.created_at<DATE_ADD(?, INTERVAL 1 DAY) WHERE c.user_id=? GROUP BY c.id,c.label,c.card_no ORDER BY total_amount DESC,c.id")
        .bind(from).bind(to).bind(u).fetch_all(&a.db).await?;
    let days = daily(&a, u, from, to).await?;
    let (count, total) = days.iter().fold((0, 0), |s, d| (s.0 + d.1, s.1 + d.2));
    let by_day: Vec<_> = days
        .iter()
        .map(|d| json!({"date": d.0.to_string(), "transaction_count": d.1, "total_amount": d.2}))
        .collect();
    reply(
        200,
        json!({"from": from.to_string(), "to": to.to_string(), "transaction_count": count, "total_amount": total, "by_card": cards, "by_day": by_day}),
    )
}
// Wallet limits, freeze, receipts and disputes
pub async fn limits(State(a): S, User(u): User) -> R {
    let v: Option<(i64, i64, i64)> =
        sqlx::query_as("SELECT per_transfer_limit,daily_limit,weekly_limit FROM wallet_limits WHERE user_id=?")
            .bind(u)
            .fetch_optional(&a.db)
            .await?;
    let (p, d, w) = v.unwrap_or((70_000, 150_000, 500_000));
    reply(
        200,
        json!({"per_transfer_limit": p, "daily_limit": d, "weekly_limit": w}),
    )
}
input!(Limits {
    per_transfer_limit: i64,
    daily_limit: i64,
    weekly_limit: i64
});
pub async fn set_limits(State(a): S, Admin(admin): Admin, Id(id): Id, b: Bytes) -> R {
    let i: Limits = body(&b)?;
    let (p, d, w) = (i.per_transfer_limit, i.daily_limit, i.weekly_limit);
    if !(1..=70_000).contains(&p) || d < p || w < d || w > 50_000_000 {
        return Err(err(
            400,
            "limits must satisfy 1 <= per-transfer <= daily <= weekly <= 50,000,000 KES",
        ));
    }
    sqlx::query("INSERT INTO wallet_limits(user_id,per_transfer_limit,daily_limit,weekly_limit,updated_by) VALUES(?,?,?,?,?) ON DUPLICATE KEY UPDATE per_transfer_limit=VALUES(per_transfer_limit),daily_limit=VALUES(daily_limit),weekly_limit=VALUES(weekly_limit),updated_by=VALUES(updated_by)")
        .bind(id).bind(p).bind(d).bind(w).bind(admin).execute(&a.db).await.map_err(|_| err(500, "could not update wallet limits"))?;
    audit(
        &a,
        admin,
        "WALLET_LIMITS_UPDATED",
        "USER",
        id,
        json!({"per_transfer": p, "daily": d, "weekly": w}),
    )
    .await;
    reply(
        200,
        json!({"user_id": id, "per_transfer_limit": p, "daily_limit": d, "weekly_limit": w}),
    )
}
async fn frozen(a: &App, admin: i64, user: i64, on: bool) -> R {
    let found: Option<i64> = sqlx::query_scalar("SELECT id FROM wallet_accounts WHERE user_id=?")
        .bind(user)
        .fetch_optional(&a.db)
        .await?;
    if found.is_none() {
        return Err(err(404, "wallet not found"));
    }
    sqlx::query("UPDATE wallet_accounts SET is_frozen=? WHERE user_id=?")
        .bind(on)
        .bind(user)
        .execute(&a.db)
        .await?;
    audit(
        a,
        admin,
        if on { "WALLET_FROZEN" } else { "WALLET_UNFROZEN" },
        "USER",
        user,
        json!({}),
    )
    .await;
    reply(200, json!({"status": if on { "FROZEN" } else { "ACTIVE" }}))
}
pub async fn freeze(State(a): S, Admin(x): Admin, Id(id): Id) -> R {
    frozen(&a, x, id, true).await
}
pub async fn unfreeze(State(a): S, Admin(x): Admin, Id(id): Id) -> R {
    frozen(&a, x, id, false).await
}

input!(Dispute { transfer_id: i64, reason: String, details: Option<String> });
pub async fn dispute(State(a): S, User(u): User, b: Bytes) -> R {
    let i: Dispute = body(&b)?;
    let (reason, details) = (
        i.reason.trim().to_uppercase(),
        i.details.unwrap_or_default().trim().to_string(),
    );
    if !["INCORRECT_RECIPIENT", "UNAUTHORIZED", "DUPLICATE", "OTHER"].contains(&reason.as_str()) || details.len() > 1000
    {
        return Err(err(
            400,
            "provide a valid transfer, dispute reason and details of at most 1,000 characters",
        ));
    }
    let mine: Option<i64> = sqlx::query_scalar("SELECT t.id FROM wallet_transfers t JOIN wallet_accounts w ON w.id IN (t.sender_account_id,t.recipient_account_id) WHERE t.id=? AND w.user_id=?").bind(i.transfer_id).bind(u).fetch_optional(&a.db).await?;
    let transfer = mine.ok_or_else(|| err(404, "transfer not found in your wallet"))?;
    let id = sqlx::query("INSERT INTO wallet_disputes(transfer_id,user_id,reason,details) VALUES(?,?,?,?)")
        .bind(transfer)
        .bind(u)
        .bind(&reason)
        .bind(details)
        .execute(&a.db)
        .await?
        .last_insert_id() as i64;
    audit(
        &a,
        u,
        "WALLET_DISPUTE_OPENED",
        "WALLET_DISPUTE",
        id,
        json!({"transfer_id": transfer, "reason": reason}),
    )
    .await;
    reply(
        201,
        json!({"id": id, "status": "OPEN", "message": "Your dispute has been submitted for review"}),
    )
}
row!(Case {
    id: i64,
    transfer_id: i64,
    reference: String,
    reason: String,
    details: String,
    status: String,
    admin_note: String,
    created_at: Time,
    updated_at: Time
});
row!(AdminCase {
    id: i64,
    transfer_id: i64,
    reference: String,
    email: String,
    reason: String,
    details: String,
    status: String,
    admin_note: String,
    created_at: Time
});
pub async fn my_disputes(State(a): S, User(u): User) -> R {
    let v: Vec<Case> = sqlx::query_as("SELECT d.id,d.transfer_id,t.reference,d.reason,d.details,d.status,d.admin_note,d.created_at,d.updated_at FROM wallet_disputes d JOIN wallet_transfers t ON t.id=d.transfer_id WHERE d.user_id=? ORDER BY d.created_at DESC LIMIT 100").bind(u).fetch_all(&a.db).await?;
    reply(200, v)
}
pub async fn all_disputes(State(a): S, Admin(_): Admin) -> R {
    let v: Vec<AdminCase> = sqlx::query_as("SELECT d.id,d.transfer_id,t.reference,u.email,d.reason,d.details,d.status,d.admin_note,d.created_at FROM wallet_disputes d JOIN wallet_transfers t ON t.id=d.transfer_id JOIN users u ON u.id=d.user_id ORDER BY d.status<>'OPEN',d.created_at DESC LIMIT 500").fetch_all(&a.db).await?;
    reply(200, v)
}
input!(Verdict { status: String, note: Option<String> });
pub async fn review_dispute(State(a): S, Admin(x): Admin, Id(id): Id, b: Bytes) -> R {
    let i: Verdict = body(&b)?;
    let (status, note) = (
        i.status.trim().to_uppercase(),
        i.note.unwrap_or_default().trim().to_string(),
    );
    if !["REVIEWING", "RESOLVED", "REJECTED"].contains(&status.as_str()) || note.len() > 1000 {
        return Err(err(
            400,
            "status must be REVIEWING, RESOLVED or REJECTED and note must be at most 1,000 characters",
        ));
    }
    let n = sqlx::query("UPDATE wallet_disputes SET status=?,admin_note=?,reviewed_by=? WHERE id=?")
        .bind(&status)
        .bind(note)
        .bind(x)
        .bind(id)
        .execute(&a.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(err(404, "dispute not found"));
    }
    audit(
        &a,
        x,
        "WALLET_DISPUTE_REVIEWED",
        "WALLET_DISPUTE",
        id,
        json!({"status": status}),
    )
    .await;
    reply(200, json!({"status": status}))
}
row!(Risk { id: i64, user_id: i64, email: String, transfer_id: Option<i64>, event_type: String, severity: String, details: String, created_at: Time });
pub async fn risk_events(State(a): S, Admin(_): Admin) -> R {
    let v: Vec<Risk> = sqlx::query_as("SELECT e.id,e.user_id,u.email,e.transfer_id,e.event_type,e.severity,e.details,e.created_at FROM wallet_risk_events e JOIN users u ON u.id=e.user_id ORDER BY e.created_at DESC LIMIT 200").fetch_all(&a.db).await?;
    reply(200, v)
}
row!(Issue {
    transfer_id: i64,
    reference: String,
    amount: i64,
    entry_count: i64,
    difference: i64
});
pub async fn reconcile(State(a): S, Admin(_): Admin) -> R {
    let issues: Vec<Issue> = sqlx::query_as("SELECT t.id transfer_id,t.reference,t.amount,COUNT(e.id) entry_count,CAST(COALESCE(SUM(e.amount_signed),0) AS SIGNED) difference FROM wallet_transfers t LEFT JOIN wallet_entries e ON e.transfer_id=t.id GROUP BY t.id,t.reference,t.amount,t.sender_account_id,t.recipient_account_id
        HAVING entry_count<>2 OR difference<>0 OR COALESCE(SUM((e.account_id=t.sender_account_id AND e.amount_signed=-t.amount) OR (e.account_id=t.recipient_account_id AND e.amount_signed=t.amount)),0)<>2").fetch_all(&a.db).await?;
    let (transfers, entries): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM wallet_transfers WHERE status='POSTED'),(SELECT COUNT(*) FROM wallet_entries)",
    )
    .fetch_one(&a.db)
    .await?;
    reply(
        200,
        json!({"status": if issues.is_empty() { "BALANCED" } else { "ISSUES_FOUND" }, "posted_transfers": transfers, "ledger_entries": entries, "issue_count": issues.len(), "issues": issues, "checked_at": Utc::now()}),
    )
}
pub async fn reverse(State(a): S, Admin(x): Admin, Id(id): Id) -> R {
    let mut t = a.db.begin().await?;
    let (from, to, amount, original, status, reversal_of): (i64, i64, i64, String, String, Option<i64>) = sqlx::query_as("SELECT sender_account_id,recipient_account_id,amount,reference,status,reversal_of FROM wallet_transfers WHERE id=? FOR UPDATE")
        .bind(id).fetch_optional(&mut *t).await?.ok_or_else(|| err(404, "wallet transfer not found"))?;
    if status != "POSTED" || reversal_of.is_some() {
        return Err(err(
            409,
            "only a posted transfer can be reversed, and it may only be reversed once",
        ));
    }
    for account in [from.min(to), from.max(to)] {
        sqlx::query("SELECT id FROM wallet_accounts WHERE id=? FOR UPDATE")
            .bind(account)
            .fetch_one(&mut *t)
            .await?;
    }
    let have: i64 = sqlx::query_scalar(
        "SELECT CAST(COALESCE(SUM(amount_signed),0) AS SIGNED) FROM wallet_entries WHERE account_id=?",
    )
    .bind(to)
    .fetch_one(&mut *t)
    .await?;
    if have < amount {
        return Err(err(
            409,
            "the recipient wallet no longer has enough funds to reverse this transfer",
        ));
    }
    let reference = format!("CS-R-{id}-{}", Utc::now().timestamp());
    let new = sqlx::query("INSERT INTO wallet_transfers(reference,sender_account_id,recipient_account_id,amount,currency,memo,status,idempotency_key,request_hash,reversal_of) VALUES(?,?,?,?,'KES',?,'POSTED',?,SHA2(?,256),?)")
        .bind(&reference).bind(to).bind(from).bind(amount).bind(format!("Reversal of {original}")).bind(format!("admin-reversal-{id}")).bind(format!("{id}|{from}|{to}|reverse|{original}")).bind(id).execute(&mut *t).await?.last_insert_id() as i64;
    sqlx::query("INSERT INTO wallet_entries(transfer_id,account_id,amount_signed) VALUES(?,?,?),(?,?,?)")
        .bind(new)
        .bind(to)
        .bind(-amount)
        .bind(new)
        .bind(from)
        .bind(amount)
        .execute(&mut *t)
        .await?;
    sqlx::query("UPDATE wallet_transfers SET status='REVERSED' WHERE id=?")
        .bind(id)
        .execute(&mut *t)
        .await?;
    for (account, title) in [(from, "Transfer reversed"), (to, "Transfer reversal")] {
        sqlx::query("INSERT INTO notifications(user_id,kind,title,message,reference) SELECT user_id,'WALLET_TRANSFER_REVERSED',?,?,? FROM wallet_accounts WHERE id=?")
            .bind(title).bind(format!("Transfer {original} was reversed by Cardspace administration.")).bind(&reference).bind(account).execute(&mut *t).await?;
    }
    t.commit().await?;
    audit(
        &a,
        x,
        "WALLET_TRANSFER_REVERSED",
        "WALLET_TRANSFER",
        id,
        json!({"reversal_id": new, "reversal_reference": reference}),
    )
    .await;
    reply(
        201,
        json!({"status": "REVERSED", "original_reference": original, "reversal_reference": reference, "amount": amount, "currency": "KES"}),
    )
}
// Merchants
row!(Merchant {
    id: i64,
    user_id: i64,
    business_name: String,
    merchant_code: String,
    qr_payload: String,
    created_at: Time
});
async fn merchant(a: &App, u: i64) -> R<Option<Merchant>> {
    Ok(sqlx::query_as("SELECT id,user_id,business_name,merchant_code,CONCAT('CARDSPACE-MERCHANT:',merchant_code) qr_payload,created_at FROM merchant_profiles WHERE user_id=?").bind(u).fetch_optional(&a.db).await?)
}
pub async fn merchant_me(State(a): S, User(u): User) -> R {
    reply(200, json!({"merchant": merchant(&a, u).await?}))
}
input!(Business { business_name: String });
pub async fn register_merchant(State(a): S, User(u): User, b: Bytes) -> R {
    let name = body::<Business>(&b)?.business_name.trim().to_string();
    if !(2..=100).contains(&name.len()) {
        return Err(err(400, "business name must contain 2–100 characters"));
    }
    if let Some(m) = merchant(&a, u).await? {
        return reply(200, json!({"merchant": m}));
    }
    let code = format!(
        "PF-{}",
        rand::random::<[u8; 6]>()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
    );
    crate::wallet::ensure(&a, u).await?;
    let id = sqlx::query("INSERT INTO merchant_profiles(user_id,business_name,merchant_code) VALUES(?,?,?)")
        .bind(u)
        .bind(name)
        .bind(code)
        .execute(&a.db)
        .await?
        .last_insert_id() as i64;
    audit(&a, u, "MERCHANT_REGISTERED", "MERCHANT", id, json!({})).await;
    reply(201, json!({"merchant": merchant(&a, u).await?}))
}
fn merchant_code(code: &str) -> R<String> {
    let code = code.trim().to_uppercase();
    if code.len() != 15 || !code.starts_with("PF-") {
        return Err(err(400, "enter a valid merchant code"));
    }
    Ok(code)
}
async fn lookup(a: &App, code: &str) -> R<(String, String, String)> {
    let code = merchant_code(code)?;
    sqlx::query_as("SELECT m.business_name,m.merchant_code,u.email FROM merchant_profiles m JOIN users u ON u.id=m.user_id WHERE m.merchant_code=?").bind(code).fetch_optional(&a.db).await?.ok_or_else(|| err(404, "merchant account not found"))
}
input!(Code { merchant_code: String });
pub async fn resolve_merchant(State(a): S, User(_): User, b: Bytes) -> R {
    let (business_name, merchant_code, _) = lookup(&a, &body::<Code>(&b)?.merchant_code).await?;
    reply(
        200,
        json!({"business_name": business_name, "merchant_code": merchant_code}),
    )
}
input!(Payment { merchant_code: String, amount: i64, memo: Option<String>, pin: String });
/// A merchant payment is an ordinary wallet transfer, so it gets the same PIN, limit and retry rules.
pub async fn pay_merchant(state: S, user: User, h: HeaderMap, b: Bytes) -> R {
    let i: Payment = body(&b)?;
    merchant_code(&i.merchant_code)?;
    if !(1..=70_000).contains(&i.amount) {
        return Err(err(400, "amount must be between KES 1 and KES 70,000"));
    }
    if h.get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .is_none_or(|k| k.trim().is_empty())
    {
        return Err(err(400, "a unique Idempotency-Key header is required"));
    }
    let (_, code, email) = lookup(&state.0, &i.merchant_code).await?;
    let own: Option<i64> = sqlx::query_scalar("SELECT id FROM merchant_profiles WHERE merchant_code=? AND user_id=?")
        .bind(code)
        .bind(user.0)
        .fetch_optional(&state.db)
        .await?;
    if own.is_some() {
        return Err(err(400, "you cannot pay your own merchant account"));
    }
    let memo = match i.memo.unwrap_or_default().trim() {
        "" => "Merchant payment".to_string(),
        m if m.len() <= 120 => format!("Merchant payment: {m}"),
        m => m.to_string(),
    };
    let transfer = json!({"recipient_email": email, "amount": i.amount, "memo": memo, "pin": i.pin});
    crate::wallet::send(state, user, h, Bytes::from(transfer.to_string())).await
}
