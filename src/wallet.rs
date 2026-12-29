use crate::{auth::User, *};
use axum::{extract::Query, http::HeaderMap};
use chrono::{DateTime, NaiveDate, Utc};

#[derive(serde::Serialize, sqlx::FromRow)]
struct Transfer {
    id: i64,
    reference: String,
    direction: String,
    amount: i64,
    currency: String,
    counterparty: String,
    memo: String,
    status: String,
    created_at: DateTime<Utc>,
}
const VIEW: &str = "SELECT t.id,t.reference,IF(m.id=t.sender_account_id,'SENT','RECEIVED') direction,t.amount,t.currency,
 CASE WHEN u.email LIKE 'mpesa-clearing-%@invalid.invalid' THEN 'M-Pesa deposit' ELSE COALESCE(NULLIF(p.username,''),p.phone_number,u.email) END counterparty,t.memo,t.status,t.created_at FROM wallet_transfers t
 JOIN wallet_accounts m ON (m.id=t.sender_account_id OR m.id=t.recipient_account_id) AND m.user_id=?
 JOIN wallet_accounts o ON o.id=IF(m.id=t.sender_account_id,t.recipient_account_id,t.sender_account_id)
 JOIN users u ON u.id=o.user_id LEFT JOIN wallet_profiles p ON p.user_id=u.id";
const BALANCE: &str = "SELECT CAST(COALESCE(SUM(amount_signed),0) AS SIGNED) FROM wallet_entries WHERE account_id=?";

pub async fn ensure(a: &App, user: i64) -> R<i64> {
    sqlx::query("INSERT IGNORE INTO wallet_accounts(user_id,currency) VALUES(?,'KES')")
        .bind(user)
        .execute(&a.db)
        .await?;
    Ok(sqlx::query_scalar("SELECT id FROM wallet_accounts WHERE user_id=?")
        .bind(user)
        .fetch_one(&a.db)
        .await?)
}
pub async fn balance(State(a): S, User(u): User) -> R {
    let id = ensure(&a, u).await?;
    let balance: i64 = sqlx::query_scalar(BALANCE).bind(id).fetch_one(&a.db).await?;
    let (created, frozen): (DateTime<Utc>, bool) =
        sqlx::query_as("SELECT created_at,is_frozen FROM wallet_accounts WHERE id=?")
            .bind(id)
            .fetch_one(&a.db)
            .await?;
    reply(
        200,
        json!({"id": id, "user_id": u, "currency": "KES", "balance": balance, "created_at": created, "frozen": frozen}),
    )
}
pub async fn history(State(a): S, User(u): User) -> R {
    let rows: Vec<Transfer> = sqlx::query_as(&format!("{VIEW} ORDER BY t.created_at DESC,t.id DESC LIMIT 100"))
        .bind(u)
        .fetch_all(&a.db)
        .await?;
    reply(200, rows)
}
fn six_digits(p: &str) -> bool {
    p.len() == 6 && p.bytes().all(|b| b.is_ascii_digit())
}
/// Five wrong PINs lock the wallet PIN for 15 minutes. The row lock stops parallel guessing.
async fn verify_pin(a: &App, u: i64, pin: &str) -> R<()> {
    if !six_digits(pin) {
        return Err(err(401, "enter your six-digit transaction PIN"));
    }
    let mut t = a.db.begin().await?;
    let (hash, attempts, locked): (String, i32, bool) = sqlx::query_as("SELECT pin_hash,failed_attempts,COALESCE(locked_until>UTC_TIMESTAMP(),FALSE) FROM wallet_security WHERE user_id=? FOR UPDATE")
        .bind(u).fetch_optional(&mut *t).await?.ok_or_else(|| err(401, "set up a transaction PIN in Account Security before sending money"))?;
    if locked {
        return Err(err(
            401,
            "transaction PIN is temporarily locked after repeated incorrect attempts; try again in 15 minutes",
        ));
    }
    let good = bcrypt::verify(pin, &hash).unwrap_or(false);
    let next = if good { 0 } else { attempts + 1 };
    let q = if next >= 5 {
        "UPDATE wallet_security SET failed_attempts=0*?,locked_until=DATE_ADD(UTC_TIMESTAMP(), INTERVAL 15 MINUTE) WHERE user_id=?"
    } else {
        "UPDATE wallet_security SET failed_attempts=?,locked_until=NULL WHERE user_id=?"
    };
    sqlx::query(q).bind(next).bind(u).execute(&mut *t).await?;
    t.commit().await?;
    if good {
        Ok(())
    } else {
        Err(err(401, "incorrect transaction PIN"))
    }
}
pub async fn has_pin(State(a): S, User(u): User) -> R {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM wallet_security WHERE user_id=?")
        .bind(u)
        .fetch_one(&a.db)
        .await?;
    reply(200, json!({"has_pin": n > 0}))
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Pin {
    pin: String,
    #[serde(default)]
    current_pin: String,
}
pub async fn set_pin(State(a): S, User(u): User, b: Bytes) -> R {
    let i: Pin = body(&b)?;
    if !six_digits(&i.pin) {
        return Err(err(400, "transaction PIN must contain exactly six digits"));
    }
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM wallet_security WHERE user_id=?")
        .bind(u)
        .fetch_one(&a.db)
        .await?;
    if n > 0 {
        verify_pin(&a, u, &i.current_pin).await?
    }
    let hash = bcrypt::hash(&i.pin, 10).map_err(|_| err(500, "could not secure transaction PIN"))?;
    sqlx::query("INSERT INTO wallet_security(user_id,pin_hash,failed_attempts,locked_until) VALUES(?,?,0,NULL) ON DUPLICATE KEY UPDATE pin_hash=VALUES(pin_hash),failed_attempts=0,locked_until=NULL")
        .bind(u).bind(hash).execute(&a.db).await?;
    reply(200, json!({"status": "saved", "message": "Transaction PIN saved"}))
}
fn phone(v: &str) -> Option<String> {
    let mut p = v.trim().replace([' ', '-'], "").trim_start_matches('+').to_string();
    if p.len() == 10 && p.starts_with('0') {
        p = format!("254{}", &p[1..])
    }
    (p.len() == 12 && (p.starts_with("2541") || p.starts_with("2547")) && p.bytes().all(|b| b.is_ascii_digit()))
        .then_some(p)
}
fn username(v: &str) -> Option<String> {
    let n = v.trim().trim_start_matches('@').to_lowercase();
    ((3..=24).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
    .then_some(n)
}
async fn find_user(a: &App, id: &str) -> R<i64> {
    let (sql, value) = if id.contains('@') && !id.starts_with('@') {
        let email = id.to_lowercase();
        if !crate::auth::valid_email(&email) {
            return Err(err(400, "enter a valid email, username or registered phone number"));
        }
        ("SELECT id FROM users WHERE email=?", email)
    } else if let Some(p) = phone(id) {
        ("SELECT user_id FROM wallet_profiles WHERE phone_number=?", p)
    } else {
        (
            "SELECT user_id FROM wallet_profiles WHERE username=?",
            username(id).ok_or_else(|| err(400, "enter a valid email, username or registered Kenyan phone number"))?,
        )
    };
    sqlx::query_scalar(sql)
        .bind(value)
        .fetch_optional(&a.db)
        .await?
        .ok_or_else(|| err(404, "no Cardspace account matches that recipient"))
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Lookup {
    identifier: String,
}
/// Username or phone only: resolving an email here would let anyone probe which addresses have accounts.
pub async fn resolve(State(a): S, User(_): User, b: Bytes) -> R {
    let i: Lookup = body(&b)?;
    let v = i.identifier.trim();
    if v.is_empty() || v.len() > 190 {
        return Err(err(400, "enter a Cardspace username or registered phone number"));
    }
    let (column, value) = match phone(v) {
        Some(p) if !v.starts_with('@') => ("p.phone_number", p),
        _ => ("p.username", v.strip_prefix('@').unwrap_or(v).to_lowercase()),
    };
    let email: Option<String> = sqlx::query_scalar(&format!(
        "SELECT u.email FROM wallet_profiles p JOIN users u ON u.id=p.user_id WHERE {column}=?"
    ))
    .bind(value)
    .fetch_optional(&a.db)
    .await?;
    reply(
        200,
        json!({"recipient_email": email.ok_or_else(|| err(404, "no Cardspace account matches that username or phone number"))?}),
    )
}
pub async fn profile(State(a): S, User(u): User) -> R {
    let row: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT username,phone_number FROM wallet_profiles WHERE user_id=?")
            .bind(u)
            .fetch_optional(&a.db)
            .await?;
    let (n, p) = row.unwrap_or_default();
    reply(
        200,
        json!({"username": n.unwrap_or_default(), "phone_number": p.unwrap_or_default()}),
    )
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Profile {
    #[serde(default)]
    username: String,
    #[serde(default)]
    phone_number: String,
}
pub async fn set_profile(State(a): S, User(u): User, b: Bytes) -> R {
    let i: Profile = body(&b)?;
    let name = i
        .username
        .strip_prefix('@')
        .unwrap_or(&i.username)
        .trim()
        .to_lowercase();
    let (n, p) = (username(&name), phone(&i.phone_number));
    if name.is_empty() && i.phone_number.trim().is_empty() {
        return Err(err(400, "set at least a username or phone number"));
    }
    if !name.is_empty() && n.is_none() {
        return Err(err(
            400,
            "username must be 3–24 characters using lowercase letters, numbers or underscores",
        ));
    }
    if !i.phone_number.trim().is_empty() && p.is_none() {
        return Err(err(400, "enter a valid Kenyan mobile number, e.g. 0712345678"));
    }
    sqlx::query("INSERT INTO wallet_profiles(user_id,username,phone_number) VALUES(?,?,?) ON DUPLICATE KEY UPDATE username=VALUES(username),phone_number=VALUES(phone_number)")
        .bind(u).bind(&n).bind(&p).execute(&a.db).await.map_err(|_| err(409, "username or phone number is already linked to another account"))?;
    reply(
        200,
        json!({"username": n.unwrap_or_default(), "phone_number": p.unwrap_or_default()}),
    )
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Send {
    #[serde(default)]
    recipient_email: String,
    #[serde(default)]
    recipient_identifier: String,
    amount: i64,
    #[serde(default)]
    memo: String,
    pin: String,
}

pub async fn send(State(a): S, User(u): User, h: HeaderMap, b: Bytes) -> R {
    let i: Send = body(&b)?;
    verify_pin(&a, u, &i.pin).await?;
    let to = if i.recipient_identifier.trim().is_empty() {
        i.recipient_email.trim()
    } else {
        i.recipient_identifier.trim()
    };
    let memo = i.memo.trim();
    if to.is_empty() || to.len() > 190 {
        return Err(err(
            400,
            "a recipient email, username or registered phone number is required",
        ));
    }
    if !(1..=70_000).contains(&i.amount) {
        return Err(err(400, "amount must be between KES 1 and KES 70,000"));
    }
    if memo.len() > 140 {
        return Err(err(400, "memo must be 140 characters or fewer"));
    }
    let key = h
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty() && k.len() <= 100)
        .ok_or_else(|| err(400, "a unique Idempotency-Key header is required"))?;
    let other = find_user(&a, to).await?;
    if other == u {
        return Err(err(400, "you cannot transfer money to your own wallet"));
    }
    let (from, dest) = (ensure(&a, u).await?, ensure(&a, other).await?);
    // Same request fingerprint as the Go service, so retries work across both.
    let hash: String = sqlx::query_scalar("SELECT SHA2(?,256)")
        .bind(format!("{other}|{}|KES|{memo}", i.amount))
        .fetch_one(&a.db)
        .await?;

    // The locks must be the first reads in this transaction: under REPEATABLE READ an earlier
    // plain SELECT would pin a snapshot and hide transfers committed while waiting.
    let mut t = a.db.begin().await?;
    let mut frozen = HashMap::new();
    for id in [from.min(dest), from.max(dest)] {
        let f: bool = sqlx::query_scalar("SELECT is_frozen FROM wallet_accounts WHERE id=? FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *t)
            .await?;
        frozen.insert(id, f);
    }
    if frozen[&from] {
        return Err(err(403, "your wallet is frozen; transfers are disabled"));
    }
    if frozen[&dest] {
        return Err(err(
            409,
            "the recipient wallet is temporarily unable to receive transfers",
        ));
    }
    let saved: Option<(i64, String)> =
        sqlx::query_as("SELECT id,request_hash FROM wallet_transfers WHERE sender_account_id=? AND idempotency_key=?")
            .bind(from)
            .bind(key)
            .fetch_optional(&mut *t)
            .await?;
    if let Some((id, old)) = saved {
        if old != hash {
            return Err(err(409, "Idempotency-Key was already used for a different transfer"));
        }
        t.commit().await?;
        return show(&a, u, id, 200).await;
    }
    let caps: Option<(i64, i64, i64)> =
        sqlx::query_as("SELECT per_transfer_limit,daily_limit,weekly_limit FROM wallet_limits WHERE user_id=?")
            .bind(u)
            .fetch_optional(&mut *t)
            .await?;
    let (each, daily, weekly) = caps.unwrap_or((70_000, 150_000, 500_000));
    let (today, week, recent): (i64, i64, i64) = sqlx::query_as("SELECT CAST(COALESCE(SUM(IF(created_at>=UTC_DATE(),amount,0)),0) AS SIGNED),
        CAST(COALESCE(SUM(IF(created_at>=DATE_SUB(UTC_DATE(), INTERVAL WEEKDAY(UTC_DATE()) DAY),amount,0)),0) AS SIGNED),
        CAST(COALESCE(SUM(created_at>=DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)),0) AS SIGNED) FROM wallet_transfers WHERE sender_account_id=? AND status='POSTED'")
        .bind(from).fetch_one(&mut *t).await?;
    if i.amount > each {
        return Err(err(
            409,
            &format!("transfer exceeds your per-transfer limit of KES {each}"),
        ));
    }
    if today + i.amount > daily {
        return Err(err(
            409,
            &format!("transfer would exceed your daily wallet limit of KES {daily}"),
        ));
    }
    if week + i.amount > weekly {
        return Err(err(
            409,
            &format!("transfer would exceed your weekly wallet limit of KES {weekly}"),
        ));
    }
    let have: i64 = sqlx::query_scalar(BALANCE).bind(from).fetch_one(&mut *t).await?;
    if have < i.amount {
        return Err(err(409, "insufficient wallet balance"));
    }
    let now = Utc::now();
    let reference = format!("CS-{}-{}", now.timestamp(), now.timestamp_subsec_nanos());
    let id = sqlx::query("INSERT INTO wallet_transfers(reference,sender_account_id,recipient_account_id,amount,currency,memo,status,idempotency_key,request_hash) VALUES(?,?,?,?,'KES',?,'POSTED',?,?)")
        .bind(&reference).bind(from).bind(dest).bind(i.amount).bind(memo).bind(key).bind(&hash).execute(&mut *t).await?.last_insert_id() as i64;
    sqlx::query("INSERT INTO wallet_entries(transfer_id,account_id,amount_signed) VALUES(?,?,?),(?,?,?)")
        .bind(id)
        .bind(from)
        .bind(-i.amount)
        .bind(id)
        .bind(dest)
        .bind(i.amount)
        .execute(&mut *t)
        .await?;
    let risk = if i.amount >= 50_000 {
        Some((
            "HIGH_VALUE_TRANSFER",
            "MEDIUM",
            format!("Internal transfer of KES {}", i.amount),
        ))
    } else if recent + 1 >= 5 {
        Some((
            "TRANSFER_VELOCITY",
            "HIGH",
            format!("{} transfers in a rolling 10-minute window", recent + 1),
        ))
    } else {
        None
    };
    if let Some((kind, level, details)) = risk {
        sqlx::query(
            "INSERT INTO wallet_risk_events(user_id,transfer_id,event_type,severity,details) VALUES(?,?,?,?,?)",
        )
        .bind(u)
        .bind(id)
        .bind(kind)
        .bind(level)
        .bind(details)
        .execute(&mut *t)
        .await?;
    }
    for (who, kind, title, verb, dir) in [
        (u, "WALLET_TRANSFER_SENT", "Transfer sent", "sent", "to"),
        (other, "WALLET_TRANSFER_RECEIVED", "Money received", "received", "from"),
    ] {
        sqlx::query("INSERT INTO notifications(user_id,kind,title,message,reference) VALUES(?,?,?,?,?)")
            .bind(who)
            .bind(kind)
            .bind(title)
            .bind(format!("You {verb} KES {} {dir} a Cardspace user.", i.amount))
            .bind(&reference)
            .execute(&mut *t)
            .await?;
    }
    t.commit().await?;
    audit(
        &a,
        u,
        "WALLET_TRANSFER_POSTED",
        "WALLET_TRANSFER",
        id,
        json!({"amount": i.amount, "currency": "KES", "reference": reference}),
    )
    .await;
    show(&a, u, id, 201).await
}
pub async fn receipt(State(a): S, User(u): User, Id(id): Id) -> R {
    let item: Option<Transfer> = sqlx::query_as(&format!("{VIEW} WHERE t.id=?"))
        .bind(u)
        .bind(id)
        .fetch_optional(&a.db)
        .await?;
    let mut v = serde_json::to_value(item.ok_or_else(|| err(404, "wallet transfer not found"))?)
        .map_err(|_| err(500, "could not load transfer receipt"))?;
    if let Some(o) = v.as_object_mut() {
        o.remove("id");
    }
    reply(200, v)
}
async fn show(a: &App, u: i64, id: i64, code: u16) -> R {
    let item: Transfer = sqlx::query_as(&format!("{VIEW} WHERE t.id=?"))
        .bind(u)
        .bind(id)
        .fetch_one(&a.db)
        .await?;
    reply(code, item)
}
pub async fn statement(State(a): S, User(u): User, Query(q): Query<HashMap<String, String>>) -> R {
    let date = |k: &str| {
        q.get(k)
            .and_then(|v| NaiveDate::parse_from_str(v.trim(), "%Y-%m-%d").ok())
            .ok_or_else(|| err(400, &format!("{k} must use YYYY-MM-DD")))
    };
    let (from, to) = (date("from")?, date("to")?);
    if to < from {
        return Err(err(400, "to must be on or after from"));
    }
    if (to - from).num_days() > 366 {
        return Err(err(400, "statement range cannot exceed 366 days"));
    }
    let account = ensure(&a, u).await?;
    // One transaction, so the totals and the listed rows come from the same snapshot.
    let mut t = a.db.begin().await?;
    let opening: i64 = sqlx::query_scalar("SELECT CAST(COALESCE(SUM(e.amount_signed),0) AS SIGNED) FROM wallet_entries e JOIN wallet_transfers t ON t.id=e.transfer_id WHERE e.account_id=? AND t.status IN ('POSTED','REVERSED') AND t.created_at<?")
        .bind(account).bind(from).fetch_one(&mut *t).await?;
    let (sent, received): (i64, i64) = sqlx::query_as("SELECT CAST(COALESCE(SUM(IF(sender_account_id=?,amount,0)),0) AS SIGNED),CAST(COALESCE(SUM(IF(recipient_account_id=?,amount,0)),0) AS SIGNED) FROM wallet_transfers WHERE (sender_account_id=? OR recipient_account_id=?) AND status IN ('POSTED','REVERSED') AND created_at>=? AND created_at<DATE_ADD(?, INTERVAL 1 DAY)")
        .bind(account).bind(account).bind(account).bind(account).bind(from).bind(to).fetch_one(&mut *t).await?;
    let rows: Vec<Transfer> = sqlx::query_as(&format!("{VIEW} WHERE t.status IN ('POSTED','REVERSED') AND t.created_at>=? AND t.created_at<DATE_ADD(?, INTERVAL 1 DAY) ORDER BY t.created_at,t.id LIMIT 5000"))
        .bind(u).bind(from).bind(to).fetch_all(&mut *t).await?;
    reply(
        200,
        json!({"from": from.to_string(), "to": to.to_string(), "opening_balance": opening, "total_sent": sent, "total_received": received, "closing_balance": opening - sent + received, "transactions": rows}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalizes_kenyan_phones_and_usernames() {
        assert_eq!(phone("0712 345-678").as_deref(), Some("254712345678"));
        assert_eq!(phone("+254112345678").as_deref(), Some("254112345678"));
        assert_eq!(phone("0812345678"), None);
        assert_eq!(username("@Cat_1").as_deref(), Some("cat_1"));
        assert_eq!(username("ab"), None);
        assert!(six_digits("012345") && !six_digits("12345a"));
    }
}
