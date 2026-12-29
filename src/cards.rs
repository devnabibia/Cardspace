use crate::{auth::User, *};
use chrono::{DateTime, Utc};

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct Card {
    id: i64,
    label: String,
    card_no: String,
    status: String,
    user_id: i64,
    #[serde(rename = "date_created")]
    created_at: DateTime<Utc>,
    #[serde(rename = "date_modified")]
    updated_at: DateTime<Utc>,
}
const COLS: &str = "SELECT id,label,card_no,status,user_id,created_at,updated_at FROM cards";

async fn find(a: &App, id: i64, user: i64) -> R<Card> {
    sqlx::query_as(&format!("{COLS} WHERE id=? AND user_id=?"))
        .bind(id)
        .bind(user)
        .fetch_optional(&a.db)
        .await?
        .ok_or_else(|| err(404, "card not found"))
}
pub async fn list(State(a): S, User(u): User) -> R {
    let cards: Vec<Card> = sqlx::query_as(&format!("{COLS} WHERE user_id=? ORDER BY id DESC"))
        .bind(u)
        .fetch_all(&a.db)
        .await?;
    reply(200, cards)
}
pub async fn one(State(a): S, User(u): User, Id(id): Id) -> R {
    reply(200, find(&a, id, u).await?)
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Input {
    label: String,
    card_no: String,
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Edit {
    label: String,
    card_no: String,
    status: String,
}
fn valid(label: &str, number: &str) -> bool {
    !label.is_empty()
        && !label.eq_ignore_ascii_case("SYSTEM CARD")
        && label.len() <= 100
        && !number.is_empty()
        && number.len() <= 32
}
pub async fn create(State(a): S, User(u): User, b: Bytes) -> R {
    let mut i: Input = body(&b)?;
    (i.label, i.card_no) = (i.label.trim().into(), i.card_no.trim().into());
    if !valid(&i.label, &i.card_no) {
        return Err(err(400, "a non-reserved label and card_no are required"));
    }
    let id = sqlx::query("INSERT INTO cards(label,card_no,status,user_id) VALUES(?,?,'PASSIVE',?)")
        .bind(&i.label)
        .bind(&i.card_no)
        .bind(u)
        .execute(&a.db)
        .await
        .map_err(|_| err(409, "card could not be created; card number may already exist"))?
        .last_insert_id() as i64;
    audit(&a, u, "CARD_CREATED", "CARD", id, json!({"label": i.label})).await;
    reply(201, find(&a, id, u).await?)
}
pub async fn update(State(a): S, User(u): User, Id(id): Id, b: Bytes) -> R {
    let mut i: Edit = body(&b)?;
    (i.label, i.card_no) = (i.label.trim().into(), i.card_no.trim().into());
    let status = i.status.trim().to_uppercase();
    if !valid(&i.label, &i.card_no) || (status != "ACTIVE" && status != "PASSIVE") {
        return Err(err(
            400,
            "a non-reserved label, card_no and status (ACTIVE or PASSIVE) are required",
        ));
    }
    let n =
        sqlx::query("UPDATE cards SET label=?,card_no=?,status=? WHERE id=? AND user_id=? AND label<>'SYSTEM CARD'")
            .bind(&i.label)
            .bind(&i.card_no)
            .bind(&status)
            .bind(id)
            .bind(u)
            .execute(&a.db)
            .await
            .map_err(|_| err(409, "card update failed; card number may already exist"))?
            .rows_affected();
    if n == 0 {
        return Err(err(404, "card not found or system card cannot be edited"));
    }
    audit(
        &a,
        u,
        "CARD_UPDATED",
        "CARD",
        id,
        json!({"label": i.label, "status": status}),
    )
    .await;
    reply(200, find(&a, id, u).await?)
}
pub async fn remove(State(a): S, User(u): User, Id(id): Id) -> R {
    let n = sqlx::query("DELETE FROM cards WHERE id=? AND user_id=? AND label<>'SYSTEM CARD'")
        .bind(id)
        .bind(u)
        .execute(&a.db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(err(404, "card not found or system card cannot be deleted"));
    }
    audit(&a, u, "CARD_DELETED", "CARD", id, json!({})).await;
    reply(200, json!({"message": "card deleted successfully"}))
}
async fn set(a: &App, id: i64, u: i64, status: &str) -> R {
    let n = sqlx::query("UPDATE cards SET status=? WHERE id=? AND user_id=? AND status<>?")
        .bind(status)
        .bind(id)
        .bind(u)
        .bind(status)
        .execute(&a.db)
        .await?
        .rows_affected();
    let card = find(a, id, u).await?;
    if n > 0 {
        audit(a, u, "CARD_STATUS_CHANGED", "CARD", id, json!({"status": status})).await;
    }
    reply(200, card)
}
pub async fn activate(State(a): S, User(u): User, Id(id): Id) -> R {
    set(&a, id, u, "ACTIVE").await
}
pub async fn deactivate(State(a): S, User(u): User, Id(id): Id) -> R {
    set(&a, id, u, "PASSIVE").await
}
