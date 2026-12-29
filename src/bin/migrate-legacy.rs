//! One-shot import of the original Python app's MySQL data into an EMPTY Cardspace database.
//! IDs and bcrypt hashes are preserved. The legacy database is only read.
#[path = "../config.rs"]
mod config;
#[path = "../migrate.rs"]
mod migrate;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let (Some(from), Some(to)) = (var("LEGACY_DATABASE_DSN"), var("DATABASE_DSN")) else {
        return Err("set LEGACY_DATABASE_DSN and DATABASE_DSN".into());
    };
    if from == to {
        return Err("source and target DSNs must be different".into());
    }
    let (source, target) = (config::connect_to(&from).await?, config::connect_to(&to).await?);
    migrate::run(&target).await?;
    for table in ["users", "cards", "transactions"] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(&target)
            .await?;
        if n != 0 {
            return Err(
                format!("target table {table} is not empty ({n} rows); refusing to risk overwriting data").into(),
            );
        }
    }
    let mut t = target.begin().await?;
    // Dates travel as text so DATETIME and TIMESTAMP source columns both work.
    let users: Vec<(i64, String, String, String, String)> = sqlx::query_as("SELECT CAST(id AS SIGNED),email,password,CAST(date_created AS CHAR),CAST(date_modified AS CHAR) FROM users ORDER BY id").fetch_all(&source).await?;
    for u in &users {
        sqlx::query("INSERT INTO users(id,email,password_hash,created_at,updated_at) VALUES(?,?,?,?,?)")
            .bind(u.0)
            .bind(&u.1)
            .bind(&u.2)
            .bind(&u.3)
            .bind(&u.4)
            .execute(&mut *t)
            .await?;
    }
    let cards: Vec<(i64, String, String, String, i64, String, String)> = sqlx::query_as("SELECT CAST(id AS SIGNED),label,CAST(card_no AS CHAR),CAST(status AS CHAR),CAST(user_id AS SIGNED),CAST(date_created AS CHAR),CAST(date_modified AS CHAR) FROM cards ORDER BY id").fetch_all(&source).await?;
    for c in &cards {
        let label = if c.1.trim().replace('_', " ").eq_ignore_ascii_case("SYSTEM CARD") {
            "SYSTEM CARD"
        } else {
            &c.1
        };
        let status = c.3.trim().to_uppercase();
        if status != "ACTIVE" && status != "PASSIVE" {
            return Err(format!("card {} has unsupported status {status:?}", c.0).into());
        }
        sqlx::query("INSERT INTO cards(id,label,card_no,status,user_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?)")
            .bind(c.0)
            .bind(label)
            .bind(&c.2)
            .bind(status)
            .bind(c.4)
            .bind(&c.5)
            .bind(&c.6)
            .execute(&mut *t)
            .await?;
    }
    let txs: Vec<(i64, i64, i64, String, String)> = sqlx::query_as("SELECT CAST(id AS SIGNED),CAST(card_id AS SIGNED),CAST(amount AS SIGNED),description,CAST(date_created AS CHAR) FROM transactions ORDER BY id").fetch_all(&source).await?;
    for x in &txs {
        sqlx::query("INSERT INTO transactions(id,card_id,amount,description,created_at) VALUES(?,?,?,?,?)")
            .bind(x.0)
            .bind(x.1)
            .bind(x.2)
            .bind(&x.3)
            .bind(&x.4)
            .execute(&mut *t)
            .await?;
    }
    t.commit().await?;
    println!(
        "Migration complete: {} users, {} cards, {} transactions copied.",
        users.len(),
        cards.len(),
        txs.len()
    );
    println!("The legacy database was only read; keep its backup until the new app is verified.");
    Ok(())
}
