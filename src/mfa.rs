//! TOTP, byte-compatible with the Go service so enrolled users work in both.
use crate::{auth::User, *};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
const B32: base32::Alphabet = base32::Alphabet::Rfc4648 { padding: false };

fn cipher(a: &App) -> Aes256Gcm {
    Aes256Gcm::new(&Sha256::digest(format!("cardspace-mfa-secret-v1:{}", a.key)))
}
fn seal(a: &App, secret: &str) -> R<String> {
    let nonce: [u8; 12] = rand::random();
    let mut out = nonce.to_vec();
    out.extend(
        cipher(a)
            .encrypt(Nonce::from_slice(&nonce), secret.as_bytes())
            .map_err(|_| err(500, "could not protect authenticator secret"))?,
    );
    Ok(B64.encode(out))
}
fn open(a: &App, stored: &[u8]) -> Option<String> {
    let raw = B64.decode(stored).ok()?;
    if raw.len() < 28 {
        return None;
    }
    String::from_utf8(cipher(a).decrypt(Nonce::from_slice(&raw[..12]), &raw[12..]).ok()?).ok()
}
fn code_at(key: &[u8], step: i64) -> String {
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("any key length works");
    mac.update(&(step as u64).to_be_bytes());
    let sum = mac.finalize().into_bytes();
    let at = (sum[19] & 0x0f) as usize;
    let v = u32::from_be_bytes([sum[at], sum[at + 1], sum[at + 2], sum[at + 3]]) & 0x7fff_ffff;
    format!("{:06}", v % 1_000_000)
}
/// Accepts the previous, current or next 30-second step, and each step only once.
pub async fn consume(a: &App, user: i64, stored: &[u8], code: &str) -> R<bool> {
    let Some(key) = open(a, stored).and_then(|s| base32::decode(B32, &s)) else {
        return Ok(false);
    };
    let now = chrono::Utc::now().timestamp() / 30;
    for step in now - 1..=now + 1 {
        if code_at(&key, step) == code.trim() {
            let n = sqlx::query("UPDATE users SET mfa_last_used_step=? WHERE id=? AND mfa_last_used_step<?")
                .bind(step)
                .bind(user)
                .bind(step)
                .execute(&a.db)
                .await?
                .rows_affected();
            return Ok(n == 1);
        }
    }
    Ok(false)
}
async fn account(a: &App, u: i64) -> R<(String, String, bool, Option<Vec<u8>>)> {
    Ok(
        sqlx::query_as("SELECT email,password_hash,mfa_enabled,mfa_secret_enc FROM users WHERE id=?")
            .bind(u)
            .fetch_one(&a.db)
            .await?,
    )
}
pub async fn setup(State(a): S, User(u): User) -> R {
    let (email, _, enabled, _) = account(&a, u).await?;
    if enabled {
        return Err(err(409, "authenticator verification is already enabled"));
    }
    let secret = base32::encode(B32, &rand::random::<[u8; 20]>());
    sqlx::query("UPDATE users SET mfa_secret_enc=?,mfa_enabled=0,mfa_last_used_step=0 WHERE id=?")
        .bind(seal(&a, &secret)?)
        .bind(u)
        .execute(&a.db)
        .await?;
    let label = format!("Cardspace:{email}")
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23")
        .replace('/', "%2F");
    reply(
        200,
        json!({"secret": secret, "issuer": "Cardspace", "otpauth_url": format!("otpauth://totp/{label}?secret={secret}&issuer=Cardspace&algorithm=SHA1&digits=6&period=30"),
        "instructions": "Add this account to an authenticator app, then enter the current six-digit code to enable verification. Keep the secret private."}),
    )
}
#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Input {
    #[serde(default)]
    password: String,
    code: String,
}
pub async fn enable(State(a): S, User(u): User, b: Bytes) -> R {
    let i: Input = body(&b)?;
    let (_, _, enabled, secret) = account(&a, u).await?;
    if enabled {
        return Err(err(409, "authenticator verification is already enabled"));
    }
    let secret = secret.ok_or_else(|| err(409, "start authenticator setup first"))?;
    if !consume(&a, u, &secret, &i.code).await? {
        return Err(err(401, "authenticator code is invalid"));
    }
    sqlx::query("UPDATE users SET mfa_enabled=1,token_version=token_version+1 WHERE id=?")
        .bind(u)
        .execute(&a.db)
        .await?;
    reply(
        200,
        json!({"status": "enabled", "message": "Authenticator verification enabled. Sign in again to use your six-digit code."}),
    )
}
pub async fn disable(State(a): S, User(u): User, b: Bytes) -> R {
    let i: Input = body(&b)?;
    let (_, hash, enabled, secret) = account(&a, u).await?;
    let Some(secret) = secret.filter(|_| enabled) else {
        return Err(err(409, "authenticator verification is not enabled"));
    };
    if !bcrypt::verify(&i.password, &hash).unwrap_or(false) {
        return Err(err(401, "password is incorrect"));
    }
    if !consume(&a, u, &secret, &i.code).await? {
        return Err(err(401, "authenticator code is invalid"));
    }
    sqlx::query("UPDATE users SET mfa_enabled=0,mfa_secret_enc=NULL,mfa_last_used_step=0,token_version=token_version+1 WHERE id=?").bind(u).execute(&a.db).await?;
    reply(
        200,
        json!({"status": "disabled", "message": "Authenticator verification disabled. Sign in again."}),
    )
}
#[cfg(test)]
mod tests {
    #[test]
    fn totp_matches_rfc_6238() {
        let key = b"12345678901234567890";
        assert_eq!(super::code_at(key, 59 / 30), "287082");
        assert_eq!(super::code_at(key, 1111111109 / 30), "081804");
    }
}
