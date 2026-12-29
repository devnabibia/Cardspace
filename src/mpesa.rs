use crate::{auth::User, wallet, *};
use axum::Json;
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use rand::{distributions::Alphanumeric, Rng};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StkRequest {
    amount: i64,
    phone_number: String,
}

fn normalize_phone(raw: &str) -> Option<String> {
    let mut phone = raw.trim().replace([' ', '-', '+'], "");
    if phone.starts_with('0') && phone.len() == 10 {
        phone = format!("254{}", &phone[1..]);
    }
    (phone.len() == 12
        && (phone.starts_with("2547") || phone.starts_with("2541"))
        && phone.bytes().all(|b| b.is_ascii_digit()))
    .then_some(phone)
}

fn setting(name: &str) -> Result<String, Error> {
    env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| err(503, &format!("M-Pesa is not configured: missing {name}")))
}

fn base_url() -> Result<&'static str, Error> {
    match env::var("MPESA_ENV").unwrap_or_else(|_| "sandbox".into()).as_str() {
        "sandbox" => Ok("https://sandbox.safaricom.co.ke"),
        "production" => Ok("https://api.safaricom.co.ke"),
        _ => Err(err(500, "MPESA_ENV must be sandbox or production")),
    }
}

async fn access_token(client: &reqwest::Client, base: &str, key: &str, secret: &str) -> R<String> {
    let response = client
        .get(format!("{base}/oauth/v1/generate?grant_type=client_credentials"))
        .basic_auth(key, Some(secret))
        .send()
        .await
        .map_err(|_| err(502, "could not reach M-Pesa authentication"))?;
    let status = response.status();
    let data: Value = response
        .json()
        .await
        .map_err(|_| err(502, "invalid M-Pesa authentication response"))?;
    if !status.is_success() {
        eprintln!("Daraja OAuth rejected request: HTTP {status}");
        return Err(err(502, "M-Pesa authentication failed; check Daraja credentials"));
    }
    data.get("access_token")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| err(502, "M-Pesa did not return an access token"))
}

pub async fn stk_push(State(a): S, User(user_id): User, b: Bytes) -> R {
    let input: StkRequest = body(&b)?;
    if !(1..=250_000).contains(&input.amount) {
        return Err(err(400, "M-Pesa top-up must be between KES 1 and KES 250,000"));
    }
    let phone = normalize_phone(&input.phone_number)
        .ok_or_else(|| err(400, "enter a valid Kenyan Safaricom number, e.g. 0712345678"))?;
    let base = base_url()?;
    let consumer_key = setting("MPESA_CONSUMER_KEY")?;
    let consumer_secret = setting("MPESA_CONSUMER_SECRET")?;
    let shortcode = setting("MPESA_SHORTCODE")?;
    if !(5..=7).contains(&shortcode.len()) || !shortcode.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err(503, "MPESA_SHORTCODE must be a valid PayBill or Till number"));
    }
    let passkey = setting("MPESA_PASSKEY")?;
    let callback = setting("MPESA_CALLBACK_URL")?;
    if !callback.starts_with("https://") {
        return Err(err(503, "MPESA_CALLBACK_URL must be a public HTTPS address"));
    }
    let transaction_type = env::var("MPESA_TRANSACTION_TYPE").unwrap_or_else(|_| "CustomerPayBillOnline".into());
    if transaction_type != "CustomerPayBillOnline" && transaction_type != "CustomerBuyGoodsOnline" {
        return Err(err(
            503,
            "MPESA_TRANSACTION_TYPE must be CustomerPayBillOnline or CustomerBuyGoodsOnline",
        ));
    }
    let timestamp = Utc::now().format("%Y%m%d%H%M%S").to_string();
    let password = STANDARD.encode(format!("{shortcode}{passkey}{timestamp}"));
    let reference = format!("CS{}", Utc::now().timestamp_millis());
    sqlx::query(
        "INSERT INTO mpesa_payments(user_id,account_reference,phone_number,amount,status) VALUES(?,?,?,?,'INITIATING')",
    )
    .bind(user_id)
    .bind(&reference)
    .bind(&phone)
    .bind(input.amount)
    .execute(&a.db)
    .await?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|_| err(500, "could not initialize payment client"))?;
    let token = match access_token(&client, base, &consumer_key, &consumer_secret).await {
        Ok(token) => token,
        Err(error) => {
            sqlx::query("UPDATE mpesa_payments SET status='FAILED',result_description='M-Pesa authentication failed' WHERE account_reference=?")
                .bind(&reference).execute(&a.db).await?;
            return Err(error);
        }
    };
    let payload = json!({
        "BusinessShortCode": shortcode,
        "Password": password,
        "Timestamp": timestamp,
        "TransactionType": transaction_type,
        "Amount": input.amount,
        "PartyA": phone,
        "PartyB": shortcode,
        "PhoneNumber": phone,
        "CallBackURL": callback,
        "AccountReference": reference,
        "TransactionDesc": "Cardspace wallet deposit"
    });
    let response = match client
        .post(format!("{base}/mpesa/stkpush/v1/processrequest"))
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            sqlx::query("UPDATE mpesa_payments SET status='REVIEW',result_description='M-Pesa request outcome is unknown; reconcile before retrying' WHERE account_reference=?")
                .bind(&reference).execute(&a.db).await?;
            return Err(err(
                502,
                "M-Pesa response timed out. Check the payment status before retrying.",
            ));
        }
    };
    let status = response.status();
    let data: Value = response
        .json()
        .await
        .map_err(|_| err(502, "invalid M-Pesa payment response"))?;
    if !status.is_success() || data.get("ResponseCode").and_then(Value::as_str) != Some("0") {
        let description = data
            .get("errorMessage")
            .or_else(|| data.get("ResponseDescription"))
            .and_then(Value::as_str)
            .unwrap_or("M-Pesa rejected the payment request");
        sqlx::query("UPDATE mpesa_payments SET status='FAILED',result_description=? WHERE account_reference=?")
            .bind(description.chars().take(500).collect::<String>())
            .bind(&reference)
            .execute(&a.db)
            .await?;
        return Err(err(
            502,
            "M-Pesa rejected the payment request; check your Daraja app and shortcode",
        ));
    }
    let merchant = data
        .get("MerchantRequestID")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let checkout = data
        .get("CheckoutRequestID")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if checkout.is_empty() {
        return Err(err(502, "M-Pesa did not return a checkout reference"));
    }
    sqlx::query("UPDATE mpesa_payments SET merchant_request_id=?,checkout_request_id=?,status='PENDING',result_description=? WHERE account_reference=?")
        .bind(merchant).bind(checkout)
        .bind(data.get("CustomerMessage").and_then(Value::as_str).unwrap_or("Approve the M-Pesa prompt on your phone"))
        .bind(&reference).execute(&a.db).await?;
    reply(
        202,
        json!({"status":"PENDING","message":"M-Pesa prompt sent. Enter your PIN on your phone to approve.","reference":reference,"checkout_request_id":checkout}),
    )
}

fn callback_value(items: &Value, name: &str) -> Option<String> {
    items
        .as_array()?
        .iter()
        .find(|item| item.get("Name").and_then(Value::as_str) == Some(name))
        .and_then(|item| item.get("Value"))
        .map(|v| v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string()))
}

async fn clearing_wallet(a: &App) -> R<i64> {
    if let Some(id) = sqlx::query_scalar::<_, i64>("SELECT account_id FROM mpesa_clearing_accounts WHERE id=1")
        .fetch_optional(&a.db)
        .await?
    {
        return Ok(id);
    }
    let suffix: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(28)
        .map(char::from)
        .collect();
    let email = format!("mpesa-clearing-{suffix}@invalid.invalid");
    let password: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(48)
        .map(char::from)
        .collect();
    let hash = bcrypt::hash(password, 10).map_err(|_| err(500, "could not initialize payment ledger"))?;
    sqlx::query("INSERT INTO users(email,password_hash,role) VALUES(?,?,'ADMIN')")
        .bind(email.clone())
        .bind(hash)
        .execute(&a.db)
        .await?;
    let user: i64 = sqlx::query_scalar("SELECT id FROM users WHERE email=?")
        .bind(email)
        .fetch_one(&a.db)
        .await?;
    let account = wallet::ensure(a, user).await?;
    sqlx::query("INSERT IGNORE INTO mpesa_clearing_accounts(id,account_id) VALUES(1,?)")
        .bind(account)
        .execute(&a.db)
        .await?;
    sqlx::query_scalar("SELECT account_id FROM mpesa_clearing_accounts WHERE id=1")
        .fetch_one(&a.db)
        .await
        .map_err(Into::into)
}
pub async fn callback(State(a): S, Json(payload): Json<Value>) -> R {
    let callback = &payload["Body"]["stkCallback"];
    let checkout = callback
        .get("CheckoutRequestID")
        .and_then(Value::as_str)
        .ok_or_else(|| err(400, "missing checkout request ID"))?;
    let result_code = callback
        .get("ResultCode")
        .and_then(Value::as_i64)
        .ok_or_else(|| err(400, "missing payment result code"))?;
    let description = callback
        .get("ResultDesc")
        .and_then(Value::as_str)
        .unwrap_or("M-Pesa payment result");
    let payment: Option<(i64, i64, String, String)> =
        sqlx::query_as("SELECT id,user_id,phone_number,status FROM mpesa_payments WHERE checkout_request_id=?")
            .bind(checkout)
            .fetch_optional(&a.db)
            .await?;
    let Some((payment_id, user_id, expected_phone, current_status)) = payment else {
        eprintln!("Unmatched M-Pesa callback for checkout {checkout}");
        return reply(200, json!({"ResultCode":0,"ResultDesc":"Callback received"}));
    };
    if current_status == "SUCCESS" || current_status == "FAILED" {
        return reply(200, json!({"ResultCode":0,"ResultDesc":"Callback already processed"}));
    }
    if result_code != 0 {
        sqlx::query("UPDATE mpesa_payments SET status='FAILED',result_code=?,result_description=? WHERE id=? AND status='PENDING'")
            .bind(result_code).bind(description.chars().take(500).collect::<String>()).bind(payment_id)
            .execute(&a.db).await?;
        return reply(200, json!({"ResultCode":0,"ResultDesc":"Callback processed"}));
    }
    let metadata = &callback["CallbackMetadata"]["Item"];
    let amount = callback_value(metadata, "Amount").and_then(|v| v.parse::<i64>().ok());
    let receipt = callback_value(metadata, "MpesaReceiptNumber").unwrap_or_default();
    let phone = callback_value(metadata, "PhoneNumber").unwrap_or_default();
    if receipt.is_empty() || amount.is_none() || phone != expected_phone {
        sqlx::query("UPDATE mpesa_payments SET status='REVIEW',result_code=0,result_description='Payment metadata requires manual review' WHERE id=?")
            .bind(payment_id).execute(&a.db).await?;
        return reply(
            200,
            json!({"ResultCode":0,"ResultDesc":"Payment requires reconciliation"}),
        );
    }
    let clearing = clearing_wallet(&a).await?;
    let destination = wallet::ensure(&a, user_id).await?;
    let mut tx = a.db.begin().await?;
    let row: Option<(String, i64)> = sqlx::query_as("SELECT status,amount FROM mpesa_payments WHERE id=? FOR UPDATE")
        .bind(payment_id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some((status, expected_amount)) = row else {
        tx.rollback().await?;
        return reply(200, json!({"ResultCode":0}));
    };
    if status == "SUCCESS" {
        tx.commit().await?;
        return reply(200, json!({"ResultCode":0,"ResultDesc":"Already credited"}));
    }
    if status != "PENDING" || amount != Some(expected_amount) {
        sqlx::query("UPDATE mpesa_payments SET status='REVIEW',result_code=0,result_description='Amount mismatch; manual reconciliation required' WHERE id=?")
            .bind(payment_id).execute(&mut *tx).await?;
        tx.commit().await?;
        return reply(
            200,
            json!({"ResultCode":0,"ResultDesc":"Payment requires reconciliation"}),
        );
    }
    let reference = format!("MP-{receipt}");
    let key = format!("mpesa-{payment_id}");
    let hash: String = sqlx::query_scalar("SELECT SHA2(?,256)")
        .bind(format!("mpesa|{user_id}|{expected_amount}|{receipt}"))
        .fetch_one(&mut *tx)
        .await?;
    let transfer_id = sqlx::query("INSERT INTO wallet_transfers(reference,sender_account_id,recipient_account_id,amount,currency,memo,status,idempotency_key,request_hash) VALUES(?,?,?,?, 'KES','M-Pesa wallet deposit','POSTED',?,?)")
        .bind(&reference).bind(clearing).bind(destination).bind(expected_amount).bind(&key).bind(&hash)
        .execute(&mut *tx).await?.last_insert_id() as i64;
    sqlx::query("INSERT INTO wallet_entries(transfer_id,account_id,amount_signed) VALUES(?,?,?),(?,?,?)")
        .bind(transfer_id)
        .bind(clearing)
        .bind(-expected_amount)
        .bind(transfer_id)
        .bind(destination)
        .bind(expected_amount)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO notifications(user_id,kind,title,message,reference) VALUES(?,'MPESA_DEPOSIT','M-Pesa deposit received',?,?)")
        .bind(user_id).bind(format!("Your M-Pesa deposit of KES {expected_amount} has been credited."))
        .bind(&reference).execute(&mut *tx).await?;
    sqlx::query("UPDATE mpesa_payments SET status='SUCCESS',result_code=0,result_description=?,mpesa_receipt=?,wallet_transfer_id=?,completed_at=UTC_TIMESTAMP() WHERE id=?")
        .bind(description.chars().take(500).collect::<String>()).bind(&receipt).bind(transfer_id).bind(payment_id)
        .execute(&mut *tx).await?;
    tx.commit().await?;
    audit(
        &a,
        user_id,
        "MPESA_DEPOSIT_CREDITED",
        "MPESA_PAYMENT",
        payment_id,
        json!({"amount":expected_amount,"currency":"KES","receipt":receipt,"wallet_transfer_id":transfer_id}),
    )
    .await;
    reply(200, json!({"ResultCode":0,"ResultDesc":"Payment credited"}))
}

pub async fn history(State(a): S, User(user_id): User) -> R {
    let rows: Vec<Value> = sqlx::query("SELECT id,account_reference,phone_number,amount,status,mpesa_receipt,result_description,created_at,completed_at FROM mpesa_payments WHERE user_id=? ORDER BY id DESC LIMIT 50")
        .bind(user_id).fetch_all(&a.db).await?.into_iter().map(|row| json!({
            "id": row.get::<i64,_>("id"),
            "reference": row.get::<String,_>("account_reference"),
            "phone_number": row.get::<String,_>("phone_number"),
            "amount": row.get::<i64,_>("amount"),
            "status": row.get::<String,_>("status"),
            "mpesa_receipt": row.get::<Option<String>,_>("mpesa_receipt"),
            "result_description": row.get::<Option<String>,_>("result_description"),
            "created_at": row.get::<chrono::DateTime<Utc>,_>("created_at"),
            "completed_at": row.get::<Option<chrono::DateTime<Utc>>,_>("completed_at")
        })).collect();
    reply(200, rows)
}
