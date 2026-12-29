# Cardspace

Cardspace is a card and transaction management application built with Rust, MySQL, and a lightweight browser interface. Users can manage card records, record transactions, review spending summaries, and submit requests for administrator approval. Administrators can manage roles, spending limits, approvals, risk alerts, and audit history.

> **Important:** Cardspace currently records and manages transaction data. It is not connected to a card network, bank, mobile-money provider, or payment processor. A transaction record in Cardspace does not move money.

## Technology

- **Backend:** Rust (Axum, Tokio, SQLx)
- **Database:** MySQL
- **Optional cache:** Redis (the API continues without Redis)
- **Authentication:** JWT bearer tokens and bcrypt password hashes
- **Frontend:** HTML and vanilla JavaScript embedded into the Rust binary
- **Hosting:** Railway

## Repository layout

```text
src/            API server (src/bin/migrate-legacy.rs imports old Python data)
web/            Browser interface, compiled into the binary
schema.sql      Database tables, applied at startup
scripts/        Concurrency tests for spending limits and wallet transfers
```

## Requirements

- Rust 1.91 or newer
- MySQL 8-compatible database
- Redis is optional
- A JWT signing secret containing at least 32 characters

## Configuration

Set the following environment variables for the API:

| Variable | Required | Description |
| --- | --- | --- |
| `DATABASE_DSN` | One database option required | `user:password@tcp(host:3306)/name`, or a `mysql://` URL (`DATABASE_URL` also works). If omitted, the individual database settings below are used. |
| `DATABASE_USERNAME` | If no DSN | MySQL username |
| `DATABASE_PASSWORD` | If no DSN | MySQL password |
| `DATABASE_ADDRESS` | If no DSN | MySQL host and port, for example `127.0.0.1:3306` |
| `DATABASE_NAME` | If no DSN | Database name |
| `JWT_SECRET` | Yes | Random secret of at least 32 characters |
| `PORT` | No | HTTP port; defaults to `8080` |
| `REDIS_ADDRESS` | No | Redis host and port; Redis is optional |
| `REDIS_PASSWORD` | No | Redis password, if configured |
| `CORS_ORIGIN` | Recommended | Exact trusted frontend origin. The default is `*`; set a specific origin in production. |
| `ADMIN_EMAIL` | Optional | Email address to promote to administrator when that account exists during API startup. |\n| `MPESA_ENV` | Optional | `sandbox` (default) or `production`. |\n| `MPESA_CONSUMER_KEY` | For M-Pesa | Daraja app consumer key. |\n| `MPESA_CONSUMER_SECRET` | For M-Pesa | Daraja app consumer secret. |\n| `MPESA_SHORTCODE` | For M-Pesa | Your approved PayBill or Till shortcode. |\n| `MPESA_TRANSACTION_TYPE` | Optional | `CustomerPayBillOnline` (default) or `CustomerBuyGoodsOnline` for Till. |\n| `MPESA_PASSKEY` | For STK Push | Daraja Lipa Na M-Pesa Online passkey. |\n| `MPESA_CALLBACK_URL` | For M-Pesa | Public HTTPS URL ending in `/api/v1/webhooks/mpesa/callback`. |

Do not commit production secrets to Git. Configure them as service environment variables in Railway or your local environment.

To generate a JWT secret locally:

```sh
openssl rand -hex 32
```

## Run locally

1. Create a MySQL database and user, then grant the user access to that database.
2. Set the required environment variables.
3. Start the API:

```sh
cargo run --release
```

The API applies its database migrations at startup and serves the web interface and API from the same process. Open `http://localhost:8080` (or the port configured in `PORT`).

## Run tests

```sh
cargo test
```

## Main API routes

All routes except registration, login, and health require an `Authorization: Bearer <token>` header.

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/health` | API and database health |
| POST | `/api/v1/auth/register` | Register an account |
| POST | `/api/v1/auth/login` | Sign in |
| GET | `/api/v1/users/me` | Current account |
| GET, POST | `/api/v1/cards` | List and create cards |
| GET, PUT, DELETE | `/api/v1/cards/{id}` | Read, update, and delete a card |
| POST | `/api/v1/cards/{id}/activate` | Activate a card |
| POST | `/api/v1/cards/{id}/deactivate` | Deactivate a card |
| GET, POST | `/api/v1/transactions` | List and record transactions |
| GET | `/api/v1/transactions/summary` | Spending summary |
| GET | `/api/v1/transactions/{id}` | Transaction details |
| GET | `/api/v1/approvals` | List the current user's approval requests |
| POST | `/api/v1/approvals` | Request approval |

Administrator routes are under `/api/v1/admin` and require the `ADMIN` role. They cover user roles, card limits, approvals, risk alerts, and audit logs.

## Security notes

- Passwords are hashed with bcrypt.
- API sessions use signed JWT bearer tokens with a 24-hour expiry.
- The API validates ownership before exposing user card and transaction records.
- Request headers must arrive within 5 seconds and requests are cut off after 30 seconds.
- Responses include basic browser security headers.
- Request JSON bodies are size-limited and reject unknown fields.
- Configure a specific `CORS_ORIGIN` for production rather than relying on the permissive local default.
- Use HTTPS in production and rotate secrets if they are exposed.

## Railway deployment

Deploy from the repository root; the `Dockerfile` builds the service. If your Railway service has its root directory set to `go-backend`, clear that setting first. Attach a MySQL service and provide its connection settings to the API. Set `JWT_SECRET`, `CORS_ORIGIN`, and, if required, `ADMIN_EMAIL` in the API service variables. Redis is optional.

The application runs migrations during startup. Back up the MySQL database before deploying schema changes, and verify the deployment health endpoint after each release:

```text
GET https://YOUR-API-DOMAIN/health
```

## Product status and next steps

Current capabilities include card records, activation controls, transaction records, summaries, CSV export in the browser, spending limits, approval requests, administrator controls, risk alerts, and audit history.

### M-Pesa Daraja wallet deposits\n\nCardspace includes a server-side Daraja STK Push integration. Authenticated users can request a wallet deposit; the callback matches the stored checkout request, checks the confirmed amount and phone number, and posts the wallet credit once using a double-entry clearing account. Duplicate callbacks do not create duplicate credits.\n\nConfigure the `MPESA_*` variables above in Railway. Start with `MPESA_ENV=sandbox`, create a Daraja sandbox app, and use Safaricom's sandbox test shortcode and passkey. Set `MPESA_CALLBACK_URL` to the public HTTPS callback URL. For live payments, use your own approved production credentials and shortcode, set `MPESA_ENV=production`, and ensure your business is authorised to collect and hold funds for wallet deposits. A successful STK prompt response is not a successful payment; only the callback confirmation credits the Cardspace wallet.\n\nBefore treating this as a production financial service, complete Daraja sandbox end-to-end testing, backup/restore drills, monitoring, security review, and any applicable payment-service licensing and safeguarding requirements.


