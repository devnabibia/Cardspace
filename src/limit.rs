//! 12 authentication attempts per client IP per 15 minutes. Redis shares the count between
//! instances; without it (or if it fails) each process counts in memory.
use crate::*;
use axum::extract::Request;
use std::{net::IpAddr, sync::Mutex};

const MAX: u64 = 12;
const WINDOW: Duration = Duration::from_secs(900);
const SCRIPT: &str = "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('PEXPIRE',KEYS[1],ARGV[1]); end; return {n,redis.call('PTTL',KEYS[1])}";

pub struct Limiter {
    redis: Option<redis::aio::ConnectionManager>,
    hits: Mutex<HashMap<IpAddr, (u64, Instant)>>,
}
impl Limiter {
    pub async fn new() -> Self {
        let address = env::var("REDIS_ADDRESS")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "127.0.0.1:6379".into());
        let password = env::var("REDIS_PASSWORD").ok().filter(|v| !v.is_empty());
        let (host, port) = address.rsplit_once(':').unwrap_or((&address, "6379"));
        let info = redis::ConnectionInfo {
            addr: redis::ConnectionAddr::Tcp(host.into(), port.parse().unwrap_or(6379)),
            redis: redis::RedisConnectionInfo {
                password,
                ..Default::default()
            },
        };
        let connect = async { redis::Client::open(info)?.get_connection_manager().await };
        let redis = match tokio::time::timeout(Duration::from_secs(3), connect).await {
            Ok(Ok(c)) => Some(c),
            _ => {
                println!("Redis unavailable; rate limits are counted per process");
                None
            }
        };
        Self {
            redis,
            hits: Default::default(),
        }
    }
    /// Err carries the number of seconds to wait.
    async fn check(&self, ip: IpAddr) -> Result<(), u64> {
        if let Some(mut c) = self.redis.clone() {
            let script = redis::Script::new(SCRIPT);
            let mut call = script.prepare_invoke();
            call.key(format!("cardspace:auth-rate:{ip}"))
                .arg(WINDOW.as_millis() as u64);
            if let Ok(Ok((count, ttl))) =
                tokio::time::timeout(Duration::from_secs(1), call.invoke_async::<(u64, i64)>(&mut c)).await
            {
                return if count > MAX {
                    Err(ttl.max(0) as u64 / 1000 + 1)
                } else {
                    Ok(())
                };
            }
        }
        self.count(ip)
    }
    fn count(&self, ip: IpAddr) -> Result<(), u64> {
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if hits.len() > 10_000 {
            hits.retain(|_, v| v.1.elapsed() < WINDOW)
        }
        let e = hits.entry(ip).or_insert((0, Instant::now()));
        if e.1.elapsed() >= WINDOW {
            *e = (0, Instant::now())
        }
        if e.0 >= MAX {
            return Err(WINDOW.saturating_sub(e.1.elapsed()).as_secs() + 1);
        }
        e.0 += 1;
        Ok(())
    }
}
pub async fn guard(
    State(a): S,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: middleware::Next,
) -> Response {
    match a.limiter.check(addr.ip()).await {
        Ok(()) => next.run(req).await,
        Err(wait) => (
            [(header::RETRY_AFTER, wait.to_string())],
            err(429, "too many authentication attempts; try again later"),
        )
            .into_response(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocks_after_twelve_attempts_per_address() {
        let l = Limiter {
            redis: None,
            hits: Default::default(),
        };
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!((0..12).all(|_| l.count(ip).is_ok()));
        assert!(l.count(ip).is_err());
        assert!(l.count("10.0.0.2".parse().unwrap()).is_ok());
    }
}
