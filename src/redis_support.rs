use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use redis::aio::MultiplexedConnection;
use tokio::sync::Mutex;

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(crate) struct RedisPool {
    client: redis::Client,
    connection: Arc<Mutex<Option<Arc<MultiplexedConnection>>>>,
    target_label: String,
}

impl std::fmt::Debug for RedisPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisPool")
            .field("target_label", &self.target_label)
            .finish_non_exhaustive()
    }
}

impl RedisPool {
    pub(crate) fn from_client(client: redis::Client, target_label: impl Into<String>) -> Self {
        Self {
            client,
            connection: Default::default(),
            target_label: target_label.into(),
        }
    }

    async fn connect(&self) -> Result<Arc<MultiplexedConnection>> {
        let mut slot = self.connection.lock().await;
        if let Some(connection) = slot.as_ref() {
            return Ok(connection.clone());
        }
        let config = redis::AsyncConnectionConfig::new()
            .set_connection_timeout(Some(TIMEOUT))
            .set_response_timeout(Some(TIMEOUT));
        let connection = Arc::new(
            self.client
                .get_multiplexed_async_connection_with_config(&config)
                .await?,
        );
        *slot = Some(connection.clone());
        Ok(connection)
    }

    // Never resend a command after an ambiguous failure. A late timeout
    // must not discard a newer connection installed by another request.
    pub(crate) async fn query<T: redis::FromRedisValue>(&self, cmd: &redis::Cmd) -> Result<T> {
        let deadline = tokio::time::Instant::now() + TIMEOUT;
        let current = tokio::time::timeout_at(deadline, self.connect()).await??;
        let mut connection = current.as_ref().clone();
        let result = tokio::time::timeout_at(deadline, cmd.query_async(&mut connection)).await;
        if !matches!(result, Ok(Ok(_))) {
            let mut slot = self.connection.lock().await;
            if slot
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &current))
            {
                *slot = None;
            }
        }
        Ok(result??)
    }

    pub(crate) async fn ready(&self) -> Result<()> {
        let pong: String = self
            .query(&redis::cmd("PING"))
            .await
            .context("failed to ping Redis backend")?;
        anyhow::ensure!(pong == "PONG", "unexpected Redis PING response");
        Ok(())
    }
}

#[cfg(test)]
mod wait_tests {
    use super::*;

    fn pool() -> RedisPool {
        let url = std::env::var("FLORIA_REDIS_TEST_URL").expect("isolated Redis required");
        RedisPool::from_client(redis::Client::open(url).unwrap(), "test")
    }

    #[tokio::test]
    async fn unanswered_command_discards_connection() {
        let pool = pool();
        let key = format!("deadline-empty-{}", uuid::Uuid::new_v4());
        let started = std::time::Instant::now();
        assert!(
            pool.query::<redis::Value>(redis::cmd("BLPOP").arg(key).arg(0))
                .await
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(7));
        assert!(pool.connection.lock().await.is_none());
        pool.ready().await.unwrap();
    }

    #[tokio::test]
    async fn final_pool_owner_can_drop_on_async_worker() {
        let pool = pool();
        pool.ready().await.unwrap();
        drop(pool);
    }

    #[tokio::test]
    async fn unanswered_redis_setup_finishes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            use std::io::Read;
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(7)))
                .unwrap();
            let mut data = [0; 4096];
            while matches!(socket.read(&mut data), Ok(n) if n > 0) {}
        });
        let pool = RedisPool::from_client(
            redis::Client::open(format!("redis://{address}/")).unwrap(),
            "test",
        );
        let started = std::time::Instant::now();
        assert!(pool.ready().await.is_err());
        assert!(started.elapsed() < Duration::from_secs(7));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn bounded_connection_preserves_binary_commands_and_transactions() {
        let pool = pool();
        let mut connection = pool.connect().await.unwrap().as_ref().clone();
        let bytes = vec![0, 255, 13, 10, 42];
        redis::cmd("SET")
            .arg("deadline-binary")
            .arg(&bytes)
            .query_async::<()>(&mut connection)
            .await
            .unwrap();
        let value: Vec<u8> = redis::cmd("GET")
            .arg("deadline-binary")
            .query_async(&mut connection)
            .await
            .unwrap();
        assert_eq!(value, bytes);
        let result: (Vec<u8>, i64) = redis::pipe()
            .atomic()
            .cmd("GET")
            .arg("deadline-binary")
            .cmd("DEL")
            .arg("deadline-binary")
            .query_async(&mut connection)
            .await
            .unwrap();
        assert_eq!(result, (bytes, 1));
    }
}
