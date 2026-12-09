use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::RwLock;

pub struct BridgeConn {
    pub conn: quinn::Connection,
    pub hostname: String,
    pub tags: Vec<String>,
    pub labels: HashMap<String, String>,
    /// Reported by the bridge at registration. Not consumed from this
    /// in-memory copy: the `host_capabilities` tool queries the bridge live,
    /// and the same value is persisted in the `bridges` SQLite table.
    #[allow(dead_code)]
    pub capabilities: Vec<String>,
    pub version: String,
    /// Reported by the bridge at registration; also persisted in the
    /// `bridges` SQLite table. Not read from the in-memory copy yet.
    #[allow(dead_code)]
    pub machine_id: String,
    pub os_info: String,
    pub registered_at: Instant,
    pub last_heartbeat: RwLock<Instant>,
    pub control_send: tokio::sync::Mutex<quinn::SendStream>,
}

impl BridgeConn {
    pub async fn send_control_frame(&self, msg: &serde_json::Value) -> anyhow::Result<()> {
        let mut send = self.control_send.lock().await;
        let data = serde_json::to_vec(msg)?;
        let len = (data.len() as u32).to_le_bytes();
        tokio::io::AsyncWriteExt::write_all(&mut *send, &len).await?;
        tokio::io::AsyncWriteExt::write_all(&mut *send, &data).await?;
        Ok(())
    }
}

pub struct BridgeInfo {
    pub hostname: String,
    pub tags: Vec<String>,
    pub labels: HashMap<String, String>,
    /// Registration-time metadata, retained for future surfacing in
    /// `host_list`. No caller reads these yet.
    #[allow(dead_code)]
    pub version: String,
    #[allow(dead_code)]
    pub os_info: String,
    pub online: bool,
    #[allow(dead_code)]
    pub registered_secs_ago: u64,
    pub remote_addr: Option<String>,
}

pub struct BridgeRegistry {
    connections: RwLock<HashMap<String, Arc<BridgeConn>>>,
}

impl BridgeRegistry {
    pub fn new() -> Self {
        Self {
            connections: RwLock::new(HashMap::new()),
        }
    }

    pub async fn register(&self, conn: BridgeConn) -> Result<(), String> {
        let hostname = conn.hostname.clone();
        let version = conn.version.clone();
        let mut map = self.connections.write().await;
        // 重注册（bridge 重启）替换旧连接：旧连接已死，留着只会让中继打到死连接上。
        if let Some(old) = map.insert(hostname.clone(), Arc::new(conn)) {
            old.conn.close(quinn::VarInt::from_u32(0), b"replaced");
            tracing::info!(hostname = %old.hostname, "bridge re-registered, old connection closed");
        }
        tracing::info!(%hostname, %version, "bridge registered");
        Ok(())
    }

    /// 只摘除指定连接：旧连接的清理任务晚于重注册到达时，不得误删新连接。
    pub async fn unregister(&self, hostname: &str, conn: &quinn::Connection) {
        let mut map = self.connections.write().await;
        if map
            .get(hostname)
            .is_some_and(|c| c.conn.stable_id() == conn.stable_id())
        {
            map.remove(hostname);
            tracing::info!(hostname = %hostname, "bridge unregistered");
        }
    }

    pub async fn get(&self, hostname: &str) -> Option<Arc<BridgeConn>> {
        self.connections.read().await.get(hostname).cloned()
    }

    pub async fn list(&self) -> Vec<BridgeInfo> {
        let map = self.connections.read().await;
        let heartbeat_timeout = std::time::Duration::from_secs(30);
        let mut result = Vec::with_capacity(map.len());
        for c in map.values() {
            let hb_elapsed = c.last_heartbeat.read().await.elapsed();
            result.push(BridgeInfo {
                hostname: c.hostname.clone(),
                tags: c.tags.clone(),
                labels: c.labels.clone(),
                version: c.version.clone(),
                os_info: c.os_info.clone(),
                online: c.conn.close_reason().is_none() && hb_elapsed < heartbeat_timeout,
                registered_secs_ago: c.registered_at.elapsed().as_secs(),
                remote_addr: Some(c.conn.remote_address().to_string()),
            });
        }
        result
    }

    pub async fn update_heartbeat(&self, hostname: &str) {
        if let Some(conn) = self.connections.read().await.get(hostname) {
            *conn.last_heartbeat.write().await = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;

    /// 回环 QUIC 连接对：server 侧连接用于注册表身份比较。
    async fn conn_pair() -> (quinn::Connection, quinn::Connection) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let server_config =
            quinn::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let server = quinn::Endpoint::server(
            server_config,
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        let outgoing = client.connect(addr, "localhost").unwrap();
        let incoming = server.accept().await.unwrap();
        let server_conn = incoming.await.unwrap();
        let client_conn = outgoing.await.unwrap();
        (server_conn, client_conn)
    }

    async fn dummy_connection() -> quinn::Connection {
        conn_pair().await.0
    }

    fn bridge_conn(conn: quinn::Connection, hostname: &str) -> BridgeConn {
        let (send, _recv) = conn.open_bi().now_or_never().unwrap().unwrap();
        BridgeConn {
            conn,
            hostname: hostname.to_string(),
            tags: Vec::new(),
            labels: HashMap::new(),
            capabilities: Vec::new(),
            version: "test".into(),
            machine_id: String::new(),
            os_info: String::new(),
            registered_at: Instant::now(),
            last_heartbeat: RwLock::new(Instant::now()),
            control_send: tokio::sync::Mutex::new(send),
        }
    }

    #[tokio::test]
    async fn empty_registry_lists_nothing() {
        let reg = BridgeRegistry::new();
        assert!(reg.list().await.is_empty());
        assert!(reg.get("nope").await.is_none());
    }

    #[tokio::test]
    async fn unregister_missing_host_is_noop() {
        let reg = BridgeRegistry::new();
        reg.unregister("missing", &dummy_connection().await).await;
        assert!(reg.list().await.is_empty());
    }

    #[tokio::test]
    async fn reregister_replaces_and_closes_old_connection() {
        let reg = BridgeRegistry::new();
        let (old_server, old_client) = conn_pair().await;
        reg.register(bridge_conn(old_server, "h")).await.unwrap();
        let (new_server, _new_client) = conn_pair().await;
        reg.register(bridge_conn(new_server, "h")).await.unwrap();
        // 旧连接被替换关闭，客户端侧能感知
        old_client.closed().await;
        let cur = reg.get("h").await.unwrap();
        assert!(cur.conn.close_reason().is_none());
    }

    #[tokio::test]
    async fn unregister_stale_connection_keeps_current() {
        let reg = BridgeRegistry::new();
        let (old_server, _old_client) = conn_pair().await;
        let old_id = bridge_conn(old_server, "h");
        let old_conn = old_id.conn.clone();
        reg.register(old_id).await.unwrap();
        let (new_server, _new_client) = conn_pair().await;
        reg.register(bridge_conn(new_server, "h")).await.unwrap();
        // 旧连接的清理任务晚到：不得摘除新连接
        reg.unregister("h", &old_conn).await;
        assert!(reg.get("h").await.is_some());
        reg.unregister("h", &reg.get("h").await.unwrap().conn.clone())
            .await;
        assert!(reg.get("h").await.is_none());
    }

    #[tokio::test]
    async fn update_heartbeat_missing_host_is_noop() {
        let reg = BridgeRegistry::new();
        reg.update_heartbeat("missing").await;
        assert!(reg.list().await.is_empty());
    }
}
