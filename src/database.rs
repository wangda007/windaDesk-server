use hbb_common::{bail, log, tokio, ResultType};
use sqlx::{
    mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode},
    ConnectOptions, MySqlPool, Row,
};
use std::{str::FromStr, time::Duration};

// Pool sizing / keep-alive. MySQL kills idle connections after
// `wait_timeout` (8h by default); recycling connections well below that
// and pinging before each use keeps the pool free of dead connections.
const DEFAULT_MAX_CONNECTIONS: u32 = 20;
const MIN_CONNECTIONS: u32 = 2;
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_LIFETIME: Duration = Duration::from_secs(1800);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(300);
// Startup retry: MySQL may come up after hbbs (e.g. host reboot).
const CONNECT_RETRIES: u32 = 6;
const CONNECT_RETRY_DELAY: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct Database {
    pool: MySqlPool,
}

#[derive(Default)]
pub struct Peer {
    pub guid: Vec<u8>,
    pub id: String,
    pub uuid: Vec<u8>,
    pub pk: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub info: String,
    pub status: Option<i64>,
}

#[derive(Default, serde_derive::Serialize)]
pub struct DevicePeer {
    pub id: String,
    pub info: String,
    pub status: Option<i64>,
    pub note: Option<String>,
    pub created_at: String,
}

// Hide the password part of a mysql url for logging.
pub fn mask_db_url(url: &str) -> String {
    if let Some(scheme_end) = url.find("://") {
        let rest = &url[scheme_end + 3..];
        if let Some(at) = rest.rfind('@') {
            let cred = &rest[..at];
            if let Some(colon) = cred.find(':') {
                return format!(
                    "{}://{}:****{}",
                    &url[..scheme_end],
                    &cred[..colon],
                    &rest[at..]
                );
            }
        }
    }
    url.to_owned()
}

impl Database {
    pub async fn new(url: &str) -> ResultType<Database> {
        if !url.starts_with("mysql://") {
            bail!(
                "DB_URL must be a MySQL url like mysql://user:password@host:3306/dxpdesk, got: {}",
                mask_db_url(url)
            );
        }
        let n: u32 = std::env::var("MAX_DATABASE_CONNECTIONS")
            .unwrap_or_default()
            .parse()
            .unwrap_or(DEFAULT_MAX_CONNECTIONS);
        log::info!("MAX_DATABASE_CONNECTIONS={}", n);
        let mut opt = MySqlConnectOptions::from_str(url)?;
        // MySQL 5.7 ships yaSSL/old TLS that rustls cannot negotiate, which
        // shows up as "Bad handshake". Default to no TLS (typical intranet
        // deployment); append ?ssl-mode=required to DB_URL to force TLS.
        if !url.contains("ssl-mode") {
            opt = opt.ssl_mode(MySqlSslMode::Disabled);
        }
        opt.log_statements(log::LevelFilter::Debug);
        Self::ensure_database(url).await;
        let mut pool = None;
        for i in 0..CONNECT_RETRIES {
            match MySqlPoolOptions::new()
                .max_connections(n)
                .min_connections(MIN_CONNECTIONS)
                .acquire_timeout(ACQUIRE_TIMEOUT)
                .idle_timeout(IDLE_TIMEOUT)
                .max_lifetime(MAX_LIFETIME)
                .test_before_acquire(true)
                .connect_with(opt.clone())
                .await
            {
                Ok(p) => {
                    pool = Some(p);
                    break;
                }
                Err(err) => {
                    log::error!(
                        "Failed to connect to MySQL ({}) attempt {}/{}: {}",
                        mask_db_url(url),
                        i + 1,
                        CONNECT_RETRIES,
                        err
                    );
                    if i + 1 < CONNECT_RETRIES {
                        tokio::time::sleep(CONNECT_RETRY_DELAY).await;
                    }
                }
            }
        }
        let Some(pool) = pool else {
            bail!(
                "Cannot connect to MySQL at {} after {} attempts, please check DB_URL and that MySQL is running",
                mask_db_url(url),
                CONNECT_RETRIES
            );
        };
        let db = Database { pool };
        db.create_tables().await?;
        db.ensure_deleted_at_column().await;
        db.spawn_keepalive();
        Ok(db)
    }

    // Creates the database itself when missing (replaces init_mysql.sql), so
    // a fresh MySQL only needs an account with CREATE privilege. Failures are
    // only logged: the database may already exist or the account may lack
    // CREATE, in which case the normal pool connection below decides.
    async fn ensure_database(url: &str) {
        let Some(scheme_end) = url.find("://") else {
            return;
        };
        let Some(slash) = url[scheme_end + 3..].find('/') else {
            return;
        };
        let server_url = &url[..scheme_end + 3 + slash];
        let db_name = url[scheme_end + 3 + slash + 1..]
            .split('?')
            .next()
            .unwrap_or_default();
        if db_name.is_empty()
            || !db_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        {
            log::warn!("Skip auto-creating database, invalid name: {}", db_name);
            return;
        }
        let opt = match MySqlConnectOptions::from_str(server_url) {
            Ok(mut opt) => {
                if !url.contains("ssl-mode") {
                    opt = opt.ssl_mode(MySqlSslMode::Disabled);
                }
                opt
            }
            Err(err) => {
                log::warn!("Skip auto-creating database: {}", err);
                return;
            }
        };
        match opt.connect().await {
            Ok(mut conn) => {
                match sqlx::query(&format!(
                    "create database if not exists `{}` default character set utf8mb4",
                    db_name
                ))
                .execute(&mut conn)
                .await
                {
                    Ok(_) => log::info!("Database `{}` is ready", db_name),
                    Err(err) => log::warn!("Cannot auto-create database `{}`: {}", db_name, err),
                }
            }
            Err(err) => {
                log::warn!(
                    "Cannot connect to MySQL server ({}) to auto-create database: {}",
                    mask_db_url(server_url),
                    err
                );
            }
        }
    }

    // Periodic ping so even a fully idle pool never hands out a connection
    // that MySQL has silently dropped (wait_timeout).
    fn spawn_keepalive(&self) {
        let pool = self.pool.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(KEEPALIVE_INTERVAL).await;
                if let Err(err) = sqlx::query("select 1").execute(&pool).await {
                    log::warn!("MySQL keepalive ping failed: {}", err);
                }
            }
        });
    }

    async fn create_tables(&self) -> ResultType<()> {
        // MySQL 5.7: no "create index if not exists", so all indexes are
        // inlined in create table; no "without rowid" (InnoDB clustered PK).
        sqlx::query(
            "create table if not exists peer (
                guid varbinary(16) not null,
                id varchar(100) not null,
                uuid varbinary(64) not null,
                pk varbinary(128) not null,
                created_at datetime not null default current_timestamp,
                `user` varbinary(64) default null,
                status tinyint default null,
                note varchar(300) default null,
                info text not null,
                deleted_at datetime default null,
                primary key (guid),
                unique key index_peer_id (id),
                key index_peer_user (`user`),
                key index_peer_created_at (created_at),
                key index_peer_status (status)
            ) engine=InnoDB default charset=utf8mb4",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // Adds the soft-delete column to databases created before this feature.
    // MySQL errors on duplicate columns, so check information_schema first.
    async fn ensure_deleted_at_column(&self) {
        let exists = sqlx::query(
            "select 1 from information_schema.columns \
             where table_schema = database() and table_name = 'peer' \
             and column_name = 'deleted_at'",
        )
        .fetch_optional(&self.pool)
        .await;
        if let Ok(None) = exists {
            let _ = sqlx::query("alter table peer add column deleted_at datetime default null")
                .execute(&self.pool)
                .await;
        }
    }

    pub async fn get_peer(&self, id: &str) -> ResultType<Option<Peer>> {
        let row = sqlx::query(
            "select guid, id, uuid, pk, `user`, cast(status as signed) status, info \
             from peer where id = ? and deleted_at is null",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| Peer {
            guid: r.try_get("guid").unwrap_or_default(),
            id: r.try_get("id").unwrap_or_default(),
            uuid: r.try_get("uuid").unwrap_or_default(),
            pk: r.try_get("pk").unwrap_or_default(),
            user: r.try_get("user").unwrap_or_default(),
            status: r.try_get("status").unwrap_or_default(),
            info: r.try_get("info").unwrap_or_default(),
        }))
    }

    pub async fn insert_peer(
        &self,
        id: &str,
        uuid: &[u8],
        pk: &[u8],
        info: &str,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        // A soft-deleted peer keeps its row (unique id index), so re-registering
        // revives it in place: keep the original guid, refresh keys, clear deleted_at.
        // Only the same device (matching uuid) may revive an id; otherwise the row
        // is left untouched and the uuid check below returns an error (-> SERVER_ERROR).
        // MySQL 5.7 has no "on conflict ... returning", so use
        // "on duplicate key update" with conditional IF() and re-select the guid.
        sqlx::query(
            "insert into peer(guid, id, uuid, pk, info) values(?, ?, ?, ?, ?) \
             on duplicate key update \
             pk = if(uuid = values(uuid), values(pk), pk), \
             info = if(uuid = values(uuid), values(info), info), \
             deleted_at = if(uuid = values(uuid), null, deleted_at)",
        )
        .bind(&guid)
        .bind(id)
        .bind(uuid)
        .bind(pk)
        .bind(info)
        .execute(&self.pool)
        .await?;
        let row = sqlx::query("select guid, uuid from peer where id = ?")
            .bind(id)
            .fetch_one(&self.pool)
            .await?;
        let stored_uuid: Vec<u8> = row.try_get("uuid").unwrap_or_default();
        if stored_uuid != uuid {
            bail!("id {} is already registered by another device", id);
        }
        Ok(row.try_get::<Vec<u8>, _>("guid").unwrap_or(guid))
    }

    pub async fn update_pk(
        &self,
        guid: &Vec<u8>,
        id: &str,
        pk: &[u8],
        info: &str,
    ) -> ResultType<()> {
        sqlx::query("update peer set id=?, pk=?, info=?, deleted_at=null where guid=?")
            .bind(id)
            .bind(pk)
            .bind(info)
            .bind(guid)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // Update the note of a device by its id. Returns affected row count.
    pub async fn set_note(&self, id: &str, note: &str) -> ResultType<u64> {
        let res = sqlx::query("update peer set note = ? where id = ?")
            .bind(note)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    // Soft-delete one device by id. Returns affected row count
    // (0 means not found or already deleted).
    pub async fn soft_delete_peer(&self, id: &str) -> ResultType<u64> {
        let res = sqlx::query(
            "update peer set deleted_at = current_timestamp where id = ? and deleted_at is null",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    // Restore a soft-deleted device by id. Returns affected row count.
    pub async fn restore_peer(&self, id: &str) -> ResultType<u64> {
        let res = sqlx::query(
            "update peer set deleted_at = null where id = ? and deleted_at is not null",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn get_all_peers(&self) -> ResultType<Vec<DevicePeer>> {
        let rows = sqlx::query(
            "select id, info, cast(status as signed) status, note, created_at \
             from peer where deleted_at is null order by created_at desc",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut peers = Vec::with_capacity(rows.len());
        for row in rows {
            let created_at = row
                .try_get::<Option<chrono::NaiveDateTime>, _>("created_at")
                .unwrap_or_default()
                .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_default();
            peers.push(DevicePeer {
                id: row.try_get::<String, _>("id").unwrap_or_default(),
                info: row.try_get::<String, _>("info").unwrap_or_default(),
                status: row.try_get::<Option<i64>, _>("status").unwrap_or_default(),
                note: row.try_get::<Option<String>, _>("note").unwrap_or_default(),
                created_at,
            });
        }
        Ok(peers)
    }
}

#[cfg(test)]
mod tests {
    use hbb_common::tokio;

    #[test]
    fn test_mask_db_url() {
        assert_eq!(
            super::mask_db_url("mysql://dxpdesk:secret@127.0.0.1:3306/dxpdesk"),
            "mysql://dxpdesk:****@127.0.0.1:3306/dxpdesk"
        );
        assert_eq!(
            super::mask_db_url("mysql://dxpdesk:p@ss:w0rd@127.0.0.1:3306/dxpdesk"),
            "mysql://dxpdesk:****@127.0.0.1:3306/dxpdesk"
        );
        assert_eq!(
            super::mask_db_url("mysql://127.0.0.1:3306/dxpdesk"),
            "mysql://127.0.0.1:3306/dxpdesk"
        );
    }

    // Requires a running MySQL, e.g.
    // DB_URL=mysql://user:pass@127.0.0.1:3306/dxpdesk_test cargo test -- --ignored
    #[test]
    #[ignore]
    fn test_insert() {
        insert();
    }

    #[tokio::main(flavor = "multi_thread")]
    async fn insert() {
        let url = std::env::var("DB_URL").expect("set DB_URL to run this test");
        let db = super::Database::new(&url).await.unwrap();
        let mut jobs = vec![];
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                let uuid = format!("uuid-{id}").into_bytes();
                cloned.insert_peer(&id, &uuid, &uuid, "").await.unwrap();
            });
            jobs.push(a);
        }
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                cloned.get_peer(&id).await.unwrap();
            });
            jobs.push(a);
        }
        hbb_common::futures::future::join_all(jobs).await;
        // conflicting uuid must not revive/overwrite
        assert!(db.insert_peer("1", b"other-uuid", b"pk", "").await.is_err());
        // soft delete + revive by same device
        assert!(db.soft_delete_peer("1").await.unwrap() == 1);
        assert!(db.get_peer("1").await.unwrap().is_none());
        let uuid = b"uuid-1".to_vec();
        db.insert_peer("1", &uuid, b"newpk", "").await.unwrap();
        let p = db.get_peer("1").await.unwrap().unwrap();
        assert_eq!(p.pk, b"newpk".to_vec());
        // created_at must decode and format properly
        let all = db.get_all_peers().await.unwrap();
        assert!(!all.is_empty());
        assert!(all.iter().all(|p| p.created_at.len() == 19));
    }
}
