use async_trait::async_trait;
use hbb_common::{log, ResultType};
use sqlx::{
    sqlite::SqliteConnectOptions, ConnectOptions, Connection, Error as SqlxError, SqliteConnection,
};
use std::{ops::DerefMut, str::FromStr};
//use sqlx::postgres::PgPoolOptions;
//use sqlx::mysql::MySqlPoolOptions;

type Pool = deadpool::managed::Pool<DbPool>;

pub struct DbPool {
    url: String,
}

#[async_trait]
impl deadpool::managed::Manager for DbPool {
    type Type = SqliteConnection;
    type Error = SqlxError;
    async fn create(&self) -> Result<SqliteConnection, SqlxError> {
        let mut opt = SqliteConnectOptions::from_str(&self.url).unwrap();
        opt.log_statements(log::LevelFilter::Debug);
        SqliteConnection::connect_with(&opt).await
    }
    async fn recycle(
        &self,
        obj: &mut SqliteConnection,
    ) -> deadpool::managed::RecycleResult<SqlxError> {
        Ok(obj.ping().await?)
    }
}

#[derive(Clone)]
pub struct Database {
    pool: Pool,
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

impl Database {
    pub async fn new(url: &str) -> ResultType<Database> {
        if !std::path::Path::new(url).exists() {
            std::fs::File::create(url).ok();
        }
        let n: usize = std::env::var("MAX_DATABASE_CONNECTIONS")
            .unwrap_or_else(|_| "1".to_owned())
            .parse()
            .unwrap_or(1);
        log::debug!("MAX_DATABASE_CONNECTIONS={}", n);
        let pool = Pool::new(
            DbPool {
                url: url.to_owned(),
            },
            n,
        );
        let _ = pool.get().await?; // test
        let db = Database { pool };
        db.create_tables().await?;
        db.ensure_deleted_at_column().await;
        Ok(db)
    }

    // Adds the soft-delete column to databases created before this feature.
    async fn ensure_deleted_at_column(&self) {
        if let Ok(mut conn) = self.pool.get().await {
            let _ = sqlx::query("alter table peer add column deleted_at datetime")
                .execute(conn.deref_mut())
                .await;
        }
    }

    async fn create_tables(&self) -> ResultType<()> {
        sqlx::query!(
            "
            create table if not exists peer (
                guid blob primary key not null,
                id varchar(100) not null,
                uuid blob not null,
                pk blob not null,
                created_at datetime not null default(current_timestamp),
                user blob,
                status tinyint,
                note varchar(300),
                info text not null
            ) without rowid;
            create unique index if not exists index_peer_id on peer (id);
            create index if not exists index_peer_user on peer (user);
            create index if not exists index_peer_created_at on peer (created_at);
            create index if not exists index_peer_status on peer (status);
        "
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn get_peer(&self, id: &str) -> ResultType<Option<Peer>> {
        // Plain (runtime-checked) query: the deleted_at column is added by a
        // runtime migration, so compile-time checked macros cannot be used here.
        use sqlx::Row;
        let row = sqlx::query(
            "select guid, id, uuid, pk, user, status, info from peer where id = ? and deleted_at is null",
        )
        .bind(id)
        .fetch_optional(self.pool.get().await?.deref_mut())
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
        use sqlx::Row;
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        // A soft-deleted peer keeps its row (unique id index), so re-registering
        // revives it in place: keep the original guid, refresh keys, clear deleted_at.
        // Only the same device (matching uuid) may revive an id; otherwise the
        // conflict is not resolved and this returns an error (-> SERVER_ERROR).
        let row = sqlx::query(
            "insert into peer(guid, id, uuid, pk, info) values(?, ?, ?, ?, ?) \
             on conflict(id) do update set pk=excluded.pk, \
             info=excluded.info, deleted_at=null where peer.uuid=excluded.uuid \
             returning guid",
        )
        .bind(&guid)
        .bind(id)
        .bind(uuid)
        .bind(pk)
        .bind(info)
        .fetch_one(self.pool.get().await?.deref_mut())
        .await?;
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
            .execute(self.pool.get().await?.deref_mut())
            .await?;
        Ok(())
    }

    // Update the note of a device by its id. Returns affected row count.
    pub async fn set_note(&self, id: &str, note: &str) -> ResultType<u64> {
        let res = sqlx::query("update peer set note = ? where id = ?")
            .bind(note)
            .bind(id)
            .execute(self.pool.get().await?.deref_mut())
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
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(res.rows_affected())
    }

    // Restore a soft-deleted device by id. Returns affected row count.
    pub async fn restore_peer(&self, id: &str) -> ResultType<u64> {
        let res = sqlx::query(
            "update peer set deleted_at = null where id = ? and deleted_at is not null",
        )
        .bind(id)
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn get_all_peers(&self) -> ResultType<Vec<DevicePeer>> {
        use sqlx::Row;
        let rows = sqlx::query(
            "select id, info, status, note, created_at from peer where deleted_at is null order by created_at desc",
        )
        .fetch_all(self.pool.get().await?.deref_mut())
        .await?;
        let mut peers = Vec::with_capacity(rows.len());
        for row in rows {
            peers.push(DevicePeer {
                id: row.try_get::<String, _>("id").unwrap_or_default(),
                info: row.try_get::<String, _>("info").unwrap_or_default(),
                status: row.try_get::<Option<i64>, _>("status").unwrap_or_default(),
                note: row.try_get::<Option<String>, _>("note").unwrap_or_default(),
                created_at: row.try_get::<String, _>("created_at").unwrap_or_default(),
            });
        }
        Ok(peers)
    }
}

#[cfg(test)]
mod tests {
    use hbb_common::tokio;
    #[test]
    fn test_insert() {
        insert();
    }

    #[tokio::main(flavor = "multi_thread")]
    async fn insert() {
        let db = super::Database::new("test.sqlite3").await.unwrap();
        let mut jobs = vec![];
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                let empty_vec = Vec::new();
                cloned
                    .insert_peer(&id, &empty_vec, &empty_vec, "")
                    .await
                    .unwrap();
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
    }
}
