//! Single writer. The cursor and all accepted records share one commit.
use super::*;
use crate::intake::{Batch, Cursor};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::time::{SystemTime, UNIX_EPOCH};

const EVENTS: &str = "CREATE TABLE events(id INTEGER PRIMARY KEY, received INTEGER NOT NULL, code INTEGER NOT NULL CHECK(code BETWEEN 1 AND 7)) STRICT";
const POSITION: &str = "CREATE TABLE position(id INTEGER PRIMARY KEY CHECK(id=1), dev INTEGER NOT NULL, ino INTEGER NOT NULL, offset INTEGER NOT NULL, skipping INTEGER NOT NULL CHECK(skipping IN (0,1)), accepted INTEGER NOT NULL, invalid INTEGER NOT NULL, gaps INTEGER NOT NULL, mark BLOB NOT NULL CHECK(length(mark)=32)) STRICT";
const ALERTS: &str = "CREATE TABLE alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, rule INTEGER NOT NULL, scope INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, hits INTEGER NOT NULL, evidence INTEGER NOT NULL, ack INTEGER NOT NULL) STRICT";
const AUDIT: &str = "CREATE TABLE audit(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, uid INTEGER NOT NULL, action INTEGER NOT NULL, value INTEGER NOT NULL) STRICT";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub struct Store {
    db: Connection,
    cursor: Option<Cursor>,
    last_prune: u64,
    identity: (u64, u64),
    engine: rules::Engine,
    started: Instant,
    checked: Option<Instant>,
    file_state: integrity::State,
    file_dirty: bool,
}

fn safe_state(name: &str) -> io::Result<bool> {
    match fs::symlink_metadata(name) {
        Ok(m) => {
            require(
                m.is_file() && m.nlink() == 1 && private(&m, 0o600) && m.len() <= 8 * 1024 * 1024,
            )?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn identity() -> io::Result<(u64, u64)> {
    require(safe_state("state.db")?)?;
    let m = fs::symlink_metadata("state.db")?;
    Ok((m.dev(), m.ino()))
}
fn validate(db: &Connection) -> Result<()> {
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let schemas = db
        .prepare(
            "SELECT sql FROM sqlite_schema WHERE name!='sqlite_sequence' ORDER BY name LIMIT 5",
        )?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    require(version == 1 && schemas == [ALERTS, AUDIT, EVENTS, POSITION])?;
    // Reject impossible histories before startup, pruning, acknowledgement or export.
    let valid: bool = db.query_row(
        "SELECT (SELECT count(*) FROM events) <= min(4096,coalesce((SELECT accepted FROM position WHERE id=1),0))
         AND (SELECT count(*) FROM alerts)<=128 AND (SELECT count(*) FROM audit)<=256
         AND NOT EXISTS(SELECT 1 FROM position WHERE dev<0 OR ino<0 OR offset NOT BETWEEN 0 AND 16777216 OR invalid<0 OR gaps<0)
         AND NOT EXISTS(SELECT 1 FROM events WHERE id<=0 OR received<0)
         AND NOT EXISTS(SELECT 1 FROM audit WHERE id<=0 OR at<0 OR uid NOT BETWEEN 0 AND 4294967295)
         AND NOT EXISTS(SELECT 1 FROM alerts WHERE id<=0 OR first<0 OR last<first OR hits<=0 OR ack NOT IN(0,1) OR evidence NOT BETWEEN 0 AND 4294967295)",
        [], |row| row.get(0))?;
    require(valid)?;
    for row in db
        .prepare("SELECT action,value FROM audit")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
    {
        let (action, value) = row?;
        action_name(action, value)?;
    }
    for row in db
        .prepare("SELECT rule,scope FROM alerts")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
    {
        let (rule, scope) = row?;
        check_scope(rule, scope)?;
    }
    Ok(())
}
impl Store {
    pub fn open(h: &mut Health) -> Result<Self> {
        let exists = safe_state("state.db")?;
        require(!safe_state("state.db-wal")? && !safe_state("state.db-shm")?)?;
        if safe_state("state.db-journal")? {
            require(exists)?
        }
        if exists {
            rollback_header()?;
        }
        let mut db = Connection::open_with_flags(
            "state.db",
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_millis(100))?;
        db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA temp_store=MEMORY;PRAGMA cache_size=-512;PRAGMA synchronous=FULL;")?;
        if !exists {
            let tx = db.transaction()?;
            tx.execute_batch(EVENTS)?;
            tx.execute_batch(ALERTS)?;
            tx.execute_batch(AUDIT)?;
            tx.execute_batch(POSITION)?;
            tx.execute_batch("PRAGMA user_version=1")?;
            tx.commit()?;
        }
        validate(&db)?;
        let integrity: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        require(integrity == "ok")?;
        let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        let size: u64 = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let pages: u64 = db.query_row("PRAGMA max_page_count=2048", [], |r| r.get(0))?;
        require(mode == "delete" && size == 4096 && pages == 2048)?;
        let cursor = db
            .query_row(
                "SELECT dev,ino,offset,skipping,accepted,invalid,gaps,mark FROM position WHERE id=1",
                [],
                |r| {
                    h.accepted = r.get(4)?;
                    h.invalid = r.get(5)?;
                    h.gaps = r.get(6)?;
                    Ok(Cursor {
                        dev: r.get(0)?,
                        ino: r.get(1)?,
                        offset: r.get(2)?,
                        skipping: r.get(3)?,
                        mark: r.get(7)?,
                    })
                },
            )
            .optional()?;
        Ok(Self {
            db,
            cursor,
            last_prune: 0,
            engine: rules::Engine::default(),
            started: Instant::now(),
            checked: None,
            file_state: integrity::State::Off,
            file_dirty: false,
            identity: identity()?,
        })
    }

    pub fn startup(&mut self, cfg: &Config) -> io::Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let tx = self.db.transaction().map_err(io::Error::other)?;
        audit(&tx, now, 0, cfg.threshold() as u64).map_err(io::Error::other)?;
        audit(&tx, now, 3, cfg.retention()).map_err(io::Error::other)?;
        let flags = [
            cfg.normalized(),
            cfg.direct,
            cfg.proxy.is_some(),
            cfg.integrity,
            cfg.producer_uid.is_some(),
            cfg.source.is_some(),
            cfg.journal(),
            cfg.scanner,
        ];
        let bits = flags
            .iter()
            .enumerate()
            .fold(0, |bits, (i, enabled)| bits | (u64::from(*enabled) << i));
        audit(&tx, now, 4, bits).map_err(io::Error::other)?;
        tx.commit().map_err(io::Error::other)
    }
    pub fn tick(&mut self, h: &mut Health, cfg: &Config) -> Result<()> {
        require(identity()? == self.identity)?;
        safe_state("state.db-journal")?;
        require(!safe_state("state.db-wal")? && !safe_state("state.db-shm")?)?;
        let space = rustix::fs::statvfs(".")?;
        h.low_space = space.f_bavail.saturating_mul(space.f_frsize) < 128 * 1024;
        require(!h.low_space)?;
        h.source_oversize = false;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        if cfg.integrity
            && self
                .checked
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            let state = integrity::check();
            self.file_dirty |= state == integrity::State::Changed && state != self.file_state;
            self.checked = Some(Instant::now());
            self.file_state = state;
        }
        h.integrity = self.file_state;
        h.rules_active = (cfg.normalized() || cfg.journal()) && !h.clock_jump;
        self.engine.age(self.started.elapsed().as_secs());
        let batch = if h.sources == 1 {
            match intake::collect(self.cursor, cfg, now) {
                Ok(b) => Some(b),
                Err(e) => {
                    h.source_oversize = e.kind() == io::ErrorKind::FileTooLarge;
                    None
                }
            }
        } else {
            None
        };
        h.readable = batch.is_some();
        h.rules_active &= h.readable;
        if !h.readable {
            self.engine.clear();
        }
        h.pending_bytes = batch.as_ref().map(|b| b.pending);
        h.limited = batch.as_ref().is_some_and(|b| b.limited);
        let due = self.file_dirty
            || self.last_prune == 0
            || now.abs_diff(self.last_prune) >= 30
            || batch
                .as_ref()
                .is_some_and(|b| Some(b.cursor) != self.cursor);
        if due && let Err(error) = self.commit(h, batch, now, cfg) {
            h.pending_bytes = None;
            self.last_prune = 0;
            return Err(error);
        }
        Ok(())
    }
    fn commit(
        &mut self,
        h: &mut Health,
        batch: Option<Batch>,
        now: u64,
        cfg: &Config,
    ) -> Result<()> {
        // Publish counters and offset only after SQLite confirms the commit.
        let mut next = h.clone();
        let mut engine = self.engine.clone();
        let mut hits = Vec::new();
        if self.file_dirty {
            hits.push(rules::Finding {
                rule: 9,
                scope: 0,
                evidence: 1,
            });
        }
        let mut cursor = self.cursor;
        let tx = self.db.transaction()?;
        if let Some(b) = batch {
            if b.gap {
                engine.clear();
            }
            if h.rules_active {
                for (i, event) in b.signals.into_iter().enumerate() {
                    if let Some(id) = b.journal_ids.get(i) {
                        if engine.recent.contains(id) {
                            next.repeated_cursors = next.repeated_cursors.saturating_add(1);
                            continue;
                        }
                        if engine.recent.len() == 256 {
                            engine.recent.pop_front();
                        }
                        engine.recent.push_back(*id);
                    }
                    engine.observe(event, self.started.elapsed().as_secs(), cfg, &mut hits);
                }
            }
            let mut insert = tx.prepare("INSERT INTO events(received,code) VALUES(?,?)")?;
            for code in &b.codes {
                insert.execute(params![now, code])?;
            }
            next.accepted = next
                .accepted
                .checked_add(b.codes.len() as u64)
                .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
            next.invalid = next
                .invalid
                .checked_add(b.invalid)
                .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
            next.gaps = next
                .gaps
                .checked_add(u64::from(b.gap))
                .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
            let c = b.cursor;
            tx.execute(
                "INSERT OR REPLACE INTO position VALUES(1,?,?,?,?,?,?,?,?)",
                params![
                    c.dev,
                    c.ino,
                    c.offset,
                    c.skipping,
                    next.accepted,
                    next.invalid,
                    next.gaps,
                    c.mark
                ],
            )?;
            cursor = Some(c);
        }
        tx.execute(
            "DELETE FROM events WHERE received < ? OR id <=
             (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET 4096)",
            [now.saturating_sub(cfg.retention())],
        )?;
        (next.retained, next.last_event_unix) =
            tx.query_row("SELECT count(*),max(received) FROM events", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        for mut hit in hits {
            if cfg.journal() && hit.rule <= 2 {
                hit.scope = 3;
            }
            let modified = tx.execute(
                "UPDATE alerts SET last=?,hits=hits+1,evidence=?
             WHERE rule=? AND scope=? AND ack=0 AND first BETWEEN ? AND ?",
                params![
                    now,
                    hit.evidence,
                    hit.rule as u32,
                    hit.scope,
                    now.saturating_sub(300),
                    now
                ],
            )?;
            if modified == 0 {
                tx.execute(
                    "INSERT INTO alerts(rule,scope,first,last,hits,evidence,ack)
                     VALUES(?,?,?,?,1,?,0)",
                    params![hit.rule as u32, hit.scope, now, now, hit.evidence],
                )?;
                audit(&tx, now, 1, hit.rule as u64)?;
            }
        }
        let cutoff = now.saturating_sub(cfg.retention());
        tx.execute("DELETE FROM alerts WHERE last<? OR id<=(SELECT id FROM alerts ORDER BY id DESC LIMIT 1 OFFSET 128)",[cutoff])?;
        tx.execute("DELETE FROM audit WHERE at<?", [cutoff])?;
        next.unacknowledged =
            tx.query_row("SELECT count(*) FROM alerts WHERE ack=0", [], |r| r.get(0))?;
        next.dropped_keys = engine.dropped;
        next.client_drops = engine.client_drops;
        tx.commit()?;
        self.engine = engine;
        self.file_dirty = false;
        *h = next;
        self.cursor = cursor;
        self.last_prune = now;
        Ok(())
    }
}

fn audit(tx: &rusqlite::Transaction, now: u64, action: u8, value: u64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO audit(at,uid,action,value) VALUES(?,?,?,?)",
        params![now, geteuid().as_raw(), action, value],
    )?;
    tx.execute(
        "DELETE FROM audit WHERE id<=(SELECT id FROM audit ORDER BY id DESC LIMIT 1 OFFSET 256)",
        [],
    )?;
    Ok(())
}

fn check_scope(rule: usize, scope: u8) -> io::Result<()> {
    require(match rule {
        0..=2 => matches!(scope, 0 | 3),
        3 | 4 | 9 => scope == 0,
        5 => scope == 1,
        6 => scope == 2,
        7 | 8 | 10 => matches!(scope, 1 | 2),
        _ => false,
    })
}

pub fn ack(id: u64, retention: u64) -> Result<()> {
    require(safe_state("state.db")?)?;
    let mut store = Store::open(&mut Health::default())?;
    let tx = store.db.transaction()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (rule,scope):(usize,u8)=tx.query_row(
        "SELECT rule,scope FROM alerts WHERE id=? AND ack=0 AND first>=0 AND first<=last AND last BETWEEN ? AND ? AND hits>0 AND evidence BETWEEN 0 AND 4294967295",
        params![id,now.saturating_sub(retention),now],|row|Ok((row.get(0)?,row.get(1)?)))?;
    check_scope(rule, scope)?;
    require(tx.execute("UPDATE alerts SET ack=1 WHERE id=? AND ack=0", [id])? == 1)?;
    audit(&tx, now, 2, id)?;
    tx.commit()?;
    Ok(())
}

// Reject WAL databases before a read-only SQLite open could create shared state.
fn rollback_header() -> io::Result<()> {
    let mut header = [0; 20];
    open_input("state.db")?.read_exact(&mut header)?;
    require(&header == b"SQLite format 3\0\x10\x00\x01\x01")
}

pub fn report(history: bool) -> Result<()> {
    require(
        safe_state("state.db")? && !safe_state("state.db-wal")? && !safe_state("state.db-shm")?,
    )?;
    safe_state("state.db-journal")?;
    rollback_header()?;
    let db = Connection::open_with_flags(
        "state.db",
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_millis(100))?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    validate(&db)?;
    let mut out = Vec::new();
    if history {
        let mut stmt =
            db.prepare("SELECT at,uid,action,value FROM audit ORDER BY id DESC LIMIT 256")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let action = action_name(row.get(2)?, row.get(3)?)?;
            out.push(serde_json::json!({"at":row.get::<_,u64>(0)?,"uid":row.get::<_,u32>(1)?,"action":action,"value":row.get::<_,u64>(3)?}));
        }
    } else {
        let mut stmt=db.prepare("SELECT id,rule,scope,first,last,hits,evidence,ack FROM alerts ORDER BY id DESC LIMIT 128")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let index = row.get::<_, u8>(1)? as usize;
            let rule = rules::RULES.get(index).ok_or(io::Error::other("rule"))?;
            let code = row.get::<_, u8>(2)?;
            check_scope(index, code)?;
            let scope = match code {
                1 => "login",
                2 => "api",
                3 => "ssh",
                0 => "host",
                _ => return Err(io::Error::other("scope").into()),
            };
            require(
                row.get::<_, u64>(3)? <= row.get::<_, u64>(4)?
                    && row.get::<_, u64>(5)? > 0
                    && row.get::<_, u8>(7)? <= 1,
            )?;
            let last = row.get::<_, u64>(4)?;
            let age = SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_secs()
                .checked_sub(last);
            let source = if index == 9 {
                "watched.bin"
            } else if scope == "ssh" {
                "journal"
            } else {
                "normalized"
            };
            out.push(serde_json::json!({
                "id":row.get::<_,u64>(0)?,
                "rule":rule,
                "next":match index{
                    0..=2=>"Check the account owner and correlate with authorized login history.",
                    3=>"Confirm the intended listener address and service configuration.",
                    4=>"Verify the service access policy and recent connection denials.",
                    9=>"Review the change offline against an independent known-good copy.",
                    _=>"Check route capacity, client attribution and shared addresses before considering any limit."
                },
                "scope":scope,
                "first":row.get::<_,u64>(3)?,
                "last":row.get::<_,u64>(4)?,
                "signals":row.get::<_,u64>(5)?,
                "evidence":row.get::<_,u32>(6)?,
                "acknowledged":row.get::<_,bool>(7)?,
                "age_seconds":age,
                "historical":true,
                "source":source
            }));
        }
    }
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}
fn action_name(action: u8, value: u64) -> io::Result<&'static str> {
    match action {
        0 if (3..=20).contains(&value) => Ok("startup_threshold"),
        1 if value < rules::RULES.len() as u64 => Ok("decision_rule_index"),
        2 if value > 0 => Ok("ack_alert_id"),
        3 if (3600..=86400).contains(&value) && value.is_multiple_of(3600) => {
            Ok("retention_seconds")
        }
        4 if value <= 255 => {
            let normalized = value & 1 != 0;
            let attribution = value & 6;
            let handoff = value & 16 != 0;
            let source = value & 32 != 0;
            let journal = value & 64 != 0;
            require(
                (attribution == 0 || (normalized && attribution != 6))
                    && (!journal || (handoff && !normalized))
                    && (source || !(normalized || handoff || journal)),
            )?;
            Ok("coverage_flags")
        }
        _ => Err(io::Error::other("audit")),
    }
}

pub fn inspect(retention: u64) -> Result<serde_json::Value> {
    let identity_before = identity()?;
    for path in ["state.db-wal", "state.db-shm", "state.db-journal"] {
        require(!safe_state(path)?)?;
    }
    rollback_header()?;
    let db = Connection::open_with_flags(
        "state.db",
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_millis(100))?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-512; BEGIN")?;
    validate(&db)?;
    let scalar = |sql: &str| db.query_row(sql, [], |r| r.get::<_, u64>(0));
    require(scalar("PRAGMA page_size")? == 4096 && scalar("PRAGMA page_count")? <= 2048)?;
    require(db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? == "ok")?;
    let events = scalar("SELECT count(*) FROM events")?;
    let alerts = scalar("SELECT count(*) FROM alerts")?;
    let audits = scalar("SELECT count(*) FROM audit")?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let (expired,future):(u64,u64)=db.query_row("SELECT count(*) FILTER(WHERE t<?),count(*) FILTER(WHERE t>?) FROM (SELECT received AS t FROM events UNION ALL SELECT last FROM alerts UNION ALL SELECT at FROM audit)",params![now.saturating_sub(retention),now],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let open = scalar("SELECT count(*) FROM alerts WHERE ack=0")?;
    let gaps = scalar("SELECT coalesce(max(gaps),0) FROM position")?;
    let invalid = scalar("SELECT coalesce(max(invalid),0) FROM position")?;
    require(identity_before == identity()?)?;
    Ok(
        serde_json::json!({"events":events,"alerts":alerts,"audit":audits,"open":open,"expired":expired,"future":future,"gaps":gaps,"invalid":invalid,"review":open>0||expired>0||future>0||gaps>0||invalid>0}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_after_insert() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(EVENTS)?;
        db.execute_batch(POSITION)?;
        let mut store = Store {
            db,
            cursor: None,
            last_prune: 0,
            engine: rules::Engine::default(),
            started: Instant::now(),
            checked: None,
            file_state: integrity::State::Off,
            file_dirty: false,
            identity: (0, 0),
        };
        let mut h = Health::default();
        // Fallible integer conversion fails after event insertion, before cursor update.
        let b = Batch {
            cursor: Cursor {
                offset: u64::MAX,
                ..Cursor::default()
            },
            codes: vec![2],
            signals: vec![],
            journal_ids: vec![],
            invalid: 0,
            gap: false,
            pending: 0,
            limited: false,
        };
        assert!(
            store
                .commit(&mut h, Some(b), 100, &Config::default())
                .is_err()
        );
        assert!(store.cursor.is_none() && h.accepted == 0);
        let rows: i64 = store
            .db
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        assert_eq!(rows, 0);
        Ok(())
    }
}
