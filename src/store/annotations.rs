//! Operator annotations: stars, reviews, notes and triage overrides, keyed on the stable
//! finding id so they survive rescans.

use rusqlite::{Transaction, params};

use super::sql::{now, to_u64};
use super::types::{Applied, FindingId};
use super::{Store, StoreError};
use crate::core::Triage;

#[derive(Debug, Clone, Copy)]
enum Flag {
    Starred,
    Reviewed,
}

impl Flag {
    const fn column(self) -> &'static str {
        match self {
            Self::Starred => "starred",
            Self::Reviewed => "reviewed",
        }
    }
}

fn ids_json(ids: &[FindingId]) -> String {
    serde_json::Value::from(ids.iter().map(|i| i.0).collect::<Vec<_>>()).to_string()
}

fn matched(tx: &Transaction<'_>, ids: &str) -> rusqlite::Result<u64> {
    tx.query_row(
        "SELECT count(*) FROM findings WHERE id IN (SELECT DISTINCT value FROM json_each(?1))",
        [ids],
        |r| r.get::<_, i64>(0),
    )
    .map(to_u64)
}

impl Store {
    /// Missing ids are skipped and unsetting never creates rows.
    pub async fn set_starred(
        &self,
        ids: Vec<FindingId>,
        value: bool,
    ) -> Result<Applied, StoreError> {
        self.set_flag(ids, Flag::Starred, value).await
    }

    /// Missing ids are skipped and unsetting never creates rows.
    pub async fn set_reviewed(
        &self,
        ids: Vec<FindingId>,
        value: bool,
    ) -> Result<Applied, StoreError> {
        self.set_flag(ids, Flag::Reviewed, value).await
    }

    async fn set_flag(
        &self,
        ids: Vec<FindingId>,
        flag: Flag,
        value: bool,
    ) -> Result<Applied, StoreError> {
        let col = flag.column();
        let ids = ids_json(&ids);
        self.write(move |tx| {
            let matched = matched(tx, &ids)?;
            let changed = tx.execute(
                &format!(
                    "INSERT INTO annotations (finding_id, {col}, updated_at) \
                     SELECT f.id, ?2, ?3 FROM findings f \
                     WHERE f.id IN (SELECT value FROM json_each(?1)) \
                     AND (?2 = 1 OR EXISTS (SELECT 1 FROM annotations a WHERE a.finding_id = f.id)) \
                     ON CONFLICT (finding_id) DO UPDATE SET {col} = excluded.{col}, \
                     updated_at = excluded.updated_at \
                     WHERE annotations.{col} IS NOT excluded.{col}"
                ),
                params![ids, value, now()],
            )?;
            Ok(Applied {
                matched,
                changed: changed as u64,
            })
        })
        .await
    }

    /// `None` restores the classifier's verdict, which is never overwritten.
    pub async fn set_triage_override(
        &self,
        ids: Vec<FindingId>,
        triage: Option<Triage>,
    ) -> Result<Applied, StoreError> {
        let ids = ids_json(&ids);
        self.write(move |tx| {
            let matched = matched(tx, &ids)?;
            let changed = tx.execute(
                "UPDATE findings SET triage_override = ?1 \
                 WHERE id IN (SELECT value FROM json_each(?2)) AND triage_override IS NOT ?1",
                params![triage, ids],
            )?;
            Ok(Applied {
                matched,
                changed: changed as u64,
            })
        })
        .await
    }

    /// `Ok(false)` when the finding does not exist. A blank note is stored as NULL.
    pub async fn set_note(&self, id: FindingId, note: Option<String>) -> Result<bool, StoreError> {
        let note = note.filter(|n| !n.trim().is_empty());
        self.write(move |tx| {
            let n = tx.execute(
                "INSERT INTO annotations (finding_id, notes, updated_at) \
                 SELECT id, ?2, ?3 FROM findings WHERE id = ?1 \
                 ON CONFLICT (finding_id) DO UPDATE SET notes = excluded.notes, \
                 updated_at = excluded.updated_at",
                params![id, note, now()],
            )?;
            Ok(n == 1)
        })
        .await
    }
}
