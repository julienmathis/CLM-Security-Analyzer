//! Editing of the rules directory from the administration interface.
//!
//! Rules stay plain TOML files ("detection as code"): the interface rewrites the file a
//! rule comes from, or creates `<id>.toml` for a new rule. Every change is validated
//! against the whole rule set before anything is written, and files are replaced
//! atomically. Comments of a rewritten file are not preserved.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::fsutil::{CONFIG_MODE, write_atomic};
use crate::rules::{self, Rule, RuleError, RuleFile};

/// Rules shipped with the engine, written to an empty rules directory on first start.
pub const DEFAULT_RULES: &[(&str, &str)] = &[
    (
        "10-linux-auth.toml",
        include_str!("../rules/10-linux-auth.toml"),
    ),
    ("20-web.toml", include_str!("../rules/20-web.toml")),
    (
        "40-sigma-web.toml",
        include_str!("../rules/40-sigma-web.toml"),
    ),
    (
        "41-sigma-linux.toml",
        include_str!("../rules/41-sigma-linux.toml"),
    ),
    (
        "90-platform.toml",
        include_str!("../rules/90-platform.toml"),
    ),
];

const REWRITE_HEADER: &str =
    "# Managed by the clm-sa administration interface. Comments are not preserved.\n\n";

/// Errors raised while changing rules.
#[derive(Debug, thiserror::Error)]
pub enum RulebookError {
    #[error(transparent)]
    Load(#[from] RuleError),
    #[error("invalid rule: {0}")]
    Invalid(String),
    #[error("rule {0:?} not found")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("cannot write rules: {0}")]
    Io(#[from] std::io::Error),
}

/// A rule and the file that holds it.
#[derive(Debug, Clone, Serialize)]
pub struct RuleEntry {
    pub rule: Rule,
    /// File name, relative to the rules directory.
    pub file: String,
}

/// The rules directory.
#[derive(Debug, Clone)]
pub struct Rulebook {
    dir: PathBuf,
}

impl Rulebook {
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    /// Writes the shipped rules when the directory does not exist yet. Returns whether
    /// it did. An existing directory is never touched, even if empty.
    pub fn seed_defaults(&self) -> std::io::Result<bool> {
        if self.dir.exists() {
            return Ok(false);
        }
        std::fs::create_dir_all(&self.dir)?;
        for (name, text) in DEFAULT_RULES {
            write_atomic(&self.dir.join(name), text.as_bytes(), CONFIG_MODE)?;
        }
        Ok(true)
    }

    /// Every rule with its file, in load order.
    pub fn list(&self) -> Result<Vec<RuleEntry>, RulebookError> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        Ok(rules::load_files(&self.dir)?
            .into_iter()
            .flat_map(|(path, rules)| {
                let file = file_name(&path);
                rules.into_iter().map(move |rule| RuleEntry {
                    rule,
                    file: file.clone(),
                })
            })
            .collect())
    }

    /// Creates a rule (`original_id = None`) or replaces the rule `original_id`, which
    /// may be renamed. Returns the stored entry.
    pub fn upsert(
        &self,
        original_id: Option<&str>,
        rule: Rule,
    ) -> Result<RuleEntry, RulebookError> {
        rule.validate().map_err(RulebookError::Invalid)?;
        let mut files = self.load()?;
        let taken = files
            .iter()
            .flat_map(|(_, rules)| rules)
            .any(|r| r.id == rule.id && Some(r.id.as_str()) != original_id);
        if taken {
            return Err(RulebookError::Conflict(format!(
                "a rule with id {:?} already exists",
                rule.id
            )));
        }

        let (path, file_rules) = if let Some(old) = original_id {
            let (path, rules) = files
                .iter_mut()
                .find(|(_, rules)| rules.iter().any(|r| r.id == old))
                .ok_or_else(|| RulebookError::NotFound(old.to_owned()))?;
            if let Some(slot) = rules.iter_mut().find(|r| r.id == old) {
                *slot = rule.clone();
            }
            (path.clone(), std::mem::take(rules))
        } else {
            // Rule ids only hold [a-z0-9._-] and cannot start with a dot: safe as a file
            // name, no path traversal.
            let path = self.dir.join(format!("{}.toml", rule.id));
            if path.exists() {
                return Err(RulebookError::Conflict(format!(
                    "file {} already exists",
                    file_name(&path)
                )));
            }
            (path, vec![rule.clone()])
        };
        self.write_file(&path, file_rules)?;
        Ok(RuleEntry {
            rule,
            file: file_name(&path),
        })
    }

    /// Deletes the rule `id`; its file is removed once empty.
    pub fn delete(&self, id: &str) -> Result<(), RulebookError> {
        let mut files = self.load()?;
        let (path, rules) = files
            .iter_mut()
            .find(|(_, rules)| rules.iter().any(|r| r.id == id))
            .ok_or_else(|| RulebookError::NotFound(id.to_owned()))?;
        rules.retain(|r| r.id != id);
        if rules.is_empty() {
            std::fs::remove_file(&*path)?;
        } else {
            let rules = std::mem::take(rules);
            self.write_file(path, rules)?;
        }
        Ok(())
    }

    fn load(&self) -> Result<Vec<(PathBuf, Vec<Rule>)>, RulebookError> {
        std::fs::create_dir_all(&self.dir)?;
        Ok(rules::load_files(&self.dir)?)
    }

    fn write_file(&self, path: &Path, rule: Vec<Rule>) -> Result<(), RulebookError> {
        let body = toml::to_string_pretty(&RuleFile { rule })
            .map_err(|e| RulebookError::Invalid(e.to_string()))?;
        let text = format!("{REWRITE_HEADER}{body}");
        write_atomic(path, text.as_bytes(), CONFIG_MODE)?;
        // Re-read what was written: a serialisation bug must not leave a file the
        // engine refuses to load.
        if let Err(error) = rules::load_files(&self.dir) {
            tracing::error!(%error, path = %path.display(), "rewritten rule file does not load");
            return Err(error.into());
        }
        Ok(())
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str) -> Rule {
        toml::from_str(&format!(
            r#"
            id = "{id}"
            title = "t"
            query = "q"
            interval = "5m"
            severity = "low"
            [detection]
            type = "threshold"
            window = "5m"
            threshold = 1
            "#
        ))
        .unwrap()
    }

    #[test]
    fn seeds_shipped_rules_once() {
        let dir = tempfile::tempdir().unwrap();
        let book = Rulebook::new(&dir.path().join("rules"));
        assert!(book.seed_defaults().unwrap());
        assert!(!book.seed_defaults().unwrap());
        let ids: Vec<_> = book
            .list()
            .unwrap()
            .into_iter()
            .map(|e| e.rule.id)
            .collect();
        assert!(ids.contains(&"auth.ssh.failed_login.burst".to_owned()));
    }

    #[test]
    fn create_update_rename_delete() {
        let dir = tempfile::tempdir().unwrap();
        let book = Rulebook::new(dir.path());
        book.upsert(None, rule("a.one")).unwrap();
        book.upsert(None, rule("a.two")).unwrap();
        assert!(matches!(
            book.upsert(None, rule("a.one")),
            Err(RulebookError::Conflict(_))
        ));

        let mut changed = rule("a.renamed");
        changed.title = "new title".into();
        let entry = book.upsert(Some("a.one"), changed).unwrap();
        assert_eq!(entry.file, "a.one.toml");
        let listed = book.list().unwrap();
        assert_eq!(listed.len(), 2);
        assert!(
            listed
                .iter()
                .any(|e| e.rule.id == "a.renamed" && e.rule.title == "new title")
        );

        assert!(matches!(
            book.upsert(Some("a.renamed"), rule("a.two")),
            Err(RulebookError::Conflict(_))
        ));
        book.delete("a.renamed").unwrap();
        assert!(!dir.path().join("a.one.toml").exists());
        assert!(matches!(
            book.delete("nope"),
            Err(RulebookError::NotFound(_))
        ));
    }

    #[test]
    fn rewriting_a_shared_file_keeps_its_other_rules() {
        let dir = tempfile::tempdir().unwrap();
        let book = Rulebook::new(&dir.path().join("rules"));
        book.seed_defaults().unwrap();
        let before = book.list().unwrap();
        let mut target = before
            .iter()
            .find(|e| e.rule.id == "auth.sudo.new_user")
            .unwrap()
            .clone();
        target.rule.enabled = false;
        book.upsert(Some("auth.sudo.new_user"), target.rule)
            .unwrap();
        let after = book.list().unwrap();
        assert_eq!(before.len(), after.len());
        let same_file = |e: &&RuleEntry| e.file == target.file;
        assert_eq!(
            before.iter().filter(same_file).count(),
            after.iter().filter(same_file).count()
        );
        // Semantics are unchanged by the rewrite: history is kept.
        for (b, a) in before.iter().zip(&after) {
            assert_eq!(b.rule.semantic_hash(), a.rule.semantic_hash());
        }
    }

    #[test]
    fn invalid_rule_is_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let book = Rulebook::new(dir.path());
        let mut bad = rule("b.bad");
        bad.interval = std::time::Duration::from_secs(5);
        assert!(matches!(
            book.upsert(None, bad),
            Err(RulebookError::Invalid(_))
        ));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
