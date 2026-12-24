//! Password health, and the breach check of "Have I Been Pwned".

use std::collections::BTreeMap;

use sanctum_core::generator::{hibp_count, hibp_prefix_suffix, score_password};
use sanctum_core::vault::{Item, ItemKind};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::types::{BreachProgress, BreachReport, Breached, Health};
use crate::{App, AppError};

const WEAK_BELOW: u8 = 2;
const OLD_AFTER_MS: u64 = 365 * 86_400_000;

/// The rest of each hash after its prefix, and the logins with that password.
type Suffixes = Vec<(Zeroizing<String>, Vec<Uuid>)>;

/// A breach check in progress: for each prefix, the suffixes to look for and the
/// logins of each. Suffixes stay here.
pub(crate) struct BreachCheck {
    waiting: BTreeMap<String, Suffixes>,
    total: usize,
    report: BreachReport,
}

impl App {
    /// Logins without a password are not looked at.
    pub fn health(&self) -> Result<Health, AppError> {
        let items = self.read_all()?;
        let now = self.now();
        let mut health = Health::default();
        let mut groups: BTreeMap<&str, Vec<Uuid>> = BTreeMap::new();
        for (item, password) in passwords(&items) {
            if score_password(password) < WEAK_BELOW {
                health.weak.push(item.id);
            }
            if now.saturating_sub(password_since(item)) >= OLD_AFTER_MS {
                health.old.push(item.id);
            }
            groups.entry(password).or_default().push(item.id);
        }
        health.reused = groups.into_values().filter(|ids| ids.len() > 1).collect();
        // Not in the order of the passwords.
        health.reused.sort();
        Ok(health)
    }

    /// Starts a breach check and returns the prefixes to ask for, each once, in
    /// alphabetical order: `GET https://api.pwnedpasswords.com/range/{prefix}` with
    /// `Add-Padding: true`. Give each answer to [`App::breach_answer`], then call
    /// [`App::breach_finish`]. Starting again forgets an unfinished check, and so
    /// does locking.
    ///
    /// `unsupported` if the settings disable it.
    pub fn breach_start(&mut self) -> Result<Vec<String>, AppError> {
        self.session()?;
        if !self.settings().breach_check {
            return Err(AppError::Unsupported(
                "The breach check is disabled in the settings.".into(),
            ));
        }
        let mut waiting: BTreeMap<String, Suffixes> = BTreeMap::new();
        for (item, password) in passwords(&self.read_all()?) {
            let (prefix, suffix) = hibp_prefix_suffix(password);
            let suffixes = waiting.entry(prefix).or_default();
            match suffixes.iter_mut().find(|(other, _)| *other == suffix) {
                Some((_, ids)) => ids.push(item.id),
                None => suffixes.push((suffix, vec![item.id])),
            }
        }
        let prefixes: Vec<String> = waiting.keys().cloned().collect();
        self.session_mut()?.breaches = Some(BreachCheck {
            total: waiting.len(),
            waiting,
            report: BreachReport::default(),
        });
        Ok(prefixes)
    }

    /// The body of the response for `prefix`, or `None` if the request failed (any
    /// status but 200 included). A body that is not a range response counts as a
    /// failure. Returns the payload of `breach-progress`.
    pub fn breach_answer(
        &mut self,
        prefix: &str,
        body: Option<&str>,
    ) -> Result<BreachProgress, AppError> {
        let check = self.breach_check()?;
        let suffixes = check.waiting.remove(prefix).ok_or_else(no_check)?;
        for (suffix, ids) in suffixes {
            match body.map(|body| hibp_count(body, &suffix)) {
                Some(Ok(count)) => {
                    check.report.checked += ids.len();
                    if count > 0 {
                        let found = ids.into_iter().map(|id| Breached { id, count });
                        check.report.found.extend(found);
                    }
                }
                _ => check.report.failed += ids.len(),
            }
        }
        Ok(BreachProgress {
            done: check.total - check.waiting.len(),
            total: check.total,
        })
    }

    /// Ends the check. What has no answer counts as failed.
    pub fn breach_finish(&mut self) -> Result<BreachReport, AppError> {
        self.breach_check()?;
        let check = self.session_mut()?.breaches.take().ok_or_else(no_check)?;
        let mut report = check.report;
        let unanswered = check.waiting.values().flatten();
        report.failed += unanswered.map(|(_, ids)| ids.len()).sum::<usize>();
        report
            .found
            .sort_by_key(|found| (std::cmp::Reverse(found.count), found.id));
        Ok(report)
    }

    fn breach_check(&mut self) -> Result<&mut BreachCheck, AppError> {
        self.session_mut()?.breaches.as_mut().ok_or_else(no_check)
    }
}

fn no_check() -> AppError {
    AppError::NotFound("No such breach check is in progress.".into())
}

fn passwords(items: &[Item]) -> impl Iterator<Item = (&Item, &str)> {
    items.iter().filter_map(|item| match &item.kind {
        ItemKind::Login(login) if !login.password.is_empty() => {
            Some((item, login.password.as_str()))
        }
        _ => None,
    })
}

/// When the password was set: its last change, or the creation of the item. An
/// import can bring old passwords without a date (0).
fn password_since(item: &Item) -> u64 {
    let changes = item.password_history.iter().map(|entry| entry.changed_ms);
    match changes.max() {
        Some(last) if last > 0 => last,
        _ => item.created_ms,
    }
}
