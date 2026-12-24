//! The folder tree: no cycle, and at most [`MAX_DEPTH`] levels.

use std::collections::{HashMap, HashSet};

use sanctum_core::vault::{Item, ItemKind};
use uuid::Uuid;

use crate::types::{ItemType, Summary};
use crate::AppError;

/// Most folders on the way from the root to an item.
pub(crate) const MAX_DEPTH: usize = 64;

/// The live folders and the parent of each.
pub(crate) struct Tree(HashMap<Uuid, Option<Uuid>>);

impl Tree {
    pub(crate) fn of<'a>(summaries: impl Iterator<Item = &'a Summary>) -> Self {
        let folders = summaries.filter(|s| s.item_type == ItemType::Folder);
        Self(folders.map(|s| (s.id, s.folder_id)).collect())
    }

    pub(crate) fn has(&self, id: &Uuid) -> bool {
        self.0.contains_key(id)
    }

    /// `id` and the folders above it, nearest first. Ends even on a cycle, which
    /// only data made elsewhere could have.
    fn path(&self, id: Uuid) -> impl Iterator<Item = Uuid> + '_ {
        let next = move |id: &Uuid| self.0.get(id).copied().flatten().filter(|p| self.has(p));
        std::iter::successors(Some(id).filter(|id| self.has(id)), next).take(self.0.len())
    }

    /// How many levels a folder makes: 1 at the root.
    pub(crate) fn depth(&self, id: Uuid) -> usize {
        self.path(id).count()
    }

    /// How many levels `id` and the folders in it take: 1 for a new folder.
    fn height(&self, id: Uuid) -> usize {
        self.0
            .keys()
            .filter_map(|folder| self.path(*folder).position(|above| above == id))
            .max()
            .map_or(1, |levels| levels + 1)
    }

    /// Whether the folders `moved` can go to `target`.
    pub(crate) fn check_move(
        &self,
        moved: impl IntoIterator<Item = Uuid>,
        target: Option<Uuid>,
    ) -> Result<(), AppError> {
        let invalid = |text: &'static str| Err(AppError::Invalid(text.into()));
        let Some(target) = target else {
            return Ok(());
        };
        if !self.has(&target) {
            return invalid("This folder no longer exists.");
        }
        let above: Vec<Uuid> = self.path(target).collect();
        for folder in moved {
            if above.contains(&folder) {
                return invalid("A folder cannot be inside itself.");
            }
            if above.len() + self.height(folder) > MAX_DEPTH {
                return invalid("Folders cannot be nested more than 64 levels deep.");
            }
        }
        Ok(())
    }

    /// Gives every item of `new`, which is about to be added, a valid place: a
    /// link to nothing, one that closes a cycle and one to a folder too deep are
    /// replaced by the root.
    pub(crate) fn arrange(&self, new: &mut [Item]) {
        let mut parents: HashMap<Uuid, Option<Uuid>> = new
            .iter()
            .filter(|item| item.kind == ItemKind::Folder)
            .map(|item| (item.id, item.folder_id))
            .collect();
        let mut depths: HashMap<Uuid, usize> = HashMap::new();
        for item in new.iter().filter(|item| item.kind == ItemKind::Folder) {
            // Up to a folder whose depth is known, then back down.
            let (mut chain, mut seen) = (Vec::new(), HashSet::new());
            let mut next = Some(item.id);
            let mut depth = loop {
                let Some(id) = next else { break 0 };
                if let Some(depth) = depths.get(&id) {
                    break *depth;
                }
                match parents.get(&id) {
                    Some(parent) if seen.insert(id) => {
                        chain.push(id);
                        next = *parent;
                    }
                    None if self.has(&id) => break self.depth(id),
                    // A cycle, or a link to nothing.
                    _ => {
                        if let Some(last) = chain.last() {
                            parents.insert(*last, None);
                        }
                        break 0;
                    }
                }
            };
            for id in chain.into_iter().rev() {
                depth += 1;
                if depth > MAX_DEPTH {
                    parents.insert(id, None);
                    depth = 1;
                }
                depths.insert(id, depth);
            }
        }
        for item in new {
            item.folder_id = match parents.get(&item.id) {
                Some(parent) => *parent,
                None => item
                    .folder_id
                    .filter(|id| parents.contains_key(id) || self.has(id)),
            };
        }
    }
}
