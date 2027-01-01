//! Finding an object of the compact namespace by its name.

use super::ObjectNamespace;
use crate::*;
use alloc::vec::Vec;

/// Symbolic links followed in one lookup.
const SYMLINK_LIMIT: u32 = 32;

fn components(path: &[u8]) -> Vec<Vec<u8>> {
    path.split(|&byte| byte == b'\\')
        .filter(|component| !component.is_empty())
        .map(|component| component.to_vec())
        .collect()
}

impl ObjectNamespace {
    /// The live object named `leaf` in the Directory at `parent`.
    pub(crate) fn child(&self, parent: usize, leaf: &[u8], case_insensitive: bool) -> Option<usize> {
        self.iter().position(|entry| {
            entry.is_live() && entry.parent == parent && if case_insensitive {
                entry.name().eq_ignore_ascii_case(leaf)
            } else {
                entry.name() == leaf
            }
        })
    }

    /// Walk `path` from the root, or from the Directory at `root` when it does not start with a
    /// separator. `traverse` admits each Directory on the way. A final symbolic link is followed
    /// only on request; any other link always is.
    pub(crate) fn resolve(
        &self,
        path: &[u8],
        root: usize,
        follow_final_link: bool,
        case_insensitive: bool,
        mut traverse: impl FnMut(usize) -> Result<(), u32>,
    ) -> Result<Option<usize>, u32> {
        let mut names = components(path);
        let mut current = if path.first() == Some(&b'\\') { 0 } else { root };
        let mut index = 0;
        let mut hops = 0;
        while index < names.len() {
            if !self.get(current)
                .is_some_and(|entry| entry.is_live() && entry.kind == OBJ_KIND_DIRECTORY)
            {
                return Ok(None);
            }
            traverse(current)?;
            let Some(child) = self.child(current, &names[index], case_insensitive) else {
                return Ok(None);
            };
            let entry = &self[child];
            let last = index + 1 == names.len();
            if entry.kind == OBJ_KIND_SYMBOLIC_LINK && (!last || follow_final_link) {
                hops += 1;
                if hops > SYMLINK_LIMIT {
                    return Ok(None);
                }
                let target = entry.target();
                let mut rebuilt = components(target);
                rebuilt.extend_from_slice(&names[index + 1..]);
                names = rebuilt;
                current = if target.first() == Some(&b'\\') || entry.parent == OBJ_PARENT_ROOT {
                    0
                } else {
                    entry.parent
                };
                index = 0;
                continue;
            }
            current = child;
            index += 1;
        }
        Ok(Some(current))
    }
}
