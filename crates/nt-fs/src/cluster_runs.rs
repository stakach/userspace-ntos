//! The clusters of one file in order, kept as runs of adjacent clusters.

use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    /// Position in the file of the run's first cluster.
    index: usize,
    cluster: u32,
}

/// Two adjacent clusters are always in one run, so equal chains have equal runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClusterRuns {
    runs: Vec<Run>,
    len: usize,
}

impl ClusterRuns {
    pub(crate) const fn new() -> Self { Self { runs: Vec::new(), len: 0 } }

    pub(crate) fn len(&self) -> usize { self.len }
    pub(crate) fn runs(&self) -> usize { self.runs.len() }

    /// False leaves the chain unchanged: there is no memory for another run.
    #[must_use]
    pub(crate) fn push(&mut self, cluster: u32) -> bool {
        if self.last().and_then(|last| last.checked_add(1)) != Some(cluster) {
            if self.runs.try_reserve(1).is_err() { return false; }
            self.runs.push(Run { index: self.len, cluster });
        }
        self.len += 1;
        true
    }

    pub(crate) fn get(&self, index: usize) -> Option<u32> {
        if index >= self.len { return None; }
        let run = self.runs[self.runs.partition_point(|run| run.index <= index) - 1];
        Some(run.cluster + (index - run.index) as u32)
    }

    pub(crate) fn last(&self) -> Option<u32> { self.get(self.len.checked_sub(1)?) }

    /// How many clusters from `index` on are adjacent on the disk, that one included.
    pub(crate) fn adjacent_from(&self, index: usize) -> usize {
        if index >= self.len { return 0; }
        let next = self.runs.partition_point(|run| run.index <= index);
        self.runs.get(next).map_or(self.len, |run| run.index) - index
    }

    pub(crate) fn contains(&self, cluster: u32) -> bool {
        self.runs.iter().enumerate().any(|(position, run)| {
            let end = self.runs.get(position + 1).map_or(self.len, |next| next.index);
            cluster >= run.cluster && ((cluster - run.cluster) as usize) < end - run.index
        })
    }

    /// The first `len` clusters, or `None` without memory for them.
    pub(crate) fn prefix(&self, len: usize) -> Option<Self> {
        let len = len.min(self.len);
        let count = self.runs.partition_point(|run| run.index < len);
        let mut runs = Vec::new();
        runs.try_reserve_exact(count).ok()?;
        runs.extend_from_slice(&self.runs[..count]);
        Some(Self { runs, len })
    }

    /// Whether `other` begins with exactly these clusters.
    pub(crate) fn is_prefix_of(&self, other: &Self) -> bool {
        let count = self.runs.len();
        self.len <= other.len
            && other.runs.get(..count) == Some(&self.runs[..])
            && other.runs.get(count).is_none_or(|next| next.index >= self.len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runs(clusters: &[u32]) -> ClusterRuns {
        let mut runs = ClusterRuns::new();
        for cluster in clusters { assert!(runs.push(*cluster)); }
        runs
    }

    #[test]
    fn runs_answer_like_the_list_they_stand_for() {
        let list = [5, 6, 7, 20, 3, 4, 30, 31, 29];
        let runs = runs(&list);
        assert_eq!((runs.len(), runs.runs()), (9, 5));
        for (index, cluster) in list.iter().enumerate() {
            assert_eq!(runs.get(index), Some(*cluster));
            let adjacent = 1 + list[index..].windows(2)
                .take_while(|pair| pair[0] + 1 == pair[1]).count();
            assert_eq!(runs.adjacent_from(index), adjacent, "from {index}");
        }
        assert_eq!((runs.get(9), runs.adjacent_from(9)), (None, 0));
        for cluster in 0..40 {
            assert_eq!(runs.contains(cluster), list.contains(&cluster), "cluster {cluster}");
        }
    }

    #[test]
    fn a_prefix_is_exact() {
        let list = [5, 6, 7, 20, 3, 4];
        let whole = runs(&list);
        for len in 0..=list.len() {
            let prefix = whole.prefix(len).unwrap();
            assert_eq!(prefix, runs(&list[..len]));
            assert!(prefix.is_prefix_of(&whole));
            assert_eq!(whole.is_prefix_of(&prefix), len == list.len());
        }
        assert_eq!(whole.prefix(50), Some(whole.clone()));
        assert!(!runs(&[5, 6, 8]).is_prefix_of(&whole), "another successor");
        assert!(!runs(&[5, 6, 7, 8]).is_prefix_of(&whole), "goes on where the other jumps");
        assert!(!runs(&[5, 9]).is_prefix_of(&runs(&[5, 6, 7])), "jumps where the other goes on");
        assert!(!runs(&[6]).is_prefix_of(&whole));
    }
}
