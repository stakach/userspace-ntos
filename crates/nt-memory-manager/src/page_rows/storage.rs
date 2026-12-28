//! Dense row storage that never moves the rows it has when it grows.
use alloc::vec::Vec;
use core::ops::{Index, IndexMut};

pub(crate) const RECORDS_PER_CHUNK: usize = 256;

pub(crate) struct RecordStorage<R> {
    chunks: Vec<Vec<R>>,
    len: usize,
}

impl<R> RecordStorage<R> {
    pub(crate) const fn new() -> Self {
        Self {
            chunks: Vec::new(),
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn capacity(&self) -> usize {
        self.chunks.len() * RECORDS_PER_CHUNK
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &R> {
        self.chunks.iter().flat_map(|chunk| chunk.iter())
    }

    pub(crate) fn try_reserve(&mut self, additional: usize) -> Result<(), ()> {
        self.try_reserve_with(additional, || {
            let mut chunk = Vec::new();
            chunk.try_reserve_exact(RECORDS_PER_CHUNK).map_err(|_| ())?;
            Ok(chunk)
        })
    }

    // Previously allocated empty chunks may remain after refusal; semantic records never change.
    pub(crate) fn try_reserve_with(
        &mut self,
        additional: usize,
        mut allocate_chunk: impl FnMut() -> Result<Vec<R>, ()>,
    ) -> Result<(), ()> {
        let needed = self.len.checked_add(additional).ok_or(())?;
        if needed > isize::MAX as usize / core::mem::size_of::<R>() {
            return Err(());
        }
        let chunks = needed.checked_add(RECORDS_PER_CHUNK - 1).ok_or(())? / RECORDS_PER_CHUNK;
        if chunks <= self.chunks.len() {
            return Ok(());
        }
        self.chunks
            .try_reserve_exact(chunks - self.chunks.len())
            .map_err(|_| ())?;
        while self.chunks.len() < chunks {
            let chunk = allocate_chunk()?;
            if !chunk.is_empty() || chunk.capacity() != RECORDS_PER_CHUNK {
                return Err(());
            }
            self.chunks.push(chunk);
        }
        Ok(())
    }

    pub(crate) fn push(&mut self, record: R) {
        assert!(
            self.len < self.capacity(),
            "row storage must be reserved before publication"
        );
        self.chunks[self.len / RECORDS_PER_CHUNK].push(record);
        self.len += 1;
    }

    pub(crate) fn swap_remove(&mut self, index: usize) -> R {
        assert!(index < self.len);
        let last = self.chunks[(self.len - 1) / RECORDS_PER_CHUNK]
            .pop()
            .unwrap();
        self.len -= 1;
        if index < self.len {
            core::mem::replace(&mut self[index], last)
        } else {
            last
        }
    }

    #[cfg(test)]
    pub(crate) fn largest_backing_bytes(&self) -> usize {
        self.chunks
            .iter()
            .map(|chunk| chunk.capacity() * core::mem::size_of::<R>())
            .max()
            .unwrap_or(0)
    }
}

impl<R> Index<usize> for RecordStorage<R> {
    type Output = R;
    fn index(&self, index: usize) -> &Self::Output {
        assert!(index < self.len);
        &self.chunks[index / RECORDS_PER_CHUNK][index % RECORDS_PER_CHUNK]
    }
}

impl<R> IndexMut<usize> for RecordStorage<R> {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        assert!(index < self.len);
        &mut self.chunks[index / RECORDS_PER_CHUNK][index % RECORDS_PER_CHUNK]
    }
}
