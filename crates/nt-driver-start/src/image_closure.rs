//! The files one driver load reads: its image and every image that one imports, each once.

use alloc::vec::Vec;

/// More than any driver needs. A damaged import table must not read the whole volume.
const MAX_IMAGES: usize = 64;
const MAX_BYTES: usize = 32 << 20;

enum Content {
    Wanted,
    Read(Vec<u8>),
    /// The loader reports it, as it does for a file that was read ahead.
    Missing(u32),
}

struct Image {
    path: Vec<u8>,
    content: Content,
}

/// Paths are compared without case.
pub struct ImageClosure {
    images: Vec<Image>,
    bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosureError {
    TooLarge,
    NoMemory,
    /// No file is being waited for.
    NothingWanted,
}

impl ImageClosure {
    pub fn new(path: &[u8]) -> Result<Self, ClosureError> {
        let mut closure = Self {
            images: Vec::new(),
            bytes: 0,
        };
        closure.want(path)?;
        Ok(closure)
    }

    /// The driver's own image.
    pub fn root(&self) -> &[u8] {
        &self.images[0].path
    }

    /// How many files the load names.
    pub fn count(&self) -> usize {
        self.images.len()
    }

    /// How many bytes were read.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The file to read next. `None` when everything was read or is missing.
    pub fn next(&self) -> Option<&[u8]> {
        self.wanted()
            .map(|index| self.images[index].path.as_slice())
    }

    /// The contents of the file that [`Self::next`] named, and the files it imports.
    pub fn read(&mut self, bytes: Vec<u8>, imports: &[Vec<u8>]) -> Result<(), ClosureError> {
        let index = self.wanted().ok_or(ClosureError::NothingWanted)?;
        let total = self
            .bytes
            .checked_add(bytes.len())
            .filter(|total| *total <= MAX_BYTES)
            .ok_or(ClosureError::TooLarge)?;
        for import in imports {
            self.want(import)?;
        }
        self.bytes = total;
        self.images[index].content = Content::Read(bytes);
        Ok(())
    }

    /// The file that [`Self::next`] named cannot be read.
    pub fn missing(&mut self, status: u32) -> Result<(), ClosureError> {
        let index = self.wanted().ok_or(ClosureError::NothingWanted)?;
        self.images[index].content = Content::Missing(status);
        Ok(())
    }

    /// Whether a load can begin: the status of the driver's own image, once nothing is wanted.
    pub fn outcome(&self) -> Option<Result<(), u32>> {
        if self.wanted().is_some() {
            return None;
        }
        Some(match self.images[0].content {
            Content::Missing(status) => Err(status),
            _ => Ok(()),
        })
    }

    pub fn image(&self, path: &[u8]) -> Option<&[u8]> {
        self.images
            .iter()
            .find(|image| image.path.eq_ignore_ascii_case(path))
            .and_then(|image| match &image.content {
                Content::Read(bytes) => Some(bytes.as_slice()),
                _ => None,
            })
    }

    fn wanted(&self) -> Option<usize> {
        self.images
            .iter()
            .position(|image| matches!(image.content, Content::Wanted))
    }

    fn want(&mut self, path: &[u8]) -> Result<(), ClosureError> {
        if self
            .images
            .iter()
            .any(|image| image.path.eq_ignore_ascii_case(path))
        {
            return Ok(());
        }
        if self.images.len() == MAX_IMAGES {
            return Err(ClosureError::TooLarge);
        }
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(path.len())
            .map_err(|_| ClosureError::NoMemory)?;
        self.images
            .try_reserve(1)
            .map_err(|_| ClosureError::NoMemory)?;
        owned.extend_from_slice(path);
        self.images.push(Image {
            path: owned,
            content: Content::Wanted,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn paths(names: &[&str]) -> Vec<Vec<u8>> {
        names.iter().map(|name| name.as_bytes().to_vec()).collect()
    }

    #[test]
    fn an_image_and_its_imports_are_read_once_each() {
        let mut closure = ImageClosure::new(b"drivers\\kbdhid.sys").unwrap();
        assert_eq!(closure.next(), Some(&b"drivers\\kbdhid.sys"[..]));
        assert_eq!(closure.outcome(), None);
        closure
            .read(
                vec![1],
                &paths(&["drivers\\hidparse.sys", "drivers\\wmilib.sys"]),
            )
            .unwrap();
        assert_eq!(closure.next(), Some(&b"drivers\\hidparse.sys"[..]));
        // It imports itself, in effect, and one that is wanted already.
        closure
            .read(
                vec![2, 3],
                &paths(&["DRIVERS\\KBDHID.SYS", "drivers\\WMILIB.sys"]),
            )
            .unwrap();
        assert_eq!(closure.next(), Some(&b"drivers\\wmilib.sys"[..]));
        closure.read(vec![4], &[]).unwrap();
        assert_eq!((closure.next(), closure.outcome()), (None, Some(Ok(()))));
        assert_eq!(closure.image(b"DRIVERS\\hidparse.SYS"), Some(&[2, 3][..]));
        assert_eq!(closure.image(b"drivers\\other.sys"), None);
        assert_eq!(closure.root(), b"drivers\\kbdhid.sys");
        assert_eq!(closure.read(vec![5], &[]), Err(ClosureError::NothingWanted));
    }

    #[test]
    fn only_a_missing_driver_fails_the_load_here() {
        let mut closure = ImageClosure::new(b"a.sys").unwrap();
        closure.missing(0xc000_0034).unwrap();
        assert_eq!(closure.outcome(), Some(Err(0xc000_0034)));

        let mut closure = ImageClosure::new(b"a.sys").unwrap();
        closure.read(vec![1], &paths(&["b.sys"])).unwrap();
        closure.missing(0xc000_0034).unwrap();
        assert_eq!(closure.outcome(), Some(Ok(())));
        assert_eq!(closure.image(b"b.sys"), None);
    }

    #[test]
    fn the_number_and_the_size_of_the_files_are_limited() {
        let mut closure = ImageClosure::new(b"0.sys").unwrap();
        let many: Vec<Vec<u8>> = (1..=MAX_IMAGES)
            .map(|index| alloc::format!("{index}.sys").into_bytes())
            .collect();
        assert_eq!(closure.read(vec![1], &many), Err(ClosureError::TooLarge));
        let mut closure = ImageClosure::new(b"0.sys").unwrap();
        closure
            .read(vec![0; MAX_BYTES], &paths(&["1.sys"]))
            .unwrap();
        assert_eq!(closure.read(vec![1], &[]), Err(ClosureError::TooLarge));
    }
}
