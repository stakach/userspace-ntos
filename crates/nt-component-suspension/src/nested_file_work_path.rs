//! Select how an entered shared receive services nested hosted File work.
//!
//! This is a scheduling decision only. The native adapter owns the physical parent,
//! Reply, and any child receipt until it has observed an exact terminal.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedFileWorkPath {
    NoWork,
    Inline,
    RetainForRoot,
}

/// `own_call_takeable`: the pump's own next Call is already held and the pump may take it now.
/// Such a pump does not hand its turn to root. Nested work that can only be refused is ready
/// again at once, so the pump would return here each time and never take that Call (#1196).
pub const fn nested_file_work_path(
    ready: bool,
    child_work_capable: bool,
    own_call_takeable: bool,
) -> NestedFileWorkPath {
    if !ready {
        NestedFileWorkPath::NoWork
    } else if child_work_capable {
        if own_call_takeable {
            NestedFileWorkPath::NoWork
        } else {
            NestedFileWorkPath::RetainForRoot
        }
    } else {
        NestedFileWorkPath::Inline
    }
}
