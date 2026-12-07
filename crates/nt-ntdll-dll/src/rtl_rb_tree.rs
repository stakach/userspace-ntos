//! `RtlRbInsertNodeEx` and `RtlRbRemoveNode` over the caller's `RTL_RB_TREE` and
//! `RTL_BALANCED_NODE`s; the algorithm is `nt_ntdll::rtl::rb_tree`.

use nt_ntdll::rtl::rb_tree::{insert_node_ex, remove_node, RtlBalancedNode, RtlRbTree};

/// `RtlRbInsertNodeEx(PRTL_RB_TREE, PRTL_BALANCED_NODE Parent, BOOLEAN Right,
/// PRTL_BALANCED_NODE Node)`.
///
/// # Safety
/// `tree` is a valid tree, `parent` null or one of its nodes, and `node` writable and unlinked.
#[export_name = "RtlRbInsertNodeEx"]
pub unsafe extern "system" fn rtl_rb_insert_node_ex(
    tree: *mut RtlRbTree,
    parent: *mut RtlBalancedNode,
    right: u8,
    node: *mut RtlBalancedNode,
) {
    unsafe { insert_node_ex(tree, parent, right, node) }
}

/// `RtlRbRemoveNode(PRTL_RB_TREE, PRTL_BALANCED_NODE)`.
///
/// # Safety
/// `tree` is a valid tree and `node` one of its nodes.
#[export_name = "RtlRbRemoveNode"]
pub unsafe extern "system" fn rtl_rb_remove_node(tree: *mut RtlRbTree, node: *mut RtlBalancedNode) {
    unsafe { remove_node(tree, node) }
}

#[used]
pub static RB_TREE_EXPORT_ANCHOR_FN: unsafe extern "C" fn() = rb_tree_export_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// Only stored in a `#[used]` static.
pub unsafe extern "C" fn rb_tree_export_anchor() {
    core::hint::black_box([
        rtl_rb_insert_node_ex as *const () as usize,
        rtl_rb_remove_node as *const () as usize,
    ]);
}
