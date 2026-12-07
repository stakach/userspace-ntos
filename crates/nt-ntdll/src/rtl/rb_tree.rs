//! The intrusive red-black tree behind `RtlRbInsertNodeEx` and `RtlRbRemoveNode`, over the
//! `RTL_BALANCED_NODE` layout of the Windows `ntdef.h` and Wine's `RTL_RB_TREE { root, min }`.
//!
//! A node's colour is bit 0 of `ParentValue` (`Red : 1` shares the parent pointer's low byte);
//! the parent pointer is `ParentValue & ~RTL_BALANCED_NODE_RESERVED_PARENT_MASK`. The algorithms
//! are Wine's ntdll `rtl.c`, which Wine's `ntdll/tests/rtl.c` `test_rb_tree` checks against
//! Windows node by node: each insert and remove leaves the same root, minimum, parents and
//! colours.

/// `RTL_BALANCED_NODE` (x64: 24 bytes).
#[repr(C)]
#[derive(Debug)]
pub struct RtlBalancedNode {
    /// `Children[2]`: `Left`, `Right`.
    pub children: [*mut RtlBalancedNode; 2],
    /// Parent pointer, with the colour in bit 0.
    pub parent_value: usize,
}

/// `RTL_RB_TREE`.
#[repr(C)]
#[derive(Debug)]
pub struct RtlRbTree {
    pub root: *mut RtlBalancedNode,
    /// The leftmost node.
    pub min: *mut RtlBalancedNode,
}

const _: () = assert!(core::mem::size_of::<RtlBalancedNode>() == 24);
const _: () = assert!(core::mem::size_of::<RtlRbTree>() == 16);

/// `RTL_BALANCED_NODE_RESERVED_PARENT_MASK`.
pub const RESERVED_PARENT_MASK: usize = 3;
const RED: usize = 1;

/// `RtlRbInsertNodeEx`: link `node` as the `right` (0 or 1) child of `parent`, or as the root
/// of an empty tree when `parent` is null, then rebalance. A caller that names an occupied slot
/// or a `right` above 1 leaves the tree unchanged.
///
/// # Safety
/// `tree` is a valid tree; `parent` is null or one of its nodes; `node` is writable and not in
/// the tree.
pub unsafe fn insert_node_ex(
    tree: *mut RtlRbTree,
    parent: *mut RtlBalancedNode,
    right: u8,
    node: *mut RtlBalancedNode,
) {
    unsafe {
        (*node).parent_value = parent as usize;
        (*node).children = [core::ptr::null_mut(); 2];
        if parent.is_null() {
            (*tree).root = node;
            (*tree).min = node;
            return;
        }
        if right > 1 || !(*parent).children[usize::from(right)].is_null() {
            return;
        }
        set_red(node, true);
        (*parent).children[usize::from(right)] = node;
        if (*tree).min == parent && (*parent).children[0] == node {
            (*tree).min = node;
        }
        let mut node = node;
        let mut parent = parent;
        let mut grandparent = parent_of(parent);
        while is_red(parent) {
            let right = usize::from(parent == (*grandparent).children[1]);
            let uncle = (*grandparent).children[1 - right];
            if !uncle.is_null() && is_red(uncle) {
                node = grandparent;
                flip_colour(node);
                parent = parent_of(node);
                if parent.is_null() {
                    break;
                }
                grandparent = parent_of(parent);
                continue;
            }
            if node == (*parent).children[1 - right] {
                node = parent;
                rotate(tree, node, right);
                parent = parent_of(node);
                grandparent = parent_of(parent);
            }
            set_red(parent, false);
            set_red(grandparent, true);
            rotate(tree, grandparent, 1 - right);
        }
        set_red((*tree).root, false);
    }
}

/// `RtlRbRemoveNode`: unlink `node` and rebalance.
///
/// # Safety
/// `tree` is a valid tree and `node` one of its nodes.
pub unsafe fn remove_node(tree: *mut RtlRbTree, node: *mut RtlBalancedNode) {
    unsafe {
        let mut iter: *mut RtlBalancedNode = core::ptr::null_mut();
        if !(*node).children[1].is_null() && (!(*node).children[0].is_null() || (*tree).min == node)
        {
            iter = (*node).children[1];
            while !(*iter).children[0].is_null() {
                iter = (*iter).children[0];
            }
            if (*tree).min == node {
                (*tree).min = iter;
            }
        } else if (*tree).min == node {
            (*tree).min = parent_of(node);
        }
        if iter.is_null() || (*node).children[0].is_null() {
            iter = node;
        }

        let mut child = if (*iter).children[0].is_null() {
            (*iter).children[1]
        } else {
            (*iter).children[0]
        };
        let mut parent = parent_of(iter);
        replace_child(tree, parent, iter, child);
        if !child.is_null() {
            set_parent(child, parent);
        }
        let need_fixup = !is_red(iter);

        if node != iter {
            // The in-order successor takes the removed node's place, links and colour.
            (*iter).children = (*node).children;
            (*iter).parent_value = (*node).parent_value;
            replace_child(tree, parent_of(iter), node, iter);
            for side in 0..2 {
                if !(*iter).children[side].is_null() {
                    set_parent((*iter).children[side], iter);
                }
            }
            if parent == node {
                parent = iter;
            }
        }

        if !need_fixup {
            if !(*tree).root.is_null() {
                set_red((*tree).root, false);
            }
            return;
        }

        while !parent.is_null() && !(!child.is_null() && is_red(child)) {
            let right = usize::from(child == (*parent).children[1]);
            let mut sibling = (*parent).children[1 - right];
            if is_red(sibling) {
                set_red(sibling, false);
                set_red(parent, true);
                rotate(tree, parent, right);
                sibling = (*parent).children[1 - right];
            }
            if is_red_or_null(sibling, 0) || is_red_or_null(sibling, 1) {
                if !is_red_or_null(sibling, 1 - right) {
                    set_red((*sibling).children[right], false);
                    set_red(sibling, true);
                    rotate(tree, sibling, 1 - right);
                    sibling = (*parent).children[1 - right];
                }
                set_red(sibling, is_red(parent));
                set_red(parent, false);
                let far = (*sibling).children[1 - right];
                if !far.is_null() {
                    set_red(far, false);
                }
                rotate(tree, parent, right);
                child = core::ptr::null_mut();
                break;
            }
            set_red(sibling, true);
            child = parent;
            parent = parent_of(child);
        }
        if !child.is_null() {
            set_red(child, false);
        }
        if !(*tree).root.is_null() {
            set_red((*tree).root, false);
        }
    }
}

unsafe fn parent_of(node: *const RtlBalancedNode) -> *mut RtlBalancedNode {
    (unsafe { (*node).parent_value } & !RESERVED_PARENT_MASK) as *mut RtlBalancedNode
}

unsafe fn set_parent(node: *mut RtlBalancedNode, parent: *mut RtlBalancedNode) {
    unsafe {
        (*node).parent_value = parent as usize | ((*node).parent_value & RESERVED_PARENT_MASK);
    }
}

unsafe fn is_red(node: *const RtlBalancedNode) -> bool {
    unsafe { (*node).parent_value & RED != 0 }
}

/// Whether `node`'s `side` child exists and is red.
unsafe fn is_red_or_null(node: *const RtlBalancedNode, side: usize) -> bool {
    let child = unsafe { (*node).children[side] };
    !child.is_null() && unsafe { is_red(child) }
}

unsafe fn set_red(node: *mut RtlBalancedNode, red: bool) {
    unsafe { (*node).parent_value = ((*node).parent_value & !RED) | usize::from(red) };
}

unsafe fn flip_colour(node: *mut RtlBalancedNode) {
    unsafe {
        for target in [node, (*node).children[0], (*node).children[1]] {
            set_red(target, !is_red(target));
        }
    }
}

/// Point `parent`'s link to `old` (or the root, for no parent) at `new`.
unsafe fn replace_child(
    tree: *mut RtlRbTree,
    parent: *mut RtlBalancedNode,
    old: *mut RtlBalancedNode,
    new: *mut RtlBalancedNode,
) {
    unsafe {
        if parent.is_null() {
            (*tree).root = new;
        } else if (*parent).children[0] == old {
            (*parent).children[0] = new;
        } else {
            (*parent).children[1] = new;
        }
    }
}

/// Rotate `node` down to the `right` side (Wine's `rtl_rotate`).
unsafe fn rotate(tree: *mut RtlRbTree, node: *mut RtlBalancedNode, right: usize) {
    unsafe {
        let child = (*node).children[1 - right];
        let parent = parent_of(node);
        replace_child(tree, parent, node, child);
        (*node).children[1 - right] = (*child).children[right];
        if !(*node).children[1 - right].is_null() {
            set_parent((*node).children[1 - right], node);
        }
        (*child).children[right] = node;
        set_parent(child, parent);
        set_parent(node, child);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    /// A tree of `values`, each owning one node; `nodes[i]` holds `values[i]`.
    struct Fixture {
        tree: RtlRbTree,
        nodes: Vec<RtlBalancedNode>,
        values: Vec<i32>,
    }

    impl Fixture {
        fn new(values: &[i32]) -> Self {
            let nodes = values
                .iter()
                .map(|_| RtlBalancedNode {
                    children: [0xcccc_cccc_cccc_cccc as *mut _; 2],
                    parent_value: 0xcccc_cccc_cccc_cccc,
                })
                .collect();
            Self {
                tree: RtlRbTree {
                    root: core::ptr::null_mut(),
                    min: core::ptr::null_mut(),
                },
                nodes,
                values: values.to_vec(),
            }
        }

        fn node(&mut self, index: usize) -> *mut RtlBalancedNode {
            &mut self.nodes[index]
        }

        fn value(&self, node: *const RtlBalancedNode) -> i32 {
            let index = (node as usize - self.nodes.as_ptr() as usize)
                / core::mem::size_of::<RtlBalancedNode>();
            self.values[index]
        }

        /// Wine's `rtl_rb_tree_put`: walk to the insertion slot, then `RtlRbInsertNodeEx`.
        fn put(&mut self, index: usize) {
            let key = self.values[index];
            let mut parent = self.tree.root;
            let mut right = 0u8;
            unsafe {
                while !parent.is_null() {
                    let compare = key - self.value(parent);
                    assert_ne!(compare, 0, "duplicate key");
                    right = u8::from(compare > 0);
                    let child = (*parent).children[usize::from(right)];
                    if child.is_null() {
                        break;
                    }
                    parent = child;
                }
                let node = self.node(index);
                insert_node_ex(&mut self.tree, parent, right, node);
            }
        }

        fn remove(&mut self, index: usize) {
            let node = self.node(index);
            unsafe { remove_node(&mut self.tree, node) };
        }

        /// Every red-black and linkage invariant; returns the values in order.
        fn check(&self) -> Vec<i32> {
            let mut in_order = Vec::new();
            unsafe {
                if self.tree.root.is_null() {
                    assert!(self.tree.min.is_null(), "empty tree keeps a minimum");
                    return in_order;
                }
                assert_eq!(
                    parent(self.tree.root),
                    core::ptr::null_mut(),
                    "root has a parent"
                );
                assert!(!is_red(self.tree.root), "red root");
                self.black_height(self.tree.root, &mut in_order);
                let mut leftmost = self.tree.root;
                while !(*leftmost).children[0].is_null() {
                    leftmost = (*leftmost).children[0];
                }
                assert_eq!(self.tree.min, leftmost, "min is not the leftmost node");
            }
            assert!(
                in_order.windows(2).all(|pair| pair[0] < pair[1]),
                "{in_order:?}"
            );
            in_order
        }

        unsafe fn black_height(&self, node: *mut RtlBalancedNode, out: &mut Vec<i32>) -> usize {
            if node.is_null() {
                return 1;
            }
            unsafe {
                assert_eq!((*node).parent_value & 2, 0, "reserved parent bit set");
                let mut heights = [0; 2];
                for side in 0..2 {
                    let child = (*node).children[side];
                    if !child.is_null() {
                        assert_eq!(parent(child), node, "child's parent link");
                        assert!(!(is_red(node) && is_red(child)), "red node with red child");
                    }
                    if side == 0 {
                        heights[0] = self.black_height(child, out);
                        out.push(self.value(node));
                    } else {
                        heights[1] = self.black_height(child, out);
                    }
                }
                assert_eq!(heights[0], heights[1], "unequal black heights");
                heights[0] + usize::from(!is_red(node))
            }
        }
    }

    unsafe fn parent(node: *const RtlBalancedNode) -> *mut RtlBalancedNode {
        (unsafe { (*node).parent_value } & !RESERVED_PARENT_MASK) as *mut RtlBalancedNode
    }

    unsafe fn is_red(node: *const RtlBalancedNode) -> bool {
        unsafe { (*node).parent_value & RED != 0 }
    }

    fn sorted(values: &[i32]) -> Vec<i32> {
        let mut values = values.to_vec();
        values.sort_unstable();
        values
    }

    /// The `test_rb_tree` sequence, inserted then removed in insertion order.
    #[test]
    fn wine_sequence_keeps_invariants_after_every_insert_and_remove() {
        let values = [
            44, 51, 6, 66, 69, 20, 87, 80, 72, 86, 90, 16, 54, 61, 62, 14, 27, 39, 42, 41,
        ];
        let mut fixture = Fixture::new(&values);
        for index in 0..values.len() {
            fixture.put(index);
            assert_eq!(fixture.check(), sorted(&values[..=index]), "insert {index}");
        }
        for index in 0..values.len() {
            fixture.remove(index);
            assert_eq!(
                fixture.check(),
                sorted(&values[index + 1..]),
                "remove {index}"
            );
        }
        assert!(fixture.tree.root.is_null() && fixture.tree.min.is_null());
    }

    /// Windows' first insert colours the root black and links no children.
    #[test]
    fn the_first_node_becomes_a_black_root_and_minimum() {
        let mut fixture = Fixture::new(&[5]);
        fixture.put(0);
        let node = fixture.node(0);
        assert_eq!(fixture.tree.root, node);
        assert_eq!(fixture.tree.min, node);
        assert_eq!(fixture.nodes[0].parent_value, 0);
        assert!(fixture.nodes[0]
            .children
            .iter()
            .all(|child| child.is_null()));
    }

    #[test]
    fn ascending_descending_and_scrambled_orders_stay_balanced() {
        let ascending: Vec<i32> = (0..64).collect();
        let descending: Vec<i32> = (0..64).rev().collect();
        // A fixed permutation of 0..97 (multiplying by a unit modulo a prime).
        let scrambled: Vec<i32> = (0..97).map(|i| (i * 31) % 97).collect();
        for values in [ascending, descending, scrambled] {
            let mut fixture = Fixture::new(&values);
            for index in 0..values.len() {
                fixture.put(index);
                fixture.check();
            }
            let height = depth(fixture.tree.root);
            let bound = 2 * (usize::BITS - values.len().leading_zeros()) as usize;
            assert!(height <= bound, "height {height} above {bound}");
            // Remove from the middle outwards, then the rest in reverse.
            let mut order: Vec<usize> = (0..values.len()).step_by(3).collect();
            order.extend((0..values.len()).rev().filter(|index| index % 3 != 0));
            let mut remaining = values.clone();
            for index in order {
                fixture.remove(index);
                remaining.retain(|&value| value != values[index]);
                assert_eq!(fixture.check(), sorted(&remaining));
            }
            assert!(fixture.tree.root.is_null() && fixture.tree.min.is_null());
        }
    }

    fn depth(node: *mut RtlBalancedNode) -> usize {
        if node.is_null() {
            return 0;
        }
        unsafe { 1 + depth((*node).children[0]).max(depth((*node).children[1])) }
    }

    #[test]
    fn removing_the_minimum_moves_it_to_the_successor() {
        let values = [10, 5, 15, 3, 7, 12, 20, 6];
        let mut fixture = Fixture::new(&values);
        for index in 0..values.len() {
            fixture.put(index);
        }
        for (removed, next_min) in [(3, 5), (1, 6), (7, 7), (4, 10)] {
            fixture.remove(removed);
            fixture.check();
            assert_eq!(fixture.value(fixture.tree.min), next_min);
        }
    }

    #[test]
    fn an_occupied_slot_or_bad_side_leaves_the_tree_unchanged() {
        let mut fixture = Fixture::new(&[10, 5, 15, 1]);
        for index in 0..3 {
            fixture.put(index);
        }
        let (root, min) = (fixture.tree.root, fixture.tree.min);
        let before = fixture.check();
        let occupied_parent = fixture.tree.root;
        let extra = fixture.node(3);
        unsafe {
            insert_node_ex(&mut fixture.tree, occupied_parent, 0, extra);
            insert_node_ex(&mut fixture.tree, occupied_parent, 2, extra);
        }
        assert_eq!((fixture.tree.root, fixture.tree.min), (root, min));
        assert_eq!(fixture.check(), before);
    }
}
