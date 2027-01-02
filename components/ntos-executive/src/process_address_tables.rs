//! The address-space tables of the processes: how they are allocated.

use nt_address_space::shared_list::TableMemory;

/// The tables live as long as their process, whatever the call that changes them does.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DurableTables {}

impl TableMemory for DurableTables {
    type Scope = crate::allocator::DurableAllocScope;

    fn enter() -> Self::Scope {
        crate::allocator::enter_durable()
    }
}

/// Every image view, section view, stack and heap segment of a process, and the user memory win32k
/// allocates in it.
pub(crate) type ProcessRegions = nt_address_space::VmRegionMap<DurableTables>;

/// The runtime pages of a process, and its views by protection: several ranges for one image.
pub(crate) type ProcessViewRanges = nt_address_space::VmCommittedRangeTable<DurableTables>;
