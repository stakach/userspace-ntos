//! Filter contexts of streams, files and open files
//! (`FsRtl*Per{Stream,File,FileObject}Context*`).
//!
//! The lists are in the file system's own headers, so both the file system and its filters
//! reach them only when they share one driver domain.

use super::*;
use nt_fsrtl::filter_context::{self, AdvancedFcbHeader, ContextHead, FilterContext};
use nt_kernel_exec::executive_sync::fast_mutex_layout;

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("FsRtlInsertPerStreamContext", insert_stream as *const () as usize as u64);
    reg.bind("FsRtlLookupPerStreamContextInternal", lookup_stream as *const () as usize as u64);
    reg.bind("FsRtlRemovePerStreamContext", remove_stream as *const () as usize as u64);
    reg.bind("FsRtlTeardownPerStreamContexts", teardown_stream as *const () as usize as u64);
    reg.bind("FsRtlInsertPerFileContext", insert_file as *const () as usize as u64);
    reg.bind("FsRtlLookupPerFileContext", lookup_file as *const () as usize as u64);
    reg.bind("FsRtlRemovePerFileContext", remove_file as *const () as usize as u64);
    reg.bind("FsRtlTeardownPerFileContexts", teardown_file as *const () as usize as u64);
    reg.bind("FsRtlInsertPerFileObjectContext", insert_open as *const () as usize as u64);
    reg.bind("FsRtlLookupPerFileObjectContext", lookup_open as *const () as usize as u64);
    reg.bind("FsRtlRemovePerFileObjectContext", remove_open as *const () as usize as u64);
}

/// `FILE_OBJECT.FileObjectExtension`, which no driver reads itself.
const FILE_OBJECT_EXTENSION: u64 = 0xD0;

/// The contexts of a file, behind the file system's `FileContextSupportPointer`.
#[repr(C)]
struct FileContexts {
    head: ContextHead,
    mutex: [u8; fast_mutex_layout::SIZE_OF],
}

fn pointer(context: Option<*mut FilterContext>) -> *mut FilterContext {
    context.unwrap_or(core::ptr::null_mut())
}

unsafe fn locked<T>(mutex: u64, work: impl FnOnce() -> T) -> T {
    hosted_driver_fast_mutex::acquire(mutex);
    let result = work();
    hosted_driver_fast_mutex::release(mutex);
    result
}

/// Each context is out of the list before its callback runs without the lock.
unsafe fn free_all(mut take: impl FnMut() -> Option<*mut FilterContext>) {
    while let Some(context) = take() {
        let free = filter_context::free_callback(context);
        if free != 0 {
            call_hosted_pe(free, &[context as u64]);
        }
    }
}

unsafe extern "win64" fn insert_stream(
    header: *mut AdvancedFcbHeader,
    context: *mut FilterContext,
) -> i32 {
    if context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (mutex, contexts) = match filter_context::stream(header) {
        Ok(stream) => stream,
        Err(status) => return status,
    };
    locked(mutex, || filter_context::insert(contexts, context));
    STATUS_SUCCESS
}

unsafe extern "win64" fn lookup_stream(
    header: *mut AdvancedFcbHeader,
    owner: u64,
    instance: u64,
) -> *mut FilterContext {
    let Ok((mutex, contexts)) = filter_context::stream(header) else {
        return core::ptr::null_mut();
    };
    pointer(locked(mutex, || filter_context::lookup(contexts, owner, instance)))
}

unsafe extern "win64" fn remove_stream(
    header: *mut AdvancedFcbHeader,
    owner: u64,
    instance: u64,
) -> *mut FilterContext {
    let Ok((mutex, contexts)) = filter_context::stream(header) else {
        return core::ptr::null_mut();
    };
    pointer(locked(mutex, || filter_context::remove(contexts, owner, instance)))
}

/// The file system ends the stream.
unsafe extern "win64" fn teardown_stream(header: *mut AdvancedFcbHeader) {
    let Ok((mutex, contexts)) = filter_context::stream(header) else { return; };
    free_all(|| locked(mutex, || filter_context::remove(contexts, 0, 0)));
}

unsafe fn slot(support: *mut u64) -> Option<&'static AtomicU64> {
    (!support.is_null() && support.is_aligned()).then(|| AtomicU64::from_ptr(support))
}

unsafe fn file(support: *mut u64) -> Option<(u64, *mut FileContexts)> {
    let contexts = slot(support)?.load(Ordering::Acquire) as *mut FileContexts;
    (!contexts.is_null()).then(|| (&raw const (*contexts).mutex as u64, contexts))
}

/// The first context of a file makes the list. Another thread may have made it meanwhile.
unsafe extern "win64" fn insert_file(support: *mut u64, context: *mut FilterContext) -> i32 {
    if context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(slot) = slot(support) else { return nt_fsrtl::STATUS_INVALID_DEVICE_REQUEST; };
    if slot.load(Ordering::Acquire) == 0 {
        let made = pool_alloc(core::mem::size_of::<FileContexts>() as u64);
        if made == 0 {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let contexts = made as *mut FileContexts;
        ContextHead::initialize(&raw mut (*contexts).head);
        hosted_driver_fast_mutex::initialize(&raw mut (*contexts).mutex as u64);
        if slot.compare_exchange(0, made, Ordering::AcqRel, Ordering::Acquire).is_err() {
            s_ex_free_pool(made);
        }
    }
    let Some((mutex, contexts)) = file(support) else { return STATUS_INVALID_PARAMETER; };
    locked(mutex, || {
        filter_context::insert(ContextHead::contexts(&raw mut (*contexts).head), context);
    });
    STATUS_SUCCESS
}

unsafe extern "win64" fn lookup_file(
    support: *mut u64,
    owner: u64,
    instance: u64,
) -> *mut FilterContext {
    let Some((mutex, contexts)) = file(support) else { return core::ptr::null_mut(); };
    pointer(locked(mutex, || {
        filter_context::lookup(ContextHead::contexts(&raw mut (*contexts).head), owner, instance)
    }))
}

unsafe extern "win64" fn remove_file(
    support: *mut u64,
    owner: u64,
    instance: u64,
) -> *mut FilterContext {
    let Some((mutex, contexts)) = file(support) else { return core::ptr::null_mut(); };
    pointer(locked(mutex, || {
        filter_context::remove(ContextHead::contexts(&raw mut (*contexts).head), owner, instance)
    }))
}

/// The file system ends the file, so no other call uses its contexts any more.
unsafe extern "win64" fn teardown_file(support: *mut u64) {
    let Some((mutex, contexts)) = file(support) else { return; };
    let head = &raw mut (*contexts).head;
    free_all(|| locked(mutex, || filter_context::remove(ContextHead::contexts(head), 0, 0)));
    if let Some(slot) = slot(support) {
        slot.store(0, Ordering::Release);
    }
    s_ex_free_pool(contexts as u64);
}

/// Run `work` on the context list of an open file. The list exists while it has members, so
/// nothing has to be freed when the file object goes.
unsafe fn with_open_file<T>(file: u64, work: impl FnOnce(&mut u64) -> T) -> T {
    let slot = AtomicU64::from_ptr((file + FILE_OBJECT_EXTENSION) as *mut u64);
    nt_fsrtl::with_locked_slot(slot, crate::yield_now, work)
}

/// The filter owns the context and removes it itself: there is no free callback.
unsafe extern "win64" fn insert_open(file: u64, context: *mut FilterContext) -> i32 {
    if file == 0 || context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // The pool may wait, so the new head is made before the list is locked.
    let made = pool_alloc(core::mem::size_of::<ContextHead>() as u64);
    if made == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    ContextHead::initialize(made as *mut ContextHead);
    let used = with_open_file(file, |head| {
        let used = *head == 0;
        if used {
            *head = made;
        }
        filter_context::insert(ContextHead::contexts(*head as *mut ContextHead), context);
        used
    });
    if !used {
        s_ex_free_pool(made);
    }
    STATUS_SUCCESS
}

unsafe extern "win64" fn lookup_open(
    file: u64,
    owner: u64,
    instance: u64,
) -> *mut FilterContext {
    if file == 0 {
        return core::ptr::null_mut();
    }
    pointer(with_open_file(file, |head| {
        let head = core::ptr::NonNull::new(*head as *mut ContextHead)?;
        filter_context::lookup(ContextHead::contexts(head.as_ptr()), owner, instance)
    }))
}

unsafe extern "win64" fn remove_open(
    file: u64,
    owner: u64,
    instance: u64,
) -> *mut FilterContext {
    if file == 0 {
        return core::ptr::null_mut();
    }
    let mut emptied = 0;
    let found = with_open_file(file, |slot| {
        let head = core::ptr::NonNull::new(*slot as *mut ContextHead)?.as_ptr();
        let found = filter_context::remove(ContextHead::contexts(head), owner, instance);
        if ContextHead::is_empty(head) {
            emptied = core::mem::replace(slot, 0);
        }
        found
    });
    if emptied != 0 {
        s_ex_free_pool(emptied);
    }
    pointer(found)
}
