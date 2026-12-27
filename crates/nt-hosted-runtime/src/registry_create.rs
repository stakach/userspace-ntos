//! A driver's key creation that lost its turn to another writer.
//!
//! Root decides that a key is absent, then asks the configuration manager to create it on the
//! generation it read. When another writer commits first, the request is repeated on the new
//! generation. That writer may have created the same key, and then NT opens it: the driver asks
//! again, and root finds the key.

/// `STATUS_RETRY`: root changed nothing, and the key exists now.
pub const REGISTRY_CREATE_AGAIN: i32 = 0xC000_022D_u32 as i32;

const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;

/// What a finished creation answers. Only one that was `rebased` onto another writer's commit
/// can meet a key that writer created; each such answer needs a new commit, so asking again
/// makes progress.
pub fn registry_create_status(status: i32, rebased: bool) -> i32 {
    if rebased && status == STATUS_OBJECT_NAME_COLLISION { REGISTRY_CREATE_AGAIN } else { status }
}

/// Repeat a driver's whole `request` while root answers that the key exists now.
pub fn request_registry_create(
    mut request: impl FnMut() -> (i32, u64, u64),
    mut wait: impl FnMut(),
) -> (i32, u64, u64) {
    loop {
        let reply = request();
        if reply.0 != REGISTRY_CREATE_AGAIN {
            return reply;
        }
        wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_collision_met_after_another_commit_is_asked_again() {
        assert_eq!(registry_create_status(STATUS_OBJECT_NAME_COLLISION, true), REGISTRY_CREATE_AGAIN);
        assert_eq!(registry_create_status(STATUS_OBJECT_NAME_COLLISION, false), STATUS_OBJECT_NAME_COLLISION);
        for status in [0, 0xC000_0022_u32 as i32, 0xC000_0120_u32 as i32] {
            assert_eq!(registry_create_status(status, true), status);
        }
    }

    #[test]
    fn the_driver_receives_the_key_the_other_writer_created() {
        let mut replies = [(REGISTRY_CREATE_AGAIN, 0, 0), (0, 0x44, 2)].into_iter();
        let mut waits = 0;
        assert_eq!(request_registry_create(|| replies.next().unwrap(), || waits += 1), (0, 0x44, 2));
        assert_eq!(waits, 1);
        assert_eq!(request_registry_create(|| (0xC000_0022_u32 as i32, 0, 0), || panic!("no wait")).0,
            0xC000_0022_u32 as i32);
    }
}
