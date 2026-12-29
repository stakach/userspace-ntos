use super::*;

fn objects() -> CallbackObjects<u32> {
    let mut objects = CallbackObjects::new();
    objects.make_permanent().unwrap();
    objects
}

#[test]
fn a_kernel_object_is_opened_under_any_case_and_stays() {
    let mut objects = objects();
    let power = objects.open(Some(POWER_STATE), false, true).unwrap();
    assert_eq!(objects.open(Some("\\CALLBACK\\powerstate"), true, false), Ok(power));
    objects.close(power).unwrap();
    objects.close(power).unwrap();
    assert_eq!(objects.close(power), Err(CallbackError::NotFound), "it was given back already");
    assert_eq!(objects.open(Some(POWER_STATE), false, true), Ok(power));
}

#[test]
fn making_the_kernel_objects_again_changes_nothing() {
    let mut objects = objects();
    let power = objects.open(Some(POWER_STATE), false, true).unwrap();
    objects.make_permanent().unwrap();
    assert_eq!(objects.open(Some(POWER_STATE), false, true), Ok(power));
}

#[test]
fn an_unknown_name_is_made_only_when_asked() {
    let mut objects = objects();
    let name = Some("\\Callback\\Mine");
    assert_eq!(objects.open(name, false, true), Err(CallbackError::NotFound));
    let mine = objects.open(name, true, true).unwrap();
    assert_eq!(objects.open(name, false, true), Ok(mine));
    // Two without a name are two objects.
    assert_ne!(objects.open(None, true, true), objects.open(None, true, true));
    assert_eq!(objects.open(None, false, true), Err(CallbackError::NotFound));
}

#[test]
fn a_driver_s_object_lives_until_its_last_open_and_registration() {
    let mut objects = objects();
    let name = Some("\\Callback\\Mine");
    let mine = objects.open(name, true, true).unwrap();
    let registration = objects.register(mine, 1, 0x10, 0).unwrap();
    objects.close(mine).unwrap();
    assert_eq!(objects.open(name, false, true), Ok(mine));
    objects.close(mine).unwrap();
    objects.unregister(1, registration).unwrap();
    assert_eq!(objects.open(name, false, true), Err(CallbackError::NotFound));
}

#[test]
fn an_object_for_one_routine_refuses_a_second() {
    let mut objects = objects();
    let single = objects.open(None, true, false).unwrap();
    let first = objects.register(single, 1, 0x10, 0).unwrap();
    assert_eq!(objects.register(single, 2, 0x20, 0), Err(CallbackError::AlreadyRegistered));
    objects.unregister(1, first).unwrap();
    assert!(objects.register(single, 2, 0x20, 0).is_ok());
}

#[test]
fn every_routine_gets_every_notification_once_and_in_order() {
    let mut objects = objects();
    let power = objects.open(Some(POWER_STATE), false, true).unwrap();
    let first = objects.register(power, 1, 0x10, 7).unwrap();
    let second = objects.register(power, 2, 0x20, 8).unwrap();
    assert_eq!(objects.notify(POWER_STATE, [3, 0]), Ok(2));
    assert_eq!(objects.notify(POWER_STATE, [3, 1]), Ok(2));
    assert_eq!(objects.owing().collect::<Vec<_>>(), [(1, first), (2, second)]);
    for second_argument in [0, 1] {
        assert_eq!(objects.begin(1), Some(CallbackCall {
            registration: first, routine: 0x10, context: 7, arguments: [3, second_argument],
        }));
        assert_eq!(objects.begin(1), None, "one call at a time");
        assert!(objects.owing().all(|(owner, _)| owner == 2));
        objects.finish(1, first).unwrap();
        assert_eq!(objects.finish(1, first), Err(CallbackError::NotFound));
    }
    assert_eq!(objects.begin(1), None);
    assert!(!objects.is_quiet(), "the other owner has not been told");
    objects.retire(2);
    assert!(objects.is_quiet());
}

#[test]
fn a_running_routine_cannot_be_withdrawn_and_another_owner_cannot_do_it() {
    let mut objects = objects();
    let power = objects.open(Some(POWER_STATE), false, true).unwrap();
    let registration = objects.register(power, 1, 0x10, 0).unwrap();
    assert_eq!(objects.unregister(2, registration), Err(CallbackError::NotFound));
    objects.notify(POWER_STATE, [3, 0]).unwrap();
    objects.notify(POWER_STATE, [3, 1]).unwrap();
    objects.begin(1).unwrap();
    assert_eq!(objects.unregister(1, registration), Err(CallbackError::Running));
    objects.finish(1, registration).unwrap();
    // What it is still owed goes with it.
    objects.unregister(1, registration).unwrap();
    assert!(objects.is_quiet());
    assert_eq!(objects.notify(POWER_STATE, [3, 0]), Ok(0));
}
