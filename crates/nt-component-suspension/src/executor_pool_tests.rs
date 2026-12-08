// The driver-turn pool's reserve rule (#382 owner review): a pool filled by top-level turns
// that each need one nested child still makes progress, because a top-level turn never takes
// the last free executor. Only the root routes an arrival to a parked executor.

use super::*;
use crate::{
    executor_table::{ExecutorWait, ExecutorYield},
    peer_registry::{PeerIdentity, PeerRegistry, PeerRoute},
    LaneDispatchIdentity, LaneHandle,
};
use alloc::{vec, vec::Vec};

const POOL: usize = 4;

fn routes(count: usize) -> Vec<PeerRoute> {
    let mut peers = PeerRegistry::new(0x40, 64);
    (1..=count as u64)
        .map(|id| {
            let mut staged = peers
                .stage(PeerIdentity {
                    domain: 1,
                    domain_generation: 1,
                    executor: id,
                    lane: LaneHandle {
                        index: id as u32,
                        generation: 1,
                    },
                })
                .unwrap();
            peers.publish(&mut staged).unwrap()
        })
        .collect()
}

fn wait(route: PeerRoute) -> ExecutorWait {
    ExecutorWait::new(
        route,
        LaneDispatchIdentity {
            lane: route.identity().lane,
            epoch: 1,
        },
    )
    .unwrap()
}

/// A root with `POOL` idle executors, all members of one pool.
fn pool() -> (ExecutorTable, RunToken, ExecutorPool) {
    let (mut table, token) = ExecutorTable::try_new(POOL).unwrap();
    let mut pool = ExecutorPool::new();
    for _ in 0..POOL {
        // The host model stands in for an executor bootstrapped on its private endpoint.
        let executor = unsafe { table.register(&token) }.unwrap();
        pool.try_add(&table, executor).unwrap();
    }
    (table, token, pool)
}

#[derive(Clone, Copy, PartialEq)]
enum Parent {
    Pending,
    /// Parked on its route until its nested child completes.
    Parked,
    Done,
}

/// Root's adversarial order: admit every top-level turn it can before any nested child.
#[test]
fn top_level_turns_that_each_need_a_child_cannot_exhaust_the_pool() {
    let (mut table, token, mut pool) = pool();
    let routes = routes(6);
    let mut parents = vec![Parent::Pending; routes.len()];
    let mut token = Some(token);
    for _pass in 0..routes.len() * 4 {
        for (index, parent) in parents.iter_mut().enumerate() {
            if *parent != Parent::Pending {
                continue;
            }
            match pool.admit(&mut table, token.take().unwrap(), TurnNesting::TopLevel) {
                Ok(run) => {
                    let yielded = ExecutorYield::Parked(wait(routes[index]));
                    token = Some(table.accept_yield(run, yielded).unwrap());
                    *parent = Parent::Parked;
                }
                Err((error, returned)) => {
                    assert_eq!(error, ExecutorError::NoIdleExecutor);
                    token = Some(returned);
                }
            }
        }
        for (index, parent) in parents.iter_mut().enumerate() {
            if *parent != Parent::Parked {
                continue;
            }
            let child = TurnNesting::Nested { depth: 1 };
            match pool.admit(&mut table, token.take().unwrap(), child) {
                Ok(run) => {
                    // The child completes, and its result arrives on the parent's route.
                    let returned = table.accept_yield(run, ExecutorYield::Idle).unwrap();
                    let resume = ExecutorResume::Routed(wait(routes[index]));
                    let run = table.resume(returned, resume).unwrap();
                    token = Some(table.accept_yield(run, ExecutorYield::Idle).unwrap());
                    *parent = Parent::Done;
                }
                Err((_, returned)) => token = Some(returned),
            }
        }
    }
    assert!(
        parents.iter().all(|parent| *parent == Parent::Done),
        "every top-level turn finished: a pool of {POOL} keeps one executor for nested children"
    );
    assert_eq!(
        pool.receipt(&table),
        PoolReceipt {
            parked: 0,
            high: POOL,
            nested_depth: 1
        },
        "the receipt shows the pool filled and the nesting it admitted"
    );
}

#[test]
fn a_nested_child_may_take_the_last_executor_and_a_top_level_turn_may_not() {
    let (mut table, token, mut pool) = pool();
    let routes = routes(POOL);
    let mut token = token;
    for route in &routes[..POOL - 1] {
        let run = pool
            .admit(&mut table, token, TurnNesting::TopLevel)
            .unwrap();
        token = table
            .accept_yield(run, ExecutorYield::Parked(wait(*route)))
            .unwrap();
    }
    assert_eq!(pool.free(&table), TOP_LEVEL_FREE_RESERVE - 1);
    let (error, token) = pool
        .admit(&mut table, token, TurnNesting::TopLevel)
        .unwrap_err();
    assert_eq!(
        error,
        ExecutorError::NoIdleExecutor,
        "the last executor is held back"
    );
    assert_eq!(pool.free(&table), 1, "a refusal changes nothing");
    let run = pool
        .admit(&mut table, token, TurnNesting::Nested { depth: 2 })
        .unwrap();
    let token = table
        .accept_yield(run, ExecutorYield::Parked(wait(routes[POOL - 1])))
        .unwrap();
    let (error, _token) = pool
        .admit(&mut table, token, TurnNesting::Nested { depth: 3 })
        .unwrap_err();
    assert_eq!(
        error,
        ExecutorError::NoIdleExecutor,
        "nothing is borrowed from a parked turn"
    );
    assert_eq!(
        pool.receipt(&table),
        PoolReceipt {
            parked: POOL,
            high: POOL,
            nested_depth: 2
        }
    );
}

#[test]
fn only_an_idle_registered_executor_joins_once() {
    let (mut table, token) = ExecutorTable::try_new(2).unwrap();
    let executor: ExecutorHandle = unsafe { table.register(&token) }.unwrap();
    let mut pool = ExecutorPool::new();
    pool.try_add(&table, executor).unwrap();
    assert_eq!(
        pool.try_add(&table, executor),
        Err(PoolMemberError::Duplicate)
    );
    let busy = table.register_unready(&token).unwrap();
    assert_eq!(table.state(busy), Ok(ExecutorState::Unready));
    assert_eq!(pool.try_add(&table, busy), Err(PoolMemberError::NotIdle));
}

#[test]
fn stack_high_water_counts_from_the_lowest_overwritten_word() {
    let mut stack = [STACK_PAINT; 8];
    assert_eq!(stack_high_water(&stack), 0);
    stack[7] = 0;
    stack[5] = 1;
    assert_eq!(
        stack_high_water(&stack),
        3 * 8,
        "an unchanged word between frames still counts"
    );
    stack[0] = 2;
    assert_eq!(stack_high_water(&stack), 8 * 8);
}

#[test]
fn a_slot_reports_its_first_high_water_and_every_rise_after_it() {
    let mut report = StackHighWaterReport::new();
    assert_eq!(report.observe(0), Some(0), "the first observation always reports");
    assert_eq!(report.observe(0), None);
    assert_eq!(report.observe(4096), Some(4096), "a deeper turn re-reports");
    assert_eq!(report.observe(4096), None, "an unchanged high-water stays quiet");
    assert_eq!(report.observe(2048), None, "a high-water never falls");
    assert_eq!(report.observe(4104), Some(4104));
}
