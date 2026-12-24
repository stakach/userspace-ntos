//! `RTL_BARRIER`: a reusable rendezvous over process-local address waits (Wine
//! `dlls/ntdll/sync.c`).

#[cfg(test)]
#[path = "barrier_tests.rs"]
mod tests;
