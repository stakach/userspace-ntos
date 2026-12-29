//! Callback objects: named lists of driver routines that are called when something happens.
//!
//! A driver opens an object by its name and registers routines with it. A notification is owed to
//! every routine that was registered when it was made. Each owner takes what it is owed one by one
//! and calls the routine itself.

use alloc::string::String;
use alloc::vec::Vec;

/// The objects that the kernel makes. They never go away.
pub const POWER_STATE: &str = "\\Callback\\PowerState";
pub const SET_SYSTEM_TIME: &str = "\\Callback\\SetSystemTime";
pub const PROCESSOR_ADD: &str = "\\Callback\\ProcessorAdd";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CallbackError {
    NotFound,
    /// The object takes one routine, and has it.
    AlreadyRegistered,
    /// The routine is running, so it cannot be withdrawn yet.
    Running,
    Exhausted,
}

/// A call that an owner has to make.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CallbackCall {
    /// Names the registration. The owner gives it back when the routine has returned.
    pub registration: u64,
    pub routine: u64,
    pub context: u64,
    pub arguments: [u64; 2],
}

struct Object {
    id: u64,
    /// None for one without a name.
    name: Option<String>,
    permanent: bool,
    multiple: bool,
    opens: usize,
}

struct Registration<O> {
    id: u64,
    object: u64,
    owner: O,
    routine: u64,
    context: u64,
    /// Oldest first.
    owed: Vec<[u64; 2]>,
    running: bool,
}

pub struct CallbackObjects<O> {
    objects: Vec<Object>,
    registrations: Vec<Registration<O>>,
    next: u64,
}

impl<O> Default for CallbackObjects<O> {
    fn default() -> Self {
        Self::new()
    }
}

impl<O> CallbackObjects<O> {
    pub const fn new() -> Self {
        Self {
            objects: Vec::new(),
            registrations: Vec::new(),
            next: 1,
        }
    }

    fn number(&mut self) -> Result<u64, CallbackError> {
        let number = self.next;
        self.next = number.checked_add(1).ok_or(CallbackError::Exhausted)?;
        Ok(number)
    }

    fn insert(
        &mut self,
        name: Option<&str>,
        permanent: bool,
        multiple: bool,
    ) -> Result<u64, CallbackError> {
        self.objects
            .try_reserve(1)
            .map_err(|_| CallbackError::Exhausted)?;
        let name = match name {
            Some(name) => {
                let mut owned = String::new();
                owned
                    .try_reserve_exact(name.len())
                    .map_err(|_| CallbackError::Exhausted)?;
                owned.push_str(name);
                Some(owned)
            }
            None => None,
        };
        let id = self.number()?;
        self.objects.push(Object {
            id,
            name,
            permanent,
            multiple,
            opens: usize::from(!permanent),
        });
        Ok(id)
    }

    /// Make the objects that the kernel owns, once.
    pub fn make_permanent(&mut self) -> Result<(), CallbackError> {
        for name in [SET_SYSTEM_TIME, POWER_STATE, PROCESSOR_ADD] {
            if self.find(name).is_none() {
                self.insert(Some(name), true, true)?;
            }
        }
        Ok(())
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.objects.iter().position(|object| {
            object
                .name
                .as_deref()
                .is_some_and(|other| other.eq_ignore_ascii_case(name))
        })
    }

    fn position(&self, object: u64) -> Option<usize> {
        self.objects.iter().position(|row| row.id == object)
    }

    /// Open an object, or make it when `create` says so. One without a name is always new.
    /// `multiple` counts only for a new one.
    pub fn open(
        &mut self,
        name: Option<&str>,
        create: bool,
        multiple: bool,
    ) -> Result<u64, CallbackError> {
        if let Some(index) = name.and_then(|name| self.find(name)) {
            let object = &mut self.objects[index];
            object.opens = object
                .opens
                .checked_add(1)
                .ok_or(CallbackError::Exhausted)?;
            return Ok(object.id);
        }
        if !create {
            return Err(CallbackError::NotFound);
        }
        self.insert(name, false, multiple)
    }

    /// Give one open back.
    pub fn close(&mut self, object: u64) -> Result<(), CallbackError> {
        let index = self.position(object).ok_or(CallbackError::NotFound)?;
        let opens = &mut self.objects[index].opens;
        *opens = opens.checked_sub(1).ok_or(CallbackError::NotFound)?;
        self.drop_unused(object);
        Ok(())
    }

    /// A registration keeps its object, as an open does.
    fn drop_unused(&mut self, object: u64) {
        let used = self.registrations.iter().any(|row| row.object == object);
        self.objects
            .retain(|row| row.id != object || row.permanent || row.opens != 0 || used);
    }

    pub fn register(
        &mut self,
        object: u64,
        owner: O,
        routine: u64,
        context: u64,
    ) -> Result<u64, CallbackError> {
        let index = self.position(object).ok_or(CallbackError::NotFound)?;
        if !self.objects[index].multiple
            && self.registrations.iter().any(|row| row.object == object)
        {
            return Err(CallbackError::AlreadyRegistered);
        }
        self.registrations
            .try_reserve(1)
            .map_err(|_| CallbackError::Exhausted)?;
        let id = self.number()?;
        self.registrations.push(Registration {
            id,
            object,
            owner,
            routine,
            context,
            owed: Vec::new(),
            running: false,
        });
        Ok(id)
    }

    /// Every routine of the named object is owed a call. Returns how many there are.
    pub fn notify(&mut self, name: &str, arguments: [u64; 2]) -> Result<usize, CallbackError> {
        let index = self.find(name).ok_or(CallbackError::NotFound)?;
        let object = self.objects[index].id;
        let mut told = 0;
        for row in self
            .registrations
            .iter_mut()
            .filter(|row| row.object == object)
        {
            row.owed
                .try_reserve(1)
                .map_err(|_| CallbackError::Exhausted)?;
            row.owed.push(arguments);
            told += 1;
        }
        Ok(told)
    }
}

impl<O: Copy + PartialEq> CallbackObjects<O> {
    fn registration(&self, owner: O, id: u64) -> Option<usize> {
        self.registrations
            .iter()
            .position(|row| row.id == id && row.owner == owner)
    }

    /// The routine is not called again, and what it is still owed is forgotten.
    pub fn unregister(&mut self, owner: O, registration: u64) -> Result<(), CallbackError> {
        let index = self
            .registration(owner, registration)
            .ok_or(CallbackError::NotFound)?;
        if self.registrations[index].running {
            return Err(CallbackError::Running);
        }
        let object = self.registrations.remove(index).object;
        self.drop_unused(object);
        Ok(())
    }

    /// The next call that `owner` has to make. None as well while it makes one.
    pub fn begin(&mut self, owner: O) -> Option<CallbackCall> {
        if self
            .registrations
            .iter()
            .any(|row| row.owner == owner && row.running)
        {
            return None;
        }
        let row = self
            .registrations
            .iter_mut()
            .find(|row| row.owner == owner && !row.owed.is_empty())?;
        row.running = true;
        Some(CallbackCall {
            registration: row.id,
            routine: row.routine,
            context: row.context,
            arguments: row.owed.remove(0),
        })
    }

    /// The routine of `registration` has returned.
    pub fn finish(&mut self, owner: O, registration: u64) -> Result<(), CallbackError> {
        let index = self
            .registration(owner, registration)
            .filter(|index| self.registrations[*index].running)
            .ok_or(CallbackError::NotFound)?;
        self.registrations[index].running = false;
        Ok(())
    }

    /// The owners that have to make a call now, each with the registration it is for.
    pub fn owing(&self) -> impl Iterator<Item = (O, u64)> + '_ {
        self.registrations
            .iter()
            .filter(|row| !row.owed.is_empty() && !self.is_running(row.owner))
            .map(|row| (row.owner, row.id))
    }

    fn is_running(&self, owner: O) -> bool {
        self.registrations
            .iter()
            .any(|row| row.owner == owner && row.running)
    }

    /// Whether no routine has yet to be called, and none is running.
    pub fn is_quiet(&self) -> bool {
        self.registrations
            .iter()
            .all(|row| row.owed.is_empty() && !row.running)
    }

    /// The owner is gone, or can no longer be told anything.
    pub fn retire(&mut self, owner: O) {
        let mut objects = Vec::new();
        self.registrations.retain(|row| {
            let stays = row.owner != owner;
            if !stays {
                objects.push(row.object);
            }
            stays
        });
        for object in objects {
            self.drop_unused(object);
        }
    }
}

#[cfg(test)]
#[path = "callback_object_tests.rs"]
mod tests;
