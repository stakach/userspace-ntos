//! Security-subject ownership for an admitted native caller.

use nt_process::{native_handle::NativeHandleCaller, ProcessManager};
use nt_security::{
    CapturedSubjectContext, CapturedSubjectTokens, ProcessorMode, SubjectClientIdentity, TokenId,
    TokenStore,
};
use nt_types::AccessMode;

/// Owns the caller's token references across native service IPC and publication.
/// A captured subject is not permission to publish: publication must independently revalidate
/// the retained caller and target. Explicit release uses the original canonical TokenStore.
#[must_use = "native caller subjects must explicitly release their captured token references"]
#[derive(Debug)]
pub struct NativeCallerSubject {
    caller: NativeHandleCaller,
    subject: CapturedSubjectContext,
}

impl NativeCallerSubject {
    /// Native adapters authenticate the runtime before constructing `caller`. These must be the
    /// executive's paired original PM and TokenStore, never reconstructed stores with matching IDs.
    pub fn capture(
        pm: &ProcessManager,
        tokens: &mut TokenStore,
        caller: NativeHandleCaller,
    ) -> Result<Self, u32> {
        Self::capture_with(pm, tokens, caller, true)
    }

    /// The caller's subject with its impersonation disabled (`PsDisableImpersonation`), as
    /// `NtOpenThreadTokenEx` with `OpenAsSelf` captures it: the primary token alone.
    pub fn capture_as_self(
        pm: &ProcessManager,
        tokens: &mut TokenStore,
        caller: NativeHandleCaller,
    ) -> Result<Self, u32> {
        Self::capture_with(pm, tokens, caller, false)
    }

    fn capture_with(
        pm: &ProcessManager,
        tokens: &mut TokenStore,
        caller: NativeHandleCaller,
        impersonating: bool,
    ) -> Result<Self, u32> {
        pm.validate_native_handle_caller(caller)?;
        // Security follows the original actor, not a handle-table attachment. PM currently admits
        // only unattached callers; keeping the distinction here avoids changing subject policy
        // when effective-process attachment is introduced.
        let actor = caller.original_thread();
        let primary = pm
            .process_primary_token(actor.process_id())
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let client = impersonating
            .then(|| pm.thread_impersonation(actor.thread_id()))
            .flatten()
            .map(|context| SubjectClientIdentity {
                token: context.token,
                level: context.level,
            });
        let subject = CapturedSubjectContext::capture(
            tokens,
            primary,
            client,
            u64::from(actor.process_id()),
        )?;
        Ok(Self { caller, subject })
    }

    pub const fn caller(&self) -> NativeHandleCaller {
        self.caller
    }

    pub const fn mode(&self) -> ProcessorMode {
        match self.caller.mode() {
            AccessMode::UserMode => ProcessorMode::UserMode,
            AccessMode::KernelMode => ProcessorMode::KernelMode,
        }
    }

    /// Resolves the captured identities even after process/thread token reassignment. This does
    /// not re-read live tokens or silently switch security principals after an IPC boundary.
    pub fn resolve<'a>(&'a self, tokens: &'a TokenStore) -> Result<CapturedSubjectTokens<'a>, u32> {
        self.subject.resolve(tokens)
    }

    /// Canonical IDs are for checking provider-local token projections, never a substitute for
    /// the retained references used by `resolve`.
    pub fn token_ids(
        &self,
        tokens: &TokenStore,
    ) -> Result<(TokenId, Option<SubjectClientIdentity>), u32> {
        self.subject.token_ids(tokens)
    }

    pub fn release(&mut self, tokens: &mut TokenStore) -> Result<(), u32> {
        self.subject.release(tokens)
    }
}

/// Admit the captured create attributes before an anonymous allocation or an `OBJ_OPENIF`
/// lookup. The native adapter supplies its authenticated caller; the caller's retained effective
/// subject and PreviousMode decide `SeCreatePermanentPrivilege`. This does not authorize an open.
pub fn admit_permanent_object_creation(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    attributes: u32,
) -> Result<(), u32> {
    const OBJ_PERMANENT: u32 = 0x0000_0010;
    if attributes & OBJ_PERMANENT == 0 {
        return Ok(());
    }
    let mut subject = NativeCallerSubject::capture(pm, tokens, caller)?;
    let admission = (|| {
        let effective = subject.resolve(tokens)?;
        nt_security::authorize_permanent_object_creation(true, &effective, subject.mode())
            .map(|_| ())
    })();
    subject.release(tokens)?;
    admission
}
