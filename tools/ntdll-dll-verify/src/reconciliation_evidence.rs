//! Evidence behind each Wine reconciliation state, checked against the repository source.
//!
//! A catalog state is a claim about the DLL; this module refuses a claim the source does not
//! support:
//!
//! - `implemented` names `#[test]` functions (`test:<path>::<fn>`) in a host workspace member,
//!   so never in the DLL crate or a bare-metal component, whose tests do not run. A kernel
//!   `Nt*` row also names what serves it: its executive service (`service:<Name>`), whose
//!   `NativeService::<Name>` arm must exist and not be the not-implemented arm, or the
//!   user-mode body replacing its trap (`trap-override:<fn>`, a special `define_stub_arity!`
//!   arm in the trap stubs), or the native ingress route that serves it before the service
//!   table (`native-route:<Variant>`, a `NativeAlpcService` the ABI routes by number).
//! - `exported-unsupported` names its mechanism and reason (`<mechanism>:<reason>`):
//!   `stub-macro` (a macro whose generated body only reports an unsupported result),
//!   `stub-body` (the `#[export_name]` body only returns or raises an unsupported status),
//!   `no-executive-service` (an `Nt*` trap stub whose service the executive does not define),
//!   `executive-not-implemented` (the executive's arm returns `STATUS_NOT_IMPLEMENTED`),
//!   `unsupported-service` (the dispatcher's reserved-but-unimplemented service list, which
//!   answers `STATUS_NOT_SUPPORTED`),
//!   or `alias-of-unsupported` (a `Zw*` alias of such an `Nt*` row).
//! - `exported-untested` names the file that defines the export (`source:<path>`): real
//!   behaviour without a qualifying host test.
//! - `alias`, `planned` and `blocked-abi` carry no evidence (`-`); an alias's target and RVA
//!   are checked against the catalog and the built PE.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const DLL_SOURCE: &str = "crates/nt-ntdll-dll/src";
const TRAP_STUBS: &str = "crates/nt-ntdll/src/trap_stubs.rs";
const NATIVE_SERVICES: &str = "crates/nt-syscall/src/lib.rs";
const SYSCALL_ABI: &str = "crates/nt-syscall-abi/src/lib.rs";
const EXECUTIVE_HANDLER: &str = "components/ntos-executive/src/exec_handler.rs";
const WORKSPACE_MANIFEST: &str = "Cargo.toml";

/// What a stub body reduces to once [`normalise_body`] strips argument discards, `unsafe`
/// blocks, null-guarded output clears and a leading null-output parameter check: an
/// unsupported status (returned or raised), a null or EOF failure result, or nothing at all
/// (a void no-op such as disabled SQM telemetry).
const STUB_RESULTS: &[&str] = &[
    "STATUS_NOT_IMPLEMENTED",
    "STATUS_NOT_SUPPORTED",
    "crate::exports::rtl_raise_status(STATUS_NOT_IMPLEMENTED);loop{core::hint::spin_loop();}",
    "crate::exports::rtl_raise_status(STATUS_NOT_SUPPORTED);loop{core::hint::spin_loop();}",
    "core::ptr::null_mut()",
    "ptr::null_mut()",
    "-1",
    "",
];

/// Further results a stub-generating macro may reduce to: FALSE, or the thread-pool helper
/// that clears the caller's object output and fails the allocation.
const MACRO_STUB_RESULTS: &[&str] = &["0", "reject_object_allocation($out)"];

/// The executive's arm result for a service it registers but does not implement.
const EXECUTIVE_NOT_IMPLEMENTED: &str = "0xC000_0002";

/// Statements that only clear a caller's output slot.
const OUTPUT_CLEARS: &[&str] = &["=core::ptr::null_mut()", "=ptr::null_mut()", "=0", ",0)"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Claim {
    Implemented,
    ExportedUnsupported,
    ExportedUntested,
    Alias,
    Open,
}

/// The repository source the evidence refers to, read on demand.
pub struct SourceTree {
    root: PathBuf,
    files: BTreeMap<PathBuf, Option<String>>,
    dll_files: Option<Vec<(PathBuf, String)>>,
}

impl SourceTree {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            files: BTreeMap::new(),
            dll_files: None,
        }
    }

    /// The repository this verifier was built from.
    pub fn repository() -> Self {
        Self::new(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
    }

    fn file(&mut self, relative: &str) -> Option<&str> {
        let path = self.root.join(relative);
        self.files
            .entry(path.clone())
            .or_insert_with(|| std::fs::read_to_string(&path).ok())
            .as_deref()
    }

    fn dll_files(&mut self) -> &[(PathBuf, String)] {
        if self.dll_files.is_none() {
            let mut files = Vec::new();
            collect_rust_files(&self.root.join(DLL_SOURCE), &mut files);
            files.sort();
            let loaded = files
                .into_iter()
                .filter_map(|path| Some((path.clone(), std::fs::read_to_string(&path).ok()?)))
                .collect();
            self.dll_files = Some(loaded);
        }
        self.dll_files.as_deref().unwrap()
    }
}

fn collect_rust_files(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rust_files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

/// Check `evidence` for `name`'s `claim`. `alias_target_claim` is the catalog claim of a
/// `Zw*` row's `Nt*` target.
pub fn check(
    tree: &mut SourceTree,
    name: &str,
    claim: Claim,
    evidence: &str,
    alias_target_claim: Option<Claim>,
) -> Result<(), String> {
    let fail = |reason: String| Err(format!("reconciliation evidence for {name}: {reason}"));
    match claim {
        Claim::Alias | Claim::Open => {
            if evidence != "-" {
                return fail(format!("{claim:?} carries no evidence, found {evidence:?}"));
            }
            if claim == Claim::Alias
                && (!name.starts_with("Zw") || alias_target_claim != Some(Claim::Implemented))
            {
                return fail("an alias is a Zw row of an implemented Nt target".to_string());
            }
            Ok(())
        }
        Claim::Implemented => check_implemented(tree, name, evidence).or_else(fail),
        Claim::ExportedUnsupported => {
            check_unsupported(tree, name, evidence, alias_target_claim).or_else(fail)
        }
        Claim::ExportedUntested => {
            let Some(path) = evidence.strip_prefix("source:") else {
                return fail("exported-untested evidence must be source:<path>".to_string());
            };
            if !path.starts_with(DLL_SOURCE) {
                return fail(format!("{path} is not DLL source"));
            }
            let quoted = format!("\"{name}\"");
            let defines = tree.file(path).is_some_and(|text| {
                text.contains(&quoted) || text.contains(&format!("static {name}:"))
            });
            if !defines {
                return fail(format!("{path} does not define the export"));
            }
            Ok(())
        }
    }
}

fn check_implemented(tree: &mut SourceTree, name: &str, evidence: &str) -> Result<(), String> {
    let mut tests = 0;
    let mut service = None;
    let mut user_mode = None;
    let mut route = None;
    for item in evidence.split(';') {
        if let Some(reference) = item.strip_prefix("test:") {
            let (path, function) = reference
                .rsplit_once("::")
                .ok_or_else(|| format!("test reference {reference:?} is not <path>::<fn>"))?;
            let members = tree
                .file(WORKSPACE_MANIFEST)
                .map(workspace_members)
                .unwrap_or_default();
            if !members
                .iter()
                .any(|member| path.starts_with(&format!("{member}/")))
            {
                return Err(format!(
                    "{path} is not in a host workspace member, so never runs"
                ));
            }
            let text = tree
                .file(path)
                .ok_or_else(|| format!("test file {path} does not exist"))?;
            if !has_test(text, function) {
                return Err(format!("{path} has no #[test] fn {function}"));
            }
            tests += 1;
        } else if let Some(service_name) = item.strip_prefix("service:") {
            service = Some(service_name.to_string());
        } else if let Some(function) = item.strip_prefix("trap-override:") {
            user_mode = Some(function.to_string());
        } else if let Some(variant) = item.strip_prefix("native-route:") {
            route = Some(variant.to_string());
        } else {
            return Err(format!("unknown implemented evidence {item:?}"));
        }
    }
    if tests == 0 {
        return Err("implemented requires a named host test".to_string());
    }
    if stub_body(tree, name).is_ok() || stub_macro(tree, name).is_ok() {
        return Err("the export's body is an unsupported stub".to_string());
    }
    let kernel_service = name.starts_with("Nt") && !name.starts_with("Ntdll");
    if let Some(variant) = route {
        if service.is_some() || user_mode.is_some() || name != format!("NtAlpc{variant}") {
            return Err(format!("{name} is not served by native route {variant}"));
        }
        let routed = tree.file(SYSCALL_ABI).is_some_and(|text| {
            alpc_route_section(text).contains(&format!("Some(Self::{variant})"))
        });
        return if routed {
            Ok(())
        } else {
            Err(format!(
                "{SYSCALL_ABI} routes no NativeAlpcService::{variant}"
            ))
        };
    }
    if let Some(function) = user_mode {
        if !kernel_service || service.is_some() {
            return Err("only an Nt row without a service cites a trap override".to_string());
        }
        return match tree
            .file(TRAP_STUBS)
            .and_then(|text| trap_override(text, name))
        {
            Some(found) if found == function => Ok(()),
            _ => Err(format!(
                "{TRAP_STUBS} has no override {function} for {name}"
            )),
        };
    }
    match (kernel_service, service) {
        (true, Some(service)) if service == name => {
            match tree
                .file(EXECUTIVE_HANDLER)
                .and_then(|text| executive_arm(text, name))
            {
                Some(arm) if arm != EXECUTIVE_NOT_IMPLEMENTED => Ok(()),
                Some(_) => Err(format!("the executive arm for {name} is not implemented")),
                None => Err(format!(
                    "{EXECUTIVE_HANDLER} has no NativeService::{name} arm"
                )),
            }
        }
        (true, _) => Err(
            "an implemented Nt row must cite service:<its name> or its trap override".to_string(),
        ),
        (false, None) => Ok(()),
        (false, Some(_)) => Err("only Nt services cite an executive service".to_string()),
    }
}

/// Ok when a macro invocation in the DLL source generates `name` with a stub body.
fn stub_macro(tree: &mut SourceTree, name: &str) -> Result<(), String> {
    let quoted = format!("\"{name}\"");
    for (_, text) in tree.dll_files() {
        for (index, _) in text.match_indices(&quoted) {
            let Some(invocation) = enclosing_macro(&text[..index]) else {
                continue;
            };
            let definition = format!("macro_rules! {invocation} {{");
            let Some(start) = text.find(&definition) else {
                continue;
            };
            let result = function_body(&text[start..]).map(normalise_body);
            return match result {
                Some(result)
                    if STUB_RESULTS.contains(&result.as_str())
                        || MACRO_STUB_RESULTS.contains(&result.as_str()) =>
                {
                    Ok(())
                }
                _ => Err(format!("macro {invocation} does not generate a stub body")),
            };
        }
    }
    Err("no macro in the defining file generates the export".to_string())
}

/// Ok when the `#[export_name]` function for `name` reduces to a stub result.
fn stub_body(tree: &mut SourceTree, name: &str) -> Result<(), String> {
    let attribute = format!("#[export_name = \"{name}\"]");
    for (_, text) in tree.dll_files() {
        if let Some(index) = text.find(&attribute) {
            let body = function_body(&text[index..])
                .ok_or_else(|| "cannot find the export's body".to_string())?;
            let normalised = normalise_body(body);
            return if STUB_RESULTS.contains(&normalised.as_str()) {
                Ok(())
            } else {
                Err(format!("the body is not a stub path: {normalised:?}"))
            };
        }
    }
    Err("no #[export_name] defines the export".to_string())
}

/// The trap-stub function for `name` when a special `define_stub_arity!` arm replaces the
/// generic trap body with a user-mode implementation.
fn trap_override(text: &str, name: &str) -> Option<String> {
    let row = text.find(&format!(", \"{name}\","))?;
    let function = text[text[..row].rfind('(')? + 1..row].trim();
    text.contains(&format!("({function}, $name:literal"))
        .then(|| function.to_string())
}

/// The quoted member paths of the root workspace manifest.
fn workspace_members(manifest: &str) -> Vec<String> {
    let Some(start) = manifest.find("members = [") else {
        return Vec::new();
    };
    let list = &manifest[start..];
    let list = &list[..list.find(']').unwrap_or(list.len())];
    list.lines()
        .filter_map(|line| line.trim().strip_prefix('"')?.split('"').next())
        .map(str::to_string)
        .collect()
}

/// The normalised result expression of the executive handler arm (possibly an or-pattern)
/// that dispatches `NativeService::<name>`.
fn executive_arm(text: &str, name: &str) -> Option<String> {
    let pattern = format!("NativeService::{name}");
    text.match_indices(&pattern).find_map(|(index, _)| {
        let rest = &text[index + pattern.len()..];
        let next = rest.chars().next()?;
        if next.is_alphanumeric() || next == '_' {
            return None;
        }
        let rest = rest.trim_start();
        if !(rest.starts_with("=>") || rest.starts_with('|')) {
            return None;
        }
        let arrow = rest.find("=>")?;
        let between = &rest[..arrow];
        if !between.split('|').all(|alternative| {
            alternative.trim().is_empty() || alternative.trim().starts_with("NativeService::")
        }) {
            return None;
        }
        let result = rest[arrow + 2..].trim_start();
        let end = result.find([',', '\n']).unwrap_or(result.len());
        Some(result[..end].trim().to_string())
    })
}

/// Whether `function` is declared as a `#[test]` in `text`.
fn has_test(text: &str, function: &str) -> bool {
    let declaration = format!("fn {function}(");
    text.match_indices(&declaration).any(|(index, _)| {
        // Walk back over the attribute and doc lines directly above the declaration.
        text[..index]
            .trim_end()
            .lines()
            .rev()
            .map(str::trim)
            .take_while(|line| line.starts_with("#[") || line.starts_with("///"))
            .any(|line| line == "#[test]")
    })
}

fn check_unsupported(
    tree: &mut SourceTree,
    name: &str,
    evidence: &str,
    alias_target_claim: Option<Claim>,
) -> Result<(), String> {
    let (mechanism, reason) = evidence
        .split_once(':')
        .ok_or_else(|| "exported-unsupported evidence must be <mechanism>:<reason>".to_string())?;
    if reason.trim().is_empty() {
        return Err("exported-unsupported requires a reason".to_string());
    }
    match mechanism {
        "stub-macro" => stub_macro(tree, name),
        "stub-body" => stub_body(tree, name),
        "no-executive-service" => {
            let stub = tree
                .file(TRAP_STUBS)
                .is_some_and(|text| text.contains(&format!("\"{name}\"")));
            if !stub {
                return Err("the export is not a native trap stub".to_string());
            }
            if tree
                .file(TRAP_STUBS)
                .and_then(|text| trap_override(text, name))
                .is_some()
            {
                return Err("a user-mode override replaces this trap stub".to_string());
            }
            let defined = tree.file(NATIVE_SERVICES).is_some_and(|text| {
                text.match_indices(name).any(|(index, _)| {
                    let next = text[index + name.len()..].chars().next();
                    let previous = text[..index].chars().next_back();
                    !next.is_some_and(|c| c.is_alphanumeric() || c == '_')
                        && !previous.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '"')
                })
            });
            if defined {
                Err("the executive defines this NativeService".to_string())
            } else {
                Ok(())
            }
        }
        "executive-not-implemented" => {
            match tree
                .file(EXECUTIVE_HANDLER)
                .and_then(|text| executive_arm(text, name))
            {
                Some(arm) if arm == EXECUTIVE_NOT_IMPLEMENTED => Ok(()),
                Some(arm) => Err(format!(
                    "the executive arm returns {arm}, not STATUS_NOT_IMPLEMENTED"
                )),
                None => Err("the executive has no arm for this service".to_string()),
            }
        }
        "unsupported-service" => {
            let listed = tree.file(SYSCALL_ABI).is_some_and(|text| {
                unsupported_service_list(text).contains(&format!("\"{name}\""))
            });
            if listed {
                Ok(())
            } else {
                Err(format!("{SYSCALL_ABI} does not list {name} as unsupported"))
            }
        }
        "alias-of-unsupported" => {
            if !name.starts_with("Zw") || alias_target_claim != Some(Claim::ExportedUnsupported) {
                Err("only a Zw alias of an exported-unsupported Nt row".to_string())
            } else {
                Ok(())
            }
        }
        other => Err(format!("unknown unsupported mechanism {other:?}")),
    }
}

/// The body of `NativeAlpcService::from_call`, which maps native numbers to routed services.
fn alpc_route_section(text: &str) -> &str {
    text.find("impl NativeAlpcService")
        .and_then(|start| {
            let rest = &text[start..];
            let call = rest.find("fn from_call")?;
            function_body(&rest[call..])
        })
        .unwrap_or("")
}

/// The `UNSUPPORTED_ALPC_SERVICES` list the dispatcher answers with `STATUS_NOT_SUPPORTED`.
fn unsupported_service_list(text: &str) -> &str {
    text.find("pub const UNSUPPORTED_ALPC_SERVICES")
        .and_then(|start| {
            let rest = &text[start..];
            let end = rest.find("];")?;
            Some(&rest[..end])
        })
        .unwrap_or("")
}

/// The macro whose still-open invocation `prefix` ends inside, if any.
fn enclosing_macro(prefix: &str) -> Option<&str> {
    let open = prefix.rfind("!(")?;
    if prefix[open..].contains(");") {
        return None;
    }
    let start = prefix[..open]
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map_or(0, |index| index + 1);
    Some(&prefix[start..open])
}

/// The body (between its outer braces) of the first `fn` after an attribute.
fn function_body(text: &str) -> Option<&str> {
    let signature = text.find("fn ")?;
    let open = signature + text[signature..].find('{')?;
    let mut depth = 0usize;
    for (offset, character) in text[open..].char_indices() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[open + 1..open + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Index of the `}` matching the `{` at `open`.
fn matching_brace(code: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, character) in code[open..].char_indices() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// Reduce a body to its result: drop comments, whitespace, `let _ = ..;` discards and
/// `unsafe { .. }` wrappers, then leading `if !out.is_null() { <clear out> }` statements and
/// a leading `if <null output> { STATUS_INVALID_PARAMETER } else { .. }` check.
fn normalise_body(body: &str) -> String {
    let mut code: String = body
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("")
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    while let Some(start) = code.find("let_=") {
        let Some(end) = code[start..].find(';') else {
            break;
        };
        code.replace_range(start..start + end + 1, "");
    }
    while let Some(start) = code.find("unsafe{") {
        let open = start + "unsafe".len();
        let Some(close) = matching_brace(&code, open) else {
            break;
        };
        let inner = code[open + 1..close].to_string();
        let end = if code[close + 1..].starts_with(';') {
            close + 2
        } else {
            close + 1
        };
        let tail = if code[close + 1..].starts_with(';') {
            ";"
        } else {
            ""
        };
        code.replace_range(start..end, &format!("{inner}{tail}"));
    }
    loop {
        if code.starts_with("if!") {
            let Some(open) = code.find('{') else { break };
            let guard = &code[3..open];
            let Some(close) = matching_brace(&code, open) else {
                break;
            };
            let clears = guard.ends_with(".is_null()")
                && code[open + 1..close]
                    .split(';')
                    .filter(|statement| !statement.is_empty())
                    .all(|statement| OUTPUT_CLEARS.iter().any(|clear| statement.ends_with(clear)));
            if !clears {
                break;
            }
            code.replace_range(..close + 1, "");
            continue;
        }
        let check = "{STATUS_INVALID_PARAMETER}else{";
        if code.starts_with("if") && code.ends_with('}') {
            if let Some(index) = code.find(check) {
                if code[2..index].ends_with(".is_null()") {
                    code = code[index + check.len()..code.len() - 1].to_string();
                    continue;
                }
            }
        }
        break;
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_bodies_normalise_to_their_status() {
        assert_eq!(
            normalise_body("\n    // reason\n    let _ = (a, b);\n    STATUS_NOT_IMPLEMENTED\n"),
            "STATUS_NOT_IMPLEMENTED"
        );
        assert_eq!(
            normalise_body(
                "let _ = x; unsafe { crate::exports::rtl_raise_status(STATUS_NOT_SUPPORTED) };\n loop { core::hint::spin_loop(); }"
            ),
            STUB_RESULTS[3]
        );
        assert_eq!(
            normalise_body(
                "if !len.is_null() { unsafe { ptr::write(len, 0) }; }\n ptr::null_mut()"
            ),
            "ptr::null_mut()"
        );
        assert_eq!(
            normalise_body(
                "if out.is_null() { STATUS_INVALID_PARAMETER } else { STATUS_NOT_IMPLEMENTED }"
            ),
            "STATUS_NOT_IMPLEMENTED"
        );
        assert_eq!(
            normalise_body(
                "if !out.is_null() { unsafe { *out = compute() }; }\n STATUS_NOT_SUPPORTED"
            ),
            "if!out.is_null(){*out=compute();}STATUS_NOT_SUPPORTED"
        );
        assert_ne!(
            normalise_body("if x { 0 } else { STATUS_NOT_IMPLEMENTED }"),
            STUB_RESULTS[0]
        );
    }

    #[test]
    fn a_macro_invocation_is_found_across_lines() {
        assert_eq!(
            enclosing_macro("unsupported_void!(tp_x,\n    "),
            Some("unsupported_void")
        );
        assert_eq!(enclosing_macro("unsupported_void!(a, \"B\");\nfoo("), None);
    }

    #[test]
    fn routed_alpc_services_cite_their_native_route() {
        let mut tree = SourceTree::repository();
        let test = "test:crates/nt-alpc/src/tests.rs::checked_create_reconciles_only_exact_owner_token_and_request";
        let routed = format!("{test};native-route:CreatePort");
        assert!(check(
            &mut tree,
            "NtAlpcCreatePort",
            Claim::Implemented,
            &routed,
            None
        )
        .is_ok());
        // The route must be the service's own, and a test is still required.
        let wrong = format!("{test};native-route:ConnectPort");
        assert!(check(
            &mut tree,
            "NtAlpcCreatePort",
            Claim::Implemented,
            &wrong,
            None
        )
        .is_err());
        assert!(check(
            &mut tree,
            "NtAlpcCreatePort",
            Claim::Implemented,
            "native-route:CreatePort",
            None
        )
        .is_err());
        let missing = format!("{test};native-route:OpenSenderProcess");
        assert!(check(
            &mut tree,
            "NtAlpcOpenSenderProcess",
            Claim::Implemented,
            &missing,
            None
        )
        .is_err());
    }

    #[test]
    fn unsupported_services_must_be_listed_by_the_dispatcher() {
        let mut tree = SourceTree::repository();
        let evidence = "unsupported-service:the dispatcher reports STATUS_NOT_SUPPORTED";
        let claim = Claim::ExportedUnsupported;
        assert!(check(&mut tree, "NtAlpcOpenSenderProcess", claim, evidence, None).is_ok());
        assert!(check(&mut tree, "NtAlpcDisconnectPort", claim, evidence, None).is_err());
        assert!(check(
            &mut tree,
            "NtAlpcImpersonateClientOfPort",
            claim,
            evidence,
            None
        )
        .is_err());
        assert!(check(&mut tree, "NtAlpcCreatePort", claim, evidence, None).is_err());
        assert!(check(&mut tree, "NtQueryTimer", claim, evidence, None).is_err());
    }

    #[test]
    fn tests_are_found_only_under_a_test_attribute() {
        let text =
            "#[test]\nfn pinned() {}\nfn helper() {}\n#[test]\n#[should_panic]\nfn panics() {}";
        assert!(has_test(text, "pinned"));
        assert!(has_test(text, "panics"));
        assert!(!has_test(text, "helper"));
    }

    /// The repository, but with an executive that refuses `name`.
    fn refusing_executive(name: &str) -> SourceTree {
        let mut tree = SourceTree::repository();
        let handler = tree.root.join(EXECUTIVE_HANDLER);
        let arm = format!("NativeService::{name} => {EXECUTIVE_NOT_IMPLEMENTED},\n");
        tree.files.insert(handler, Some(arm));
        tree
    }

    #[test]
    fn implemented_claims_need_a_running_test() {
        let mut tree = SourceTree::repository();
        let dll_test = "test:crates/nt-ntdll-dll/src/loader_init_block.rs::block_has_released_size_and_reserved_words";
        assert!(check(&mut tree, "RtlX", Claim::Implemented, dll_test, None).is_err());
        assert!(check(&mut tree, "RtlX", Claim::Implemented, "-", None).is_err());
        let rb = "test:crates/nt-ntdll/src/rtl/rb_tree.rs::wine_sequence_keeps_invariants_after_every_insert_and_remove";
        assert!(check(&mut tree, "RtlRbInsertNodeEx", Claim::Implemented, rb, None).is_ok());
        let missing = "test:crates/nt-ntdll/src/rtl/rb_tree.rs::no_such_test";
        assert!(check(
            &mut tree,
            "RtlRbInsertNodeEx",
            Claim::Implemented,
            missing,
            None
        )
        .is_err());
        // A kernel service must name its executive arm.
        let routing = "test:crates/nt-syscall/src/tests.rs::timer_query_uses_native_number_and_argument_contract";
        assert!(check(&mut tree, "NtQueryTimer", Claim::Implemented, routing, None).is_err());
        let with_service = format!("service:NtQueryTimer;{routing}");
        assert!(check(
            &mut tree,
            "NtQueryTimer",
            Claim::Implemented,
            &with_service,
            None
        )
        .is_ok());
        let audit = "test:crates/nt-syscall/src/tests.rs::wide_audit_services_reject_short_vectors_without_truncating_argument_seventeen";
        let stubbed = format!("service:NtAccessCheckByTypeAndAuditAlarm;{audit}");
        let name = "NtAccessCheckByTypeAndAuditAlarm";
        assert!(check(&mut tree, name, Claim::Implemented, &stubbed, None).is_ok());
        let mut refusing = refusing_executive(name);
        assert!(check(&mut refusing, name, Claim::Implemented, &stubbed, None).is_err());
        let nls = "test:crates/nt-ntdll/src/nls.rs::maps_installed_locale_bytes_into_independent_views_and_closes_handles";
        let user_mode = format!("trap-override:nt_initialize_nls_files;{nls}");
        assert!(check(
            &mut tree,
            "NtInitializeNlsFiles",
            Claim::Implemented,
            &user_mode,
            None
        )
        .is_ok());
        assert!(check(
            &mut tree,
            "NtCommitTransaction",
            Claim::Implemented,
            &user_mode,
            None
        )
        .is_err());
        let no_service = "no-executive-service:x";
        let unsupported = Claim::ExportedUnsupported;
        assert!(check(
            &mut tree,
            "NtInitializeNlsFiles",
            unsupported,
            no_service,
            None
        )
        .is_err());
        let wrong_service = format!("service:NtCommitTransaction;{routing}");
        assert!(check(
            &mut tree,
            "NtCommitTransaction",
            Claim::Implemented,
            &wrong_service,
            None
        )
        .is_err());
    }

    #[test]
    fn unsupported_claims_must_match_the_source() {
        let mut tree = SourceTree::repository();
        let unsupported = Claim::ExportedUnsupported;
        assert!(check(
            &mut tree,
            "RtlRemoteCall",
            unsupported,
            "stub-body:no remote call",
            None
        )
        .is_ok());
        assert!(check(
            &mut tree,
            "RtlRbInsertNodeEx",
            unsupported,
            "stub-body:x",
            None
        )
        .is_err());
        assert!(check(
            &mut tree,
            "TpAllocAlpcCompletion",
            unsupported,
            "stub-macro:no ALPC completion",
            None
        )
        .is_ok());
        // The Wine-design pool and timer queue replaced their stubs: the claim no longer
        // matches the source.
        assert!(check(&mut tree, "TpAllocPool", unsupported, "stub-macro:x", None).is_err());
        assert!(check(&mut tree, "TpAllocTimer", unsupported, "stub-macro:x", None).is_err());
        assert!(check(
            &mut tree,
            "TpWaitForAlpcCompletion",
            unsupported,
            "stub-macro:no ALPC completion",
            None
        )
        .is_ok());
        assert!(check(
            &mut tree,
            "RtlDebugPrintTimes",
            unsupported,
            "stub-macro:no debug print",
            None
        )
        .is_ok());
        // secure_conversion! generates real behaviour, not a stub.
        assert!(check(&mut tree, "_itoa_s", unsupported, "stub-macro:x", None).is_err());
        let audit = "NtAccessCheckByTypeAndAuditAlarm";
        let refused = "executive-not-implemented:x";
        assert!(check(
            &mut refusing_executive(audit),
            audit,
            unsupported,
            refused,
            None
        )
        .is_ok());
        assert!(check(&mut tree, audit, unsupported, refused, None).is_err());
        assert!(check(
            &mut tree,
            "NtQueryTimer",
            unsupported,
            "executive-not-implemented:x",
            None
        )
        .is_err());
        assert!(check(
            &mut tree,
            "RtlRbInsertNodeEx",
            unsupported,
            "stub-macro:x",
            None
        )
        .is_err());
        assert!(check(
            &mut tree,
            "NtCommitTransaction",
            unsupported,
            "no-executive-service:x",
            None
        )
        .is_ok());
        assert!(check(
            &mut tree,
            "NtQueryTimer",
            unsupported,
            "no-executive-service:x",
            None
        )
        .is_err());
        assert!(check(&mut tree, "RtlRemoteCall", unsupported, "stub-body:", None).is_err());
        let zw = Some(Claim::ExportedUnsupported);
        assert!(check(
            &mut tree,
            "ZwCommitTransaction",
            unsupported,
            "alias-of-unsupported:x",
            zw
        )
        .is_ok());
        assert!(check(&mut tree, "ZwQueryTimer", Claim::Alias, "-", zw).is_err());
        assert!(check(
            &mut tree,
            "ZwQueryTimer",
            Claim::Alias,
            "-",
            Some(Claim::Implemented)
        )
        .is_ok());
    }
}
