//! A provider call that is suspended after it was entered leaves its pump with the row that made
//! it. Inside a nested pass the row has to say so: keeping the pump is progress, and until the
//! pump can be collected there is nothing more to do. A row that forgets either one looks like an
//! admitted call that went nowhere, and its parent is fenced for good.

macro_rules! owner {
    ($file:literal) => {
        (concat!("hosted_", $file, "_work.rs"),
            include_str!(concat!("../../../components/ntos-executive/src/hosted_", $file, "_work.rs")))
    };
}

const OWNERS: [(&str, &str); 6] = [owner!("scsi_srb"), owner!("internal_control"),
    owner!("device_forward"), owner!("file_forward"), owner!("write"), owner!("query_path")];

fn body<'a>(name: &str, source: &'a str, declaration: &str, end: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("{name}: missing {declaration}"));
    &source[start..start + source[start..].find(end).unwrap()]
}

#[test]
fn every_owner_of_a_kept_pump_is_covered() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src");
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if !name.ends_with(".rs") { continue; }
        let source = std::fs::read_to_string(&path).unwrap();
        if source.contains("kept_pump:") && source.contains("fn ready_for_nested_step(") {
            assert!(OWNERS.iter().any(|(covered, _)| *covered == name), "{name} is not covered");
        }
    }
}

#[test]
fn a_kept_pump_decides_when_its_row_is_ready() {
    for (name, source) in OWNERS {
        let ready = body(name, source, "unsafe fn ready_for_nested_step(", "\n    }\n");
        let kept = ready.find("if let Some(kept) = self.kept_pump")
            .unwrap_or_else(|| panic!("{name}: a kept pump is not asked"));
        assert!(ready[kept..].contains("hosted_file_owners::kept_pump_ready(kept)"), "{name}");
        // It is asked before the row may offer its first dispatch.
        for first in ["!self.entered_provider", "self.initial_status.is_none()", "match self.initial_status"] {
            if let Some(first) = ready.find(first) { assert!(kept < first, "{name}"); }
        }
    }
}

#[test]
fn a_newly_kept_pump_is_progress() {
    for (name, source) in OWNERS {
        // The path query reports every step it took as progress.
        if name == "hosted_query_path_work.rs" { continue; }
        if source.contains("fn progress(&self) -> HostedForwardWorkProgress") {
            let progress = body(name, source, "fn progress(&self) -> HostedForwardWorkProgress", "\n    }\n");
            assert!(progress.contains("kept_pump: self.kept_pump.is_some()"), "{name}");
            continue;
        }
        let step = body(name, source, "unsafe fn redrive_one(", "\n}\n");
        for side in ["let before = (", "let after = ("] {
            let snapshot = body(name, step, side, ");\n");
            assert!(snapshot.contains("work.kept_pump"), "{name}: {side}");
        }
    }
}
