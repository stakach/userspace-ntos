//! Code that calls root with `call_on4` runs in a driver's own address space. Root's tables are
//! not mapped there, so reading one stops the driver (#1184, KVM 51949913424).

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn functions(source: &str) -> Vec<&str> {
    let mut starts: Vec<usize> = Vec::new();
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        let head = line.split('(').next().unwrap_or("");
        if !line.starts_with(' ') && head.split_whitespace().rev().nth(1) == Some("fn") {
            starts.push(offset);
        }
        offset += line.len();
    }
    starts
        .iter()
        .map(|&start| {
            let end = source[start..].find("\n}").map_or(source.len(), |end| start + end);
            &source[start..end]
        })
        .collect()
}

/// Uses of a `hosted_..._work` module, which holds root's rows.
fn root_table_uses(body: &str) -> Vec<&str> {
    body.match_indices("_work::")
        .filter_map(|(at, _)| {
            let start = body[..at]
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(0, |index| index + 1);
            let name = &body[start..at + "_work".len()];
            name.starts_with("hosted_").then_some(name)
        })
        .collect()
}

#[test]
fn driver_side_code_reaches_root_only_by_calling_it() {
    let callers: Vec<&str> = functions(DRIVER)
        .into_iter()
        .filter(|body| body.contains("call_on4"))
        .collect();
    assert!(callers.len() > 40, "found only {} callers", callers.len());
    let wrong: Vec<_> = callers
        .iter()
        .filter(|body| !root_table_uses(body).is_empty())
        .map(|body| (body.lines().next().unwrap(), root_table_uses(body)))
        .collect();
    assert!(wrong.is_empty(), "driver-side code uses root's tables: {wrong:#?}");
}
