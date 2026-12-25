//! Every timer source has its own census bucket, so no lateness is reported without a name (#637).

use nt_hosted_runtime::TimerDeadlineCensus;

fn sources() -> Vec<(String, usize)> {
    let main = include_str!("../../../components/ntos-executive/src/main.rs");
    let file = syn::parse_file(main).unwrap();
    file.items.iter().filter_map(|item| {
        let syn::Item::Const(item) = item else { return None };
        let name = item.ident.to_string();
        let syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(id), .. }) = &*item.expr else {
            return None;
        };
        name.starts_with("DELAY_TIMER_SOURCE_").then(|| (name, id.base10_parse().unwrap()))
    }).collect()
}

#[test]
fn the_census_names_every_timer_source() {
    let sources = sources();
    assert!(sources.len() > 60, "the constants moved");
    for (name, id) in &sources {
        assert_ne!(TimerDeadlineCensus::bucket(Some(*id as u64)), TimerDeadlineCensus::OVERFLOW,
            "{name} ({id}) would be counted as overflow");
    }
    let highest = sources.iter().map(|(_, id)| *id).max().unwrap();
    assert_eq!(TimerDeadlineCensus::SOURCE_LIMIT, highest);
}

#[test]
fn no_two_timer_sources_share_a_bucket() {
    let mut sources = sources();
    sources.sort_by_key(|(_, id)| *id);
    for pair in sources.windows(2) {
        assert_ne!(pair[0].1, pair[1].1, "{} and {}", pair[0].0, pair[1].0);
    }
}
