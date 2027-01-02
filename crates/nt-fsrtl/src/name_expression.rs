//! `FsRtlIsNameInExpression`: match a file name against a search expression.
//!
//! Besides `*` and `?` an expression may hold the three characters that the Win32 layer puts in
//! for DOS searches. The upper-cased form of a case-insensitive expression is the caller's job.

const STAR: u16 = b'*' as u16;
const QUESTION: u16 = b'?' as u16;
/// Any characters up to the name's last period, and that period.
const DOS_STAR: u16 = b'<' as u16;
/// One character that is no period, or nothing at a period and at the end of the name.
const DOS_QUESTION: u16 = b'>' as u16;
/// A period, or nothing at the end of the name.
const DOS_DOT: u16 = b'"' as u16;
const DOT: u16 = b'.' as u16;

/// Whether a search with this name needs an expression match at all.
pub fn has_wildcards(name: &[u16]) -> bool {
    name.iter()
        .any(|unit| matches!(*unit, STAR | QUESTION | DOS_STAR | DOS_QUESTION | DOS_DOT))
}

/// The longest expression a counted string can hold.
const MAX_UNITS: usize = u16::MAX as usize / 2;

/// The expression positions that the name read so far can have reached.
struct Positions<const WORDS: usize>([u64; WORDS]);

impl<const WORDS: usize> Positions<WORDS> {
    fn insert(&mut self, position: usize) {
        self.0[position / 64] |= 1 << (position % 64);
    }

    fn remove(&mut self, position: usize) -> bool {
        let bit = 1 << (position % 64);
        let held = self.0[position / 64] & bit != 0;
        self.0[position / 64] &= !bit;
        held
    }

    fn contains(&self, position: usize) -> bool {
        self.0[position / 64] & (1 << (position % 64)) != 0
    }
}

/// `equal(expression unit, name unit)` decides about ordinary characters. An empty name matches
/// only an empty expression.
pub fn is_name_in_expression<C: Copy + Into<u16>>(
    expression: &[C],
    name: &[C],
    equal: impl Fn(u16, u16) -> bool,
) -> bool {
    if expression.is_empty() || name.is_empty() {
        return expression.is_empty() && name.is_empty();
    }
    // Nearly every expression is short, and directory searches match one against every name.
    match expression.len() {
        0..=63 => matches::<_, 1>(expression, name, equal),
        64..=MAX_UNITS => matches_long(expression, name, equal),
        _ => false,
    }
}

/// Apart, so that only long expressions need the large set on the stack.
#[inline(never)]
fn matches_long<C: Copy + Into<u16>>(
    expression: &[C],
    name: &[C],
    equal: impl Fn(u16, u16) -> bool,
) -> bool {
    matches::<_, { MAX_UNITS / 64 + 1 }>(expression, name, equal)
}

/// The set holds one bit more than the expression has units.
fn matches<C: Copy + Into<u16>, const WORDS: usize>(
    expression: &[C],
    name: &[C],
    equal: impl Fn(u16, u16) -> bool,
) -> bool {
    let last_dot = name.iter().rposition(|unit| (*unit).into() == DOT);
    let mut positions = Positions([0; WORDS]);
    positions.insert(0);
    for (index, &unit) in name.iter().enumerate() {
        let unit = unit.into();
        skip_what_takes_nothing(&mut positions, expression, Some(unit));
        // The end of the expression reads nothing more.
        positions.remove(expression.len());
        let mut any = false;
        // From the end, so that a position entered now does not read the same unit again.
        for (position, &expected) in expression.iter().enumerate().rev() {
            if !positions.remove(position) {
                continue;
            }
            let next = match expected.into() {
                STAR => position,
                DOS_STAR if last_dot != Some(index) => position,
                DOS_STAR | QUESTION => position + 1,
                DOS_QUESTION if unit != DOT => position + 1,
                DOS_DOT if unit == DOT => position + 1,
                DOS_QUESTION | DOS_DOT => continue,
                expected if equal(expected, unit) => position + 1,
                _ => continue,
            };
            positions.insert(next);
            any = true;
        }
        if !any {
            return false;
        }
    }
    skip_what_takes_nothing(&mut positions, expression, None);
    positions.contains(expression.len())
}

/// Go past each wildcard that may match nothing before `unit`, or at the end of the name.
fn skip_what_takes_nothing<C: Copy + Into<u16>, const WORDS: usize>(
    positions: &mut Positions<WORDS>,
    expression: &[C],
    unit: Option<u16>,
) {
    for (position, expected) in expression.iter().enumerate() {
        if positions.contains(position)
            && match (*expected).into() {
                STAR | DOS_STAR => true,
                DOS_QUESTION => matches!(unit, None | Some(DOT)),
                DOS_DOT => unit.is_none(),
                _ => false,
            }
        {
            positions.insert(position + 1);
        }
    }
}

#[cfg(test)]
mod tests;
