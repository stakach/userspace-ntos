//! ntdll's `sscanf` grammar (Wine `dlls/ntdll/string.c`). It has no floating-point conversions.

use core::ffi::c_void;

/// The scan's output pointers, in format order.
pub trait ScanArguments {
    /// # Safety
    /// The caller of the scan passed another pointer argument.
    unsafe fn next(&mut self) -> *mut c_void;
}

/// A NUL-terminated string that is never read past its terminator.
struct Text {
    start: *const u8,
    at: usize,
}

impl Text {
    /// The current byte, or 0 at the end.
    fn peek(&self) -> u8 {
        // SAFETY: `bump` never moves past the terminator.
        unsafe { *self.start.add(self.at) }
    }

    fn bump(&mut self) {
        if self.peek() != 0 {
            self.at += 1;
        }
    }

    fn take(&mut self) -> u8 {
        let byte = self.peek();
        self.bump();
        byte
    }

    fn accept(&mut self, byte: u8) -> bool {
        let found = byte != 0 && self.peek() == byte;
        if found {
            self.bump();
        }
        found
    }

    fn skip_space(&mut self) {
        while is_space(self.peek()) {
            self.bump();
        }
    }
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

/// One conversion's modifiers.
#[derive(Default)]
struct Field {
    suppress: bool,
    width: Option<u32>,
    short: u32,
    long: bool,
    wide: bool,
    long_long: bool,
}

impl Field {
    fn parse(format: &mut Text) -> Self {
        let mut field = Self { suppress: format.accept(b'*'), ..Self::default() };
        let mut width = 0u32;
        while format.peek().is_ascii_digit() {
            width = width.saturating_mul(10).saturating_add(u32::from(format.take() - b'0'));
        }
        field.width = (width != 0).then_some(width);
        loop {
            match format.peek() {
                b'h' => field.short += 1,
                b'l' => {
                    // `ll` is 64 bits.
                    field.long_long |= field.long;
                    field.long = true;
                }
                b'w' => field.wide = true,
                b'I' => {
                    format.bump();
                    if format.accept(b'6') {
                        field.long_long |= format.accept(b'4');
                    }
                    continue;
                }
                _ => return field,
            }
            format.bump();
        }
    }

    /// Whether a text conversion stores UTF-16. Capital letters reverse the default.
    fn stores_wide(&self, capital: bool) -> bool {
        self.wide || self.long || (capital && self.short == 0)
    }

    /// # Safety
    /// `target` is null or has room for the converted field.
    unsafe fn store_number(&self, target: *mut c_void, value: u64) {
        // SAFETY: caller contract; the prefix names the target's type.
        unsafe {
            if self.long_long {
                target.cast::<u64>().write_unaligned(value);
            } else if !self.long && self.short == 1 {
                target.cast::<u16>().write_unaligned(value as u16);
            } else {
                target.cast::<u32>().write_unaligned(value as u32);
            }
        }
    }
}

/// Where a text conversion puts its characters; null stores nothing.
struct Units {
    target: *mut c_void,
    wide: bool,
    count: usize,
}

impl Units {
    /// # Safety
    /// The target is null or has room for another unit.
    unsafe fn put(&mut self, byte: u8) {
        if !self.target.is_null() {
            // SAFETY: caller contract.
            unsafe {
                if self.wide {
                    let unit = self.target.cast::<u16>().add(self.count);
                    unit.write_unaligned(u16::from(byte));
                } else {
                    self.target.cast::<u8>().add(self.count).write(byte);
                }
            }
        }
        self.count += 1;
    }
}

/// The bytes named by `%[...]`.
struct Set([bool; 256], bool);

impl Set {
    /// Parse after the `[`, through the closing `]`.
    fn parse(format: &mut Text) -> Self {
        let mut set = Self([false; 256], format.accept(b'^'));
        let mut previous = None;
        if format.accept(b']') {
            set.0[usize::from(b']')] = true;
            previous = Some(b']');
        }
        while !matches!(format.peek(), 0 | b']') {
            let byte = format.take();
            match (byte, previous, format.peek()) {
                (b'-', Some(from), to) if to != 0 && to != b']' => {
                    format.bump();
                    // `z-a` is the same range as `a-z`.
                    for member in from.min(to)..=from.max(to) {
                        set.0[usize::from(member)] = true;
                    }
                    previous = Some(to);
                }
                _ => {
                    set.0[usize::from(byte)] = true;
                    previous = Some(byte);
                }
            }
        }
        format.accept(b']');
        set
    }

    fn contains(&self, byte: u8) -> bool {
        self.0[usize::from(byte)] != self.1
    }
}

/// Read an integer. `base` 0 takes the base from the input's prefix.
fn number(input: &mut Text, width: Option<u32>, base: u32, prefixed: bool) -> Option<u64> {
    let mut left = width.unwrap_or(u32::MAX);
    let mut base = base;
    let mut seen = false;
    input.skip_space();
    let negative = input.peek() == b'-';
    if matches!(input.peek(), b'-' | b'+') {
        input.bump();
        left -= 1;
    }
    if prefixed && left != 0 && input.accept(b'0') {
        left -= 1;
        seen = true;
        if left != 0 && matches!(input.peek(), b'x' | b'X') {
            if base == 0 {
                base = 16;
            }
            if base == 16 {
                input.bump();
                left -= 1;
                seen = false;
            }
        } else if base == 0 {
            base = 8;
        }
    }
    if base == 0 {
        base = 10;
    }
    let mut value = 0u64;
    while left != 0 {
        let Some(digit) = char::from(input.peek()).to_digit(base) else {
            break;
        };
        value = value.wrapping_mul(u64::from(base)).wrapping_add(u64::from(digit));
        input.bump();
        left -= 1;
        seen = true;
    }
    seen.then_some(if negative { value.wrapping_neg() } else { value })
}

/// Scan `input` by `format`. Returns how many fields were stored, or -1 for an empty input.
///
/// # Safety
/// Both strings are NUL-terminated, and `arguments` supplies the pointers the format names.
pub unsafe fn sscanf(input: *const u8, format: *const u8, arguments: &mut impl ScanArguments) -> i32 {
    let mut input = Text { start: input, at: 0 };
    let mut format = Text { start: format, at: 0 };
    if format.peek() == 0 {
        return 0;
    }
    if input.peek() == 0 {
        return -1;
    }
    let mut stored = 0;
    while format.peek() != 0 {
        let literal = format.take();
        if is_space(literal) {
            input.skip_space();
            continue;
        }
        if literal != b'%' {
            if !input.accept(literal) {
                break;
            }
            continue;
        }
        let field = Field::parse(&mut format);
        let conversion = format.take();
        let mut target = || {
            if field.suppress {
                core::ptr::null_mut()
            } else {
                // SAFETY: caller contract; the format names one more pointer.
                unsafe { arguments.next() }
            }
        };
        let base = match conversion {
            b'p' | b'P' | b'x' | b'X' => Some(16),
            b'o' => Some(8),
            b'u' | b'd' => Some(10),
            b'i' => Some(0),
            _ => None,
        };
        let matched = if let Some(base) = base {
            let pointer = matches!(conversion, b'p' | b'P');
            let Some(value) = number(&mut input, field.width, base, !pointer) else {
                break;
            };
            let target = target();
            if !target.is_null() {
                let long_long = field.long_long || pointer;
                // SAFETY: caller contract.
                unsafe { Field { long_long, ..field }.store_number(target, value) };
            }
            true
        } else {
            match conversion {
                b's' | b'S' => {
                    let wide = field.stores_wide(conversion == b'S');
                    let units = Units { target: target(), wide, count: 0 };
                    input.skip_space();
                    // SAFETY: caller contract.
                    unsafe { text(&mut input, units, field.width, Some(false), |b| !is_space(b)) }
                }
                b'c' | b'C' => {
                    let wide = field.stores_wide(conversion == b'C');
                    let units = Units { target: target(), wide, count: 0 };
                    let width = field.width.or(Some(1));
                    // SAFETY: caller contract.
                    unsafe { text(&mut input, units, width, None, |_| true) }
                }
                b'[' => {
                    let set = Set::parse(&mut format);
                    let units = Units { target: target(), wide: false, count: 0 };
                    // SAFETY: caller contract.
                    unsafe { text(&mut input, units, field.width, Some(true), |b| set.contains(b)) }
                }
                b'n' => {
                    let target = target();
                    if !target.is_null() {
                        // SAFETY: caller contract. The position is not a counted field.
                        unsafe { target.cast::<i32>().write_unaligned(input.at as i32) };
                    }
                    continue;
                }
                // Anything else, including `%%`, is matched as itself.
                other => {
                    input.skip_space();
                    if !input.accept(other) {
                        break;
                    }
                    continue;
                }
            }
        };
        if !matched {
            break;
        }
        stored += i32::from(!field.suppress);
    }
    stored
}

/// Store the leading bytes that `belongs` accepts. `terminate` says whether to end them with a
/// NUL, and whether to do so even when there are none.
///
/// # Safety
/// The target has room for the field and its terminator.
unsafe fn text(
    input: &mut Text,
    mut units: Units,
    width: Option<u32>,
    terminate: Option<bool>,
    belongs: impl Fn(u8) -> bool,
) -> bool {
    let mut left = width.unwrap_or(u32::MAX);
    while left != 0 && input.peek() != 0 && belongs(input.peek()) {
        // SAFETY: caller contract.
        unsafe { units.put(input.take()) };
        left -= 1;
    }
    let matched = units.count != 0;
    if terminate.is_some_and(|always| always || matched) {
        // SAFETY: caller contract.
        unsafe { units.put(0) };
    }
    matched
}

#[cfg(test)]
#[path = "crt_scan_tests.rs"]
mod tests;
