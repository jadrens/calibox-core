//! Host names as one number, in as few bytes as their characters are likely.
//! `tools/dirtls/names.py` writes the table.
const ALPHABET: &[u8; 39] = b"abcdefghijklmnopqrstuvwxyz0123456789-._";
const END: usize = ALPHABET.len();
const SIZE: usize = END + 1;
static TABLE: &[u8; SIZE * SIZE * SIZE] = include_bytes!("names.bin");
const LIMBS: usize = 17;

type Context = (usize, usize);

fn row((first, second): Context) -> &'static [u8] {
    let at = (first * SIZE + second) * SIZE;
    &TABLE[at..at + SIZE]
}

fn sum(counts: &[u8]) -> u32 {
    counts.iter().map(|&n| u32::from(n)).sum()
}

/// Little-endian limbs of an unsigned number.
#[derive(Default)]
struct Number([u32; LIMBS]);

impl Number {
    /// Divides by `by` and returns the remainder.
    fn divide(&mut self, by: u32) -> u32 {
        let mut rest = 0;
        for limb in self.0.iter_mut().rev() {
            let value = u64::from(rest) << 32 | u64::from(*limb);
            *limb = (value / u64::from(by)) as u32;
            rest = (value % u64::from(by)) as u32;
        }
        rest
    }

    /// Returns `false` on overflow.
    fn multiply_add(&mut self, by: u32, add: u32) -> bool {
        let mut carry = u64::from(add);
        for limb in &mut self.0 {
            let value = u64::from(*limb) * u64::from(by) + carry;
            *limb = value as u32;
            carry = value >> 32;
        }
        carry == 0
    }

    fn byte(&self, i: usize) -> u8 {
        (self.0[i / 4] >> (i % 4 * 8)) as u8
    }
}

/// Fills `out` with `name`. `None` if it has other characters or does not fit.
pub(crate) fn encode(name: &str, out: &mut [u8]) -> Option<()> {
    let mut symbols = vec![END; 2];
    for c in name.bytes().rev() {
        symbols.push(ALPHABET.iter().position(|&a| a == c)?);
    }
    symbols.push(END);
    let mut number = Number::default();
    for window in symbols.windows(3).rev() {
        let row = row((window[0], window[1]));
        let count = u32::from(row[window[2]]);
        let rest = number.divide(count);
        if !number.multiply_add(sum(row), sum(&row[..window[2]]) + rest) {
            return None;
        }
    }
    if (out.len()..LIMBS * 4).any(|i| number.byte(i) != 0) {
        return None;
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = number.byte(i);
    }
    Some(())
}

/// Reverses [`encode`]. The unused bytes must be zero.
pub(crate) fn decode(input: &[u8]) -> Option<String> {
    let mut number = Number::default();
    if input.len() > LIMBS * 4 {
        return None;
    }
    for (i, &byte) in input.iter().enumerate() {
        number.0[i / 4] |= u32::from(byte) << (i % 4 * 8);
    }
    let mut name = Vec::new();
    let mut context = (END, END);
    loop {
        let row = row(context);
        let mut rest = number.divide(sum(row));
        let symbol = row.iter().position(|&n| {
            let found = rest < u32::from(n);
            if !found {
                rest -= u32::from(n);
            }
            found
        })?;
        if !number.multiply_add(u32::from(row[symbol]), rest) {
            return None;
        }
        if symbol == END {
            break;
        }
        if name.len() == 255 {
            return None;
        }
        name.push(ALPHABET[symbol]);
        context = (context.1, symbol);
    }
    name.reverse();
    let zero = number.0.iter().all(|&limb| limb == 0);
    zero.then(|| String::from_utf8(name).ok())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_survive_and_stay_short() {
        for (name, size) in [
            ("", 2),
            ("a.b", 5),
            ("www.google.com", 5),
            ("fonts.googleapis.com", 9),
            ("raw.githubusercontent.com", 10),
            ("rr4---sn-5hne6nzk.googlevideo.com", 25),
            ("xn--fiqs8s.example", 25),
        ] {
            let mut data = [0; 61];
            encode(name, &mut data).unwrap();
            let used = data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            assert!(used <= size, "{name}: {used}");
            assert_eq!(decode(&data).as_deref(), Some(name));
            assert_eq!(decode(&data[..used]).as_deref(), Some(name));
            if used > 0 {
                assert!(encode(name, &mut vec![0; used - 1]).is_none());
            }
            data[60] = 1;
            assert_ne!(decode(&data).as_deref(), Some(name));
        }
    }

    #[test]
    fn other_characters_and_long_names_are_refused() {
        for name in ["Example.com", "exa mple.com", "bücher.example"] {
            assert!(encode(name, &mut [0; 61]).is_none(), "{name}");
        }
        assert!(encode(&"q7".repeat(120), &mut [0; 61]).is_none());
        assert!(decode(&[0xff; 61]).is_none_or(|name| name.len() <= 255));
    }
}
