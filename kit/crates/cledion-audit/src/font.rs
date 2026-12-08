//! The PDF's one embedded font, Noto Sans Regular (`fonts/`), and the TrueType tables the PDF
//! writer needs from it, read by hand: `head`, `hhea`, `maxp`, `hmtx` and `cmap` (formats 4 and
//! 12). Every read is bounded by its table and by the file, and every table's checksum is checked
//! before any of it is used.

use std::sync::OnceLock;

/// The font file, unmodified, as its README pins it.
pub const NOTO_SANS: &[u8] = include_bytes!("../fonts/NotoSans-Regular.ttf");
/// Its PostScript name, which the PDF names it by.
pub const NOTO_SANS_NAME: &str = "NotoSans-Regular";

/// Why a font file was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FontError {
    #[error("the font file ends before its table directory does")]
    Truncated,
    #[error("the font file is not TrueType")]
    NotTrueType,
    #[error("the font has no {0} table")]
    Missing(&'static str),
    #[error("the font's {0} table runs past the end of the file")]
    PastEnd(String),
    #[error("the font's {0} table fails its checksum")]
    Checksum(String),
    #[error("the font's {0} table is shorter than its fields")]
    Short(&'static str),
    #[error("the font's {0} table holds a value out of range")]
    Invalid(&'static str),
    #[error("the font's cmap has no format 4 or format 12 subtable for Unicode")]
    NoUnicodeCmap,
}

/// Bytes read big-endian: the whole file, a table or a cmap subtable, every read inside them
/// checked.
#[derive(Clone, Copy)]
struct Reader<'a> {
    tag: &'static str,
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn sub(&self, at: usize, len: usize) -> Result<Reader<'a>, FontError> {
        let end = at.checked_add(len).ok_or(FontError::Short(self.tag))?;
        let bytes = self.bytes.get(at..end).ok_or(FontError::Short(self.tag))?;
        Ok(Reader {
            tag: self.tag,
            bytes,
        })
    }

    fn u16(&self, at: usize) -> Result<u16, FontError> {
        let b = self.sub(at, 2)?.bytes;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn i16(&self, at: usize) -> Result<i16, FontError> {
        self.u16(at).map(|v| v as i16)
    }

    fn u32(&self, at: usize) -> Result<u32, FontError> {
        let b = self.sub(at, 4)?.bytes;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// How the cmap maps a character to a glyph.
enum Cmap<'a> {
    /// Format 12: sequential groups of (first character, last character, first glyph).
    Groups { table: Reader<'a>, groups: usize },
    /// Format 4: segments over the Basic Multilingual Plane.
    Segments { table: Reader<'a>, segments: usize },
}

/// The parts of a TrueType font the PDF writer reads.
pub struct Font<'a> {
    pub data: &'a [u8],
    pub units_per_em: u16,
    /// xMin, yMin, xMax, yMax in font units.
    pub bbox: [i16; 4],
    pub ascender: i16,
    pub descender: i16,
    num_glyphs: u16,
    hmtx: Reader<'a>,
    long_metrics: u16,
    cmap: Cmap<'a>,
}

/// The sum of a table's big-endian 32-bit words, zero-padded to four bytes. `head`'s
/// checkSumAdjustment (bytes 8 to 11) counts as zero, as the format defines.
fn checksum(bytes: &[u8], head: bool) -> u32 {
    let mut sum: u32 = 0;
    for (i, chunk) in bytes.chunks(4).enumerate() {
        if head && i == 2 {
            continue;
        }
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        sum = sum.wrapping_add(u32::from_be_bytes(word));
    }
    sum
}

impl<'a> Font<'a> {
    /// Reads `data` as a TrueType font, refusing any table that fails its checksum or any read
    /// past a table's or the file's end.
    pub fn parse(data: &'a [u8]) -> Result<Font<'a>, FontError> {
        let file = Reader {
            tag: "directory",
            bytes: data,
        };
        let version = file.u32(0).map_err(|_| FontError::Truncated)?;
        if version != 0x0001_0000 && version != u32::from_be_bytes(*b"true") {
            return Err(FontError::NotTrueType);
        }
        let count = usize::from(file.u16(4).map_err(|_| FontError::Truncated)?);
        let directory = file.sub(12, 16 * count).map_err(|_| FontError::Truncated)?;
        let mut found: Vec<([u8; 4], &'a [u8])> = Vec::with_capacity(count);
        for i in 0..count {
            let at = 16 * i;
            let tag = directory.u32(at)?.to_be_bytes();
            let name = || String::from_utf8_lossy(&tag).into_owned();
            let sum = directory.u32(at + 4)?;
            let offset = directory.u32(at + 8)? as usize;
            let length = directory.u32(at + 12)? as usize;
            let bytes = offset
                .checked_add(length)
                .and_then(|end| data.get(offset..end))
                .ok_or_else(|| FontError::PastEnd(name()))?;
            if checksum(bytes, &tag == b"head") != sum {
                return Err(FontError::Checksum(name()));
            }
            found.push((tag, bytes));
        }
        let table = |tag: &'static str| -> Result<Reader<'a>, FontError> {
            found
                .iter()
                .find(|(t, _)| t == tag.as_bytes())
                .map(|(_, bytes)| Reader { tag, bytes })
                .ok_or(FontError::Missing(tag))
        };

        let head = table("head")?;
        if head.u32(12)? != 0x5F0F_3CF5 {
            return Err(FontError::Invalid("head"));
        }
        let units_per_em = head.u16(18)?;
        if !(16..=16_384).contains(&units_per_em) {
            return Err(FontError::Invalid("head"));
        }
        let bbox = [head.i16(36)?, head.i16(38)?, head.i16(40)?, head.i16(42)?];

        let hhea = table("hhea")?;
        let ascender = hhea.i16(4)?;
        let descender = hhea.i16(6)?;
        let long_metrics = hhea.u16(34)?;

        let num_glyphs = table("maxp")?.u16(4)?;
        if long_metrics == 0 || long_metrics > num_glyphs {
            return Err(FontError::Invalid("hhea"));
        }
        let hmtx = table("hmtx")?;
        let needed = 4 * usize::from(long_metrics) + 2 * usize::from(num_glyphs - long_metrics);
        if hmtx.bytes.len() < needed {
            return Err(FontError::Short("hmtx"));
        }

        let cmap = Self::unicode_cmap(table("cmap")?)?;
        Ok(Font {
            data,
            units_per_em,
            bbox,
            ascender,
            descender,
            num_glyphs,
            hmtx,
            long_metrics,
            cmap,
        })
    }

    /// The Unicode subtable: format 12 if there is one, else format 4.
    fn unicode_cmap(cmap: Reader<'a>) -> Result<Cmap<'a>, FontError> {
        let count = usize::from(cmap.u16(2)?);
        let mut format_4: Option<Cmap<'a>> = None;
        for i in 0..count {
            let platform = cmap.u16(4 + 8 * i)?;
            let encoding = cmap.u16(6 + 8 * i)?;
            let unicode = matches!((platform, encoding), (0, _) | (3, 1) | (3, 10));
            if !unicode {
                continue;
            }
            let offset = cmap.u32(8 + 8 * i)? as usize;
            match cmap.u16(offset)? {
                12 => {
                    let length = cmap.u32(offset + 4)? as usize;
                    let sub = cmap.sub(offset, length)?;
                    let groups = sub.u32(12)? as usize;
                    let end = groups.checked_mul(12).and_then(|n| n.checked_add(16));
                    if end.is_none_or(|end| end > length) {
                        return Err(FontError::Short("cmap"));
                    }
                    return Ok(Cmap::Groups { table: sub, groups });
                }
                4 if format_4.is_none() => {
                    let length = usize::from(cmap.u16(offset + 2)?);
                    let sub = cmap.sub(offset, length)?;
                    let segments = usize::from(sub.u16(6)? / 2);
                    if 16 + 8 * segments > length {
                        return Err(FontError::Short("cmap"));
                    }
                    format_4 = Some(Cmap::Segments {
                        table: sub,
                        segments,
                    });
                }
                _ => {}
            }
        }
        format_4.ok_or(FontError::NoUnicodeCmap)
    }

    /// The glyph the font draws `c` with, if it has one.
    pub fn glyph(&self, c: char) -> Option<u16> {
        let code = u32::from(c);
        let gid = match &self.cmap {
            Cmap::Groups { table: t, groups } => {
                let (mut lo, mut hi) = (0, *groups);
                let mut gid = None;
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    let at = 16 + 12 * mid;
                    let (first, last) = (t.u32(at).ok()?, t.u32(at + 4).ok()?);
                    if code < first {
                        hi = mid;
                    } else if code > last {
                        lo = mid + 1;
                    } else {
                        gid = t.u32(at + 8).ok()?.checked_add(code - first);
                        break;
                    }
                }
                u16::try_from(gid?).ok()?
            }
            Cmap::Segments { table: t, segments } => {
                let code = u16::try_from(code).ok()?;
                let n = *segments;
                let ends = 14;
                let starts = 16 + 2 * n;
                let deltas = 16 + 4 * n;
                let ranges = 16 + 6 * n;
                let i = (0..n).find(|&i| t.u16(ends + 2 * i).is_ok_and(|end| end >= code))?;
                let start = t.u16(starts + 2 * i).ok()?;
                if code < start {
                    return None;
                }
                let delta = t.u16(deltas + 2 * i).ok()?;
                let range = t.u16(ranges + 2 * i).ok()?;
                if range == 0 {
                    code.wrapping_add(delta)
                } else {
                    let at = ranges + 2 * i + usize::from(range) + 2 * usize::from(code - start);
                    match t.u16(at).ok()? {
                        0 => 0,
                        g => g.wrapping_add(delta),
                    }
                }
            }
        };
        (gid != 0 && gid < self.num_glyphs).then_some(gid)
    }

    /// A glyph's advance width per 1,000 units of the font size.
    pub fn advance(&self, gid: u16) -> f64 {
        let i = gid.min(self.long_metrics - 1);
        self.per_mille(self.hmtx.u16(4 * usize::from(i)).unwrap_or(0))
    }

    /// A value in font units, per 1,000 units of the font size.
    pub fn per_mille(&self, units: impl Into<f64>) -> f64 {
        units.into() * 1000.0 / f64::from(self.units_per_em)
    }
}

/// The embedded Noto Sans, read once; `None` if it were ever refused, and then every name it
/// would show keeps its stand-in.
pub fn noto() -> Option<&'static Font<'static>> {
    static FONT: OnceLock<Option<Font<'static>>> = OnceLock::new();
    FONT.get_or_init(|| Font::parse(NOTO_SANS).ok()).as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn be16(v: u16) -> [u8; 2] {
        v.to_be_bytes()
    }

    /// A font file from its tables, with a correct directory and checksums.
    fn font_file(tables: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut tables: Vec<(&[u8; 4], Vec<u8>)> = tables.to_vec();
        tables.sort_by_key(|(t, _)| **t);
        let mut out = Vec::new();
        out.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        out.extend_from_slice(&be16(tables.len() as u16));
        out.extend_from_slice(&[0; 6]);
        let mut offset = 12 + 16 * tables.len();
        let mut body = Vec::new();
        for (tag, bytes) in &tables {
            out.extend_from_slice(*tag);
            out.extend_from_slice(&checksum(bytes, *tag == b"head").to_be_bytes());
            out.extend_from_slice(&(offset as u32).to_be_bytes());
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            body.extend_from_slice(bytes);
            while body.len() % 4 != 0 {
                body.push(0);
            }
            offset = 12 + 16 * tables.len() + body.len();
        }
        out.extend_from_slice(&body);
        out
    }

    /// A three-glyph font whose cmap holds `subtable` for platform 3, encoding `encoding`.
    fn tiny(subtable: Vec<u8>, encoding: u16) -> Vec<u8> {
        let mut head = vec![0u8; 54];
        head[12..16].copy_from_slice(&0x5F0F_3CF5u32.to_be_bytes());
        head[18..20].copy_from_slice(&be16(1000));
        let mut hhea = vec![0u8; 36];
        hhea[4..6].copy_from_slice(&be16(800));
        hhea[34..36].copy_from_slice(&be16(3));
        let mut maxp = vec![0u8; 6];
        maxp[4..6].copy_from_slice(&be16(3));
        let hmtx: Vec<u8> = [500u16, 0, 600, 0, 700, 0]
            .iter()
            .flat_map(|v| be16(*v))
            .collect();
        let mut cmap = Vec::new();
        cmap.extend_from_slice(&be16(0));
        cmap.extend_from_slice(&be16(1));
        cmap.extend_from_slice(&be16(3));
        cmap.extend_from_slice(&be16(encoding));
        cmap.extend_from_slice(&12u32.to_be_bytes());
        cmap.extend_from_slice(&subtable);
        font_file(&[
            (b"head", head),
            (b"hhea", hhea),
            (b"maxp", maxp),
            (b"hmtx", hmtx),
            (b"cmap", cmap),
        ])
    }

    /// Format 12: 'A' and 'B' to glyphs 1 and 2.
    fn format_12() -> Vec<u8> {
        let mut s = Vec::new();
        s.extend_from_slice(&be16(12));
        s.extend_from_slice(&be16(0));
        s.extend_from_slice(&28u32.to_be_bytes());
        s.extend_from_slice(&0u32.to_be_bytes());
        s.extend_from_slice(&1u32.to_be_bytes());
        for v in [0x41u32, 0x42, 1] {
            s.extend_from_slice(&v.to_be_bytes());
        }
        s
    }

    /// Format 4: 'A' and 'B' to glyphs 1 and 2, then the closing 0xFFFF segment.
    fn format_4() -> Vec<u8> {
        let mut s = Vec::new();
        for v in [4u16, 32, 0, 4, 4, 1, 0] {
            s.extend_from_slice(&be16(v));
        }
        let to_a = 0u16.wrapping_sub(0x40);
        for v in [0x42u16, 0xFFFF, 0, 0x41, 0xFFFF, to_a, 1, 0, 0] {
            s.extend_from_slice(&be16(v));
        }
        s
    }

    #[test]
    fn the_vendored_file_is_the_one_its_readme_pins() {
        // The README's SHA-256, compared with the release's file.
        assert_eq!(
            crate::sha_hex(NOTO_SANS),
            "f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8"
        );
    }

    #[test]
    fn noto_sans_is_read_and_maps_the_scripts_it_covers() {
        let f = noto().expect("the vendored font is read");
        for c in ['A', 'ł', 'ř', 'ő', 'Ω', 'λ', 'Ж', 'щ'] {
            let gid = f.glyph(c).unwrap_or_else(|| panic!("{c} has no glyph"));
            assert!(f.advance(gid) > 0.0, "{c}");
        }
        for c in ['中', '請', 'ف', '\u{0915}'] {
            assert_eq!(f.glyph(c), None, "{c}");
        }
    }

    #[test]
    fn both_cmap_formats_are_read() {
        for (sub, enc) in [(format_12(), 10), (format_4(), 1)] {
            let data = tiny(sub, enc);
            let f = Font::parse(&data).unwrap();
            assert_eq!(f.glyph('A'), Some(1));
            assert_eq!(f.glyph('B'), Some(2));
            assert_eq!(f.glyph('C'), None);
            assert_eq!(f.advance(2), 700.0);
            assert_eq!(f.ascender, 800);
        }
    }

    #[test]
    fn a_truncated_file_is_refused() {
        let data = tiny(format_12(), 10);
        // The last table, maxp, is six bytes and two of padding: three bytes off cut into it.
        for len in [0, 3, 11, 20, data.len() - 3] {
            assert!(Font::parse(&data[..len]).is_err(), "{len} bytes");
        }
        assert_eq!(
            Font::parse(&NOTO_SANS[..100]).err(),
            Some(FontError::Truncated)
        );
    }

    #[test]
    fn a_table_running_past_the_end_is_refused() {
        let mut data = tiny(format_12(), 10);
        // The last table's record: a length longer than the whole file.
        let at = 12 + 16 * 4 + 12;
        let longer = data.len() as u32 + 4;
        data[at..at + 4].copy_from_slice(&longer.to_be_bytes());
        assert!(matches!(Font::parse(&data), Err(FontError::PastEnd(_))));
        let mut huge = tiny(format_12(), 10);
        huge[at - 4..at].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(Font::parse(&huge), Err(FontError::PastEnd(_))));
    }

    #[test]
    fn a_bad_checksum_is_refused() {
        let mut data = NOTO_SANS.to_vec();
        let count = usize::from(u16::from_be_bytes([data[4], data[5]]));
        let record = (0..count)
            .map(|i| 12 + 16 * i)
            .find(|&at| &data[at..at + 4] == b"hmtx")
            .unwrap();
        let o = &data[record + 8..record + 12];
        let offset = u32::from_be_bytes([o[0], o[1], o[2], o[3]]) as usize;
        data[offset + 1] ^= 0xFF;
        assert_eq!(
            Font::parse(&data).err(),
            Some(FontError::Checksum("hmtx".into()))
        );
    }

    #[test]
    fn a_cmap_with_neither_format_is_refused() {
        // Format 6 (trimmed table) for 'A' only.
        let mut sub = Vec::new();
        for v in [6u16, 12, 0, 0x41, 1, 1] {
            sub.extend_from_slice(&be16(v));
        }
        assert_eq!(
            Font::parse(&tiny(sub, 1)).err(),
            Some(FontError::NoUnicodeCmap)
        );
    }

    #[test]
    fn a_cmap_subtable_longer_than_its_table_is_refused() {
        let mut sub = format_12();
        sub[15] = 200;
        assert!(Font::parse(&tiny(sub, 10)).is_err());
    }
}
