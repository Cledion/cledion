//! The audit report, and any page of the page writer, as a PDF, written by hand: A4 pages, the
//! two standard Helvetica faces (every PDF reader has them), text in WinAnsi encoding, lines and
//! filled boxes. A line holding a character WinAnsi lacks and Noto Sans has is drawn in Noto Sans
//! Regular, bold or not, and only then is the whole font file embedded, as a composite font with
//! its widths and a ToUnicode map. No dependency, and the same report always gives the same bytes.

use std::collections::BTreeMap;

use crate::font::{noto, Font, NOTO_SANS_NAME};
use crate::page::{Block, Page, Table};
use crate::report::{day, money, per_day, thousands, AuditReport, ReportProcess, METHOD};
use crate::verdict::Decision;

const PAGE_W: f64 = 595.0;
const PAGE_H: f64 = 842.0;
const LEFT: f64 = 56.0;
const RIGHT: f64 = PAGE_W - 56.0;
const TOP: f64 = PAGE_H - 64.0;
const BOTTOM: f64 = 76.0;
/// The height a page holds between its top and bottom margins.
const PAGE_ROOM: f64 = TOP - BOTTOM;
/// A section heading's height: the space above it, its line and the space below.
const HEADING_ROOM: f64 = 38.0;
/// The least a heading reserves: itself and one line after it.
const HEADING_MIN: f64 = 48.0;
/// The room a sub-heading reserves: itself and a line after it.
const SUB_ROOM: f64 = 36.0;

type Rgb = (f64, f64, f64);
const INK: Rgb = (0.090, 0.125, 0.200);
const SUB: Rgb = (0.357, 0.392, 0.447);
const QUIET: Rgb = (0.435, 0.467, 0.522);
const HAIRLINE: Rgb = (0.894, 0.882, 0.867);
const PAPER: Rgb = (0.961, 0.953, 0.949);
const GREEN: Rgb = (0.184, 0.561, 0.357);
const GOLD: Rgb = (0.722, 0.537, 0.122);
const RUST: Rgb = (0.706, 0.267, 0.235);

/// Advance widths (per 1,000 units of the font size) of Helvetica and Helvetica-Bold for the
/// printable ASCII characters, from Adobe's core font metrics.
const REGULAR: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
const BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

/// Whether the PDF's fonts can show every character of `s`.
pub fn shows(s: &str) -> bool {
    match noto_for(s) {
        // A Noto Sans line draws an invisible character as `?`, the soft hyphen (in WinAnsi) too.
        Some(f) => s
            .chars()
            .all(|c| !invisible(c) && (c == '?' || win_ansi(c) != b'?' || noto_only(f, c))),
        None => s.chars().all(|c| c == '?' || win_ansi(c) != b'?'),
    }
}

/// Unicode 16.0.0's `Default_Ignorable_Code_Point` set, from `DerivedCoreProperties.txt`, as
/// inclusive ranges, merged where they touch.
const DEFAULT_IGNORABLE: [(char, char); 17] = [
    ('\u{00AD}', '\u{00AD}'),
    ('\u{034F}', '\u{034F}'),
    ('\u{061C}', '\u{061C}'),
    ('\u{115F}', '\u{1160}'),
    ('\u{17B4}', '\u{17B5}'),
    ('\u{180B}', '\u{180F}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{202A}', '\u{202E}'),
    ('\u{2060}', '\u{206F}'),
    ('\u{3164}', '\u{3164}'),
    ('\u{FE00}', '\u{FE0F}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFA0}', '\u{FFA0}'),
    ('\u{FFF0}', '\u{FFF8}'),
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{E0000}', '\u{E0FFF}'),
];

/// Characters that draw nothing or change how the text around them reads: Unicode's default
/// ignorables (zero-width spaces, bidi controls, variation selectors, Hangul fillers, tags),
/// controls (Cc), the other format characters (Cf), the line and paragraph separators (Zl, Zp),
/// and U+FFFC and U+FFFD. Noto Sans has glyphs for some of them, often empty ones; they count as
/// missing from it, so a name holding one keeps its stand-in rather than looking like another name.
pub(crate) fn invisible(c: char) -> bool {
    c.is_control()
        || DEFAULT_IGNORABLE
            .iter()
            .any(|&(first, last)| (first..=last).contains(&c))
        || matches!(
            c,
            '\u{0600}'..='\u{0605}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{2028}'..='\u{2029}'
                | '\u{FFF9}'..='\u{FFFD}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
        )
}

/// The glyph Noto Sans draws `c` with, if it has one and `c` is not [`invisible`].
fn noto_has(f: &Font, c: char) -> Option<u16> {
    if invisible(c) {
        None
    } else {
        f.glyph(c)
    }
}

/// Whether `c` needs Noto Sans and the font draws it: WinAnsi lacks it and Noto Sans has it.
fn noto_only(f: &Font, c: char) -> bool {
    win_ansi(c) == b'?' && c != '?' && noto_has(f, c).is_some()
}

/// Noto Sans, when `s` holds a character only it draws; else `None`, and `s` is drawn in
/// Helvetica as before.
fn noto_for(s: &str) -> Option<&'static Font<'static>> {
    let f = noto()?;
    s.chars().any(|c| noto_only(f, c)).then_some(f)
}

/// The glyph Noto Sans draws `c` with, and the character that glyph is: `c`, else WinAnsi's
/// ASCII stand-in for it, else `?`.
fn noto_glyph(f: &Font, c: char) -> (u16, char) {
    if let Some(g) = noto_has(f, c) {
        return (g, c);
    }
    let ascii = win_ansi(c) as char;
    match noto_has(f, ascii) {
        Some(g) => (g, ascii),
        None => (f.glyph('?').unwrap_or(0), '?'),
    }
}

/// The WinAnsi byte for a character; `?` for what the encoding lacks.
fn win_ansi(c: char) -> u8 {
    match c {
        ' '..='~' => c as u8,
        '\u{a0}'..='\u{ff}' => c as u32 as u8,
        '€' => 0x80,
        '‚' => 0x82,
        '„' => 0x84,
        '…' => 0x85,
        '‘' => 0x91,
        '’' => 0x92,
        '“' => 0x93,
        '”' => 0x94,
        '•' => 0x95,
        '–' => 0x96,
        '—' => 0x97,
        '™' => 0x99,
        '\u{2212}' => b'-',
        '\u{2192}' => b'>',
        _ => b'?',
    }
}

fn width_of(byte: u8, bold: bool) -> f64 {
    let table = if bold { &BOLD } else { &REGULAR };
    let w = match byte {
        32..=126 => table[(byte - 32) as usize],
        0x85 | 0x97 => 1000,
        0xb7 => 278,
        0xd7 => 584,
        _ => 556,
    };
    f64::from(w)
}

/// A character's width per 1,000 units of the font size: in Noto Sans when it is given, else in
/// Helvetica.
fn units(c: char, bold: bool, noto: Option<&Font>) -> f64 {
    match noto {
        Some(f) => f.advance(noto_glyph(f, c).0),
        None => width_of(win_ansi(c), bold),
    }
}

fn text_width(s: &str, size: f64, bold: bool) -> f64 {
    let noto = noto_for(s);
    s.chars().map(|c| units(c, bold, noto)).sum::<f64>() * size / 1000.0
}

/// Breaks text into lines no wider than `width`; a word longer than a line is cut.
fn wrap(s: &str, size: f64, bold: bool, width: f64) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in s.split_whitespace() {
        let candidate = if line.is_empty() {
            word.to_string()
        } else {
            format!("{line} {word}")
        };
        if text_width(&candidate, size, bold) <= width {
            line = candidate;
            continue;
        }
        if !line.is_empty() {
            lines.push(std::mem::take(&mut line));
        }
        // Measured as it grows, so a long word costs its length, not its length cubed. A piece of
        // a word Noto Sans draws may hold only WinAnsi and be drawn in Helvetica: each character
        // counts at the wider of its two widths.
        let font = noto_for(word);
        let mut piece = String::new();
        let mut piece_width = 0.0;
        for c in word.chars() {
            let w = units(c, bold, None).max(units(c, bold, font)) * size / 1000.0;
            if !piece.is_empty() && piece_width + w > width {
                lines.push(std::mem::take(&mut piece));
                piece_width = 0.0;
            }
            piece.push(c);
            piece_width += w;
        }
        line = piece;
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// Shortens text to `width`, ending in "...".
fn fit(s: &str, size: f64, bold: bool, width: f64) -> String {
    if text_width(s, size, bold) <= width {
        return s.to_string();
    }
    let mut out: String = s.to_string();
    while !out.is_empty() && text_width(&format!("{out}..."), size, bold) > width {
        out.pop();
    }
    format!("{}...", out.trim_end())
}

fn num(x: f64) -> String {
    let s = format!("{x:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" {
        "0".into()
    } else {
        s.to_string()
    }
}

struct Doc {
    pages: Vec<Vec<u8>>,
    cur: Vec<u8>,
    y: f64,
    /// Each Noto Sans glyph drawn, with the character it shows, for the widths and ToUnicode map.
    glyphs: BTreeMap<u16, char>,
}

impl Doc {
    fn new() -> Self {
        Doc {
            pages: Vec::new(),
            cur: Vec::new(),
            y: TOP,
            glyphs: BTreeMap::new(),
        }
    }

    fn new_page(&mut self) {
        self.pages.push(std::mem::take(&mut self.cur));
        self.y = TOP;
    }

    /// Starts a new page unless `height` still fits on this one.
    fn room(&mut self, height: f64) {
        if self.y - height < BOTTOM && self.y < TOP {
            self.new_page();
        }
    }

    fn text(&mut self, x: f64, y: f64, size: f64, bold: bool, color: Rgb, s: &str) {
        let noto = noto_for(s);
        let font = match (noto, bold) {
            (Some(_), _) => "F3",
            (None, true) => "F2",
            (None, false) => "F1",
        };
        let mut b = format!(
            "BT {} {} {} rg /{font} {} Tf {} {} Td ",
            num(color.0),
            num(color.1),
            num(color.2),
            num(size),
            num(x),
            num(y)
        )
        .into_bytes();
        match noto {
            Some(f) => {
                b.push(b'<');
                for c in s.chars() {
                    let (g, shown) = noto_glyph(f, c);
                    // The first character drawn with a glyph is the one it maps back to. That is
                    // exact while no two characters share a glyph, which holds for Noto Sans
                    // 2.015; a font that shares glyphs would map one of them back wrongly.
                    self.glyphs.entry(g).or_insert(shown);
                    b.extend_from_slice(format!("{g:04X}").as_bytes());
                }
                b.extend_from_slice(b"> Tj ET\n");
            }
            None => {
                b.push(b'(');
                for c in s.chars() {
                    let byte = win_ansi(c);
                    if matches!(byte, b'(' | b')' | b'\\') {
                        b.push(b'\\');
                    }
                    b.push(byte);
                }
                b.extend_from_slice(b") Tj ET\n");
            }
        }
        self.cur.extend_from_slice(&b);
    }

    fn text_right(&mut self, right: f64, y: f64, size: f64, bold: bool, color: Rgb, s: &str) {
        let x = right - text_width(s, size, bold);
        self.text(x, y, size, bold, color, s);
    }

    fn rule(&mut self, y: f64) {
        self.cur.extend_from_slice(
            format!(
                "{} {} {} RG 0.6 w {} {} m {} {} l S\n",
                num(HAIRLINE.0),
                num(HAIRLINE.1),
                num(HAIRLINE.2),
                num(LEFT),
                num(y),
                num(RIGHT),
                num(y)
            )
            .as_bytes(),
        );
    }

    fn fill(&mut self, x: f64, y: f64, w: f64, h: f64, color: Rgb) {
        self.cur.extend_from_slice(
            format!(
                "{} {} {} rg {} {} {} {} re f\n",
                num(color.0),
                num(color.1),
                num(color.2),
                num(x),
                num(y),
                num(w),
                num(h)
            )
            .as_bytes(),
        );
    }

    /// A wrapped paragraph from the left margin; moves down past it.
    fn para(&mut self, s: &str, size: f64, bold: bool, color: Rgb, leading: f64) {
        for line in wrap(s, size, bold, RIGHT - LEFT) {
            self.room(leading);
            self.y -= leading;
            self.text(LEFT, self.y, size, bold, color, &line);
        }
    }

    fn heading(&mut self, s: &str) {
        self.heading_before(s, 0.0);
    }

    /// A heading kept on one page with the `first` points its first block reserves, when the two
    /// fit on a page.
    fn heading_before(&mut self, s: &str, first: f64) {
        let both = HEADING_ROOM + first;
        self.room(if both > HEADING_MIN && both <= PAGE_ROOM {
            both
        } else {
            HEADING_MIN
        });
        self.y -= 30.0;
        self.text(LEFT, self.y, 13.0, true, INK, s);
        self.y -= 8.0;
    }

    /// Closes the document, with `head` and the page number at the foot of every page.
    fn finish(mut self, head: &str) -> Vec<u8> {
        if !self.cur.is_empty() || self.pages.is_empty() {
            self.pages.push(std::mem::take(&mut self.cur));
        }
        let n = self.pages.len();
        let mut pages = std::mem::take(&mut self.pages);
        for (i, page) in pages.iter_mut().enumerate() {
            let mut d = Doc::new();
            d.text(
                LEFT,
                40.0,
                8.0,
                false,
                QUIET,
                &fit(head, 8.0, false, RIGHT - LEFT - 80.0),
            );
            d.text_right(
                RIGHT,
                40.0,
                8.0,
                false,
                QUIET,
                &format!("Page {} of {n}", i + 1),
            );
            page.extend_from_slice(&d.cur);
            for (g, c) in d.glyphs {
                self.glyphs.entry(g).or_insert(c);
            }
        }
        assemble(&pages, &self.glyphs)
    }
}

/// The ToUnicode map: each glyph drawn to the character it shows, so the text can be copied and
/// searched.
fn to_unicode(glyphs: &BTreeMap<u16, char>) -> Vec<u8> {
    let mut s = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << \
         /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /Adobe-Identity-UCS \
         def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
    );
    let pairs: Vec<(&u16, &char)> = glyphs.iter().collect();
    // The format allows at most 100 entries in a block.
    for block in pairs.chunks(100) {
        s.push_str(&format!("{} beginbfchar\n", block.len()));
        for (g, c) in block {
            let utf16: String = c
                .encode_utf16(&mut [0; 2])
                .iter()
                .map(|u| format!("{u:04X}"))
                .collect();
            s.push_str(&format!("<{g:04X}> <{utf16}>\n"));
        }
        s.push_str("endbfchar\n");
    }
    s.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend");
    s.into_bytes()
}

/// A stream object's body: its dictionary with `/Length`, then the bytes.
fn stream(dict: &str, bytes: &[u8]) -> Vec<u8> {
    let mut body = format!("<< /Length {}{dict} >>\nstream\n", bytes.len()).into_bytes();
    body.extend_from_slice(bytes);
    body.extend_from_slice(b"\nendstream");
    body
}

/// The five objects of Noto Sans as a composite font, numbered from `n`: the Type0 font, its
/// CIDFontType2 descendant (glyph ids as CIDs), the descriptor, the whole font file and the
/// ToUnicode map.
fn noto_objects(f: &Font, glyphs: &BTreeMap<u16, char>, n: usize) -> [Vec<u8>; 5] {
    let widths: Vec<String> = glyphs
        .keys()
        .map(|g| format!("{g} [{}]", num(f.advance(*g))))
        .collect();
    let [x0, y0, x1, y1] = f.bbox.map(|v| num(f.per_mille(v)));
    let ascent = num(f.per_mille(f.ascender));
    [
        format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /{NOTO_SANS_NAME} /Encoding /Identity-H \
             /DescendantFonts [{} 0 R] /ToUnicode {} 0 R >>",
            n + 1,
            n + 4
        )
        .into_bytes(),
        format!(
            "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{NOTO_SANS_NAME} /CIDSystemInfo << \
             /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {} 0 R \
             /CIDToGIDMap /Identity /W [{}] >>",
            n + 2,
            widths.join(" ")
        )
        .into_bytes(),
        // The tables read hold no cap height or stem width: the ascender stands for the first,
        // and 80 is the usual placeholder for the second; viewers draw from the font file.
        format!(
            "<< /Type /FontDescriptor /FontName /{NOTO_SANS_NAME} /Flags 32 /FontBBox [{x0} {y0} \
             {x1} {y1}] /ItalicAngle 0 /Ascent {ascent} /Descent {} /CapHeight {ascent} /StemV 80 \
             /FontFile2 {} 0 R >>",
            num(f.per_mille(f.descender)),
            n + 3
        )
        .into_bytes(),
        stream(&format!(" /Length1 {}", f.data.len()), f.data),
        stream("", &to_unicode(glyphs)),
    ]
}

fn assemble(pages: &[Vec<u8>], glyphs: &BTreeMap<u16, char>) -> Vec<u8> {
    let mut out: Vec<u8> = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets: Vec<usize> = Vec::new();
    let font_at = 6 + 2 * pages.len();
    let font = noto()
        .filter(|_| !glyphs.is_empty())
        .map(|f| noto_objects(f, glyphs, font_at));
    let f3 = if font.is_some() {
        format!(" /F3 {font_at} 0 R")
    } else {
        String::new()
    };
    let total = 5 + 2 * pages.len() + font.as_ref().map_or(0, |objects| objects.len());
    let obj = |out: &mut Vec<u8>, offsets: &mut Vec<usize>, body: &[u8]| {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", offsets.len()).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    };
    let kids: Vec<String> = (0..pages.len())
        .map(|i| format!("{} 0 R", 6 + 2 * i))
        .collect();
    obj(&mut out, &mut offsets, b"<< /Type /Catalog /Pages 2 0 R >>");
    obj(
        &mut out,
        &mut offsets,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            pages.len()
        )
        .as_bytes(),
    );
    obj(
        &mut out,
        &mut offsets,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
    );
    obj(
        &mut out,
        &mut offsets,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
    );
    obj(
        &mut out,
        &mut offsets,
        b"<< /Title (AI process audit) /Producer (Cledion) >>",
    );
    for (i, content) in pages.iter().enumerate() {
        obj(
            &mut out,
            &mut offsets,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources << /Font << /F1 3 0 R /F2 4 0 R{f3} >> >> /Contents {} 0 R >>",
                num(PAGE_W),
                num(PAGE_H),
                7 + 2 * i
            )
            .as_bytes(),
        );
        obj(&mut out, &mut offsets, &stream("", content));
    }
    for body in font.into_iter().flatten() {
        obj(&mut out, &mut offsets, &body);
    }
    debug_assert_eq!(offsets.len(), total);
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", total + 1).as_bytes());
    for o in &offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            total + 1
        )
        .as_bytes(),
    );
    out
}

fn decision_color(d: Decision) -> Rgb {
    match d {
        Decision::Now => GREEN,
        Decision::Close => GOLD,
        Decision::NotYet => SUB,
    }
}

fn status(p: &ReportProcess) -> (String, Rgb) {
    match &p.verdict {
        Some(v) => (v.decision.title().to_string(), decision_color(v.decision)),
        None if p.test_set.is_some() => ("Test set frozen".into(), QUIET),
        None if p.card_status.as_deref() == Some("confirmed") => ("Card confirmed".into(), QUIET),
        None => ("Not scored".into(), QUIET),
    }
}

pub fn render_pdf(r: &AuditReport) -> Vec<u8> {
    let mut d = Doc::new();

    d.y -= 8.0;
    d.text(LEFT, d.y, 24.0, true, INK, "AI process audit");
    d.y -= 20.0;
    let sources = if r.sources.is_empty() {
        "no source".to_string()
    } else {
        r.sources.join(", ")
    };
    let meta = format!(
        "{} · {} · {} model calls from {}",
        r.workspace,
        day(&r.generated_at),
        thousands(r.traces),
        sources
    );
    d.text(
        LEFT,
        d.y,
        9.5,
        false,
        QUIET,
        &fit(&meta, 9.5, false, RIGHT - LEFT),
    );
    d.y -= 8.0;
    d.para(&r.lead, 12.5, false, INK, 18.0);

    // Four stat boxes.
    d.y -= 18.0;
    let gap = 10.0;
    let w = (RIGHT - LEFT - 3.0 * gap) / 4.0;
    let h = 60.0;
    let stats = [
        (r.processes.len().to_string(), "AI processes"),
        (
            r.monthly_cost_usd.map(money).unwrap_or_else(|| "-".into()),
            "a month today",
        ),
        (
            format!("{} · {} · {}", r.now, r.close, r.not_yet),
            "now · close · not yet",
        ),
        (money(r.saving_now_usd_month), "a month saved by moving now"),
    ];
    for (i, (value, caption)) in stats.iter().enumerate() {
        let x = LEFT + i as f64 * (w + gap);
        d.fill(x, d.y - h, w, h, PAPER);
        d.text(
            x + 10.0,
            d.y - 24.0,
            15.0,
            true,
            INK,
            &fit(value, 15.0, true, w - 20.0),
        );
        for (j, line) in wrap(caption, 8.0, false, w - 20.0)
            .iter()
            .take(2)
            .enumerate()
        {
            d.text(
                x + 10.0,
                d.y - 40.0 - j as f64 * 10.0,
                8.0,
                false,
                SUB,
                line,
            );
        }
    }
    d.y -= h;

    // The table of processes.
    d.heading("Processes");
    let col_calls = LEFT + 205.0;
    let col_model = LEFT + 218.0;
    let col_month = LEFT + 375.0;
    let col_verdict = LEFT + 386.0;
    let header = |d: &mut Doc| {
        d.y -= 14.0;
        d.text(LEFT, d.y, 8.0, false, SUB, "Process");
        d.text_right(col_calls, d.y, 8.0, false, SUB, "Calls a day");
        d.text(col_model, d.y, 8.0, false, SUB, "Model");
        d.text_right(col_month, d.y, 8.0, false, SUB, "A month");
        d.text(col_verdict, d.y, 8.0, false, SUB, "Verdict");
        d.text_right(RIGHT, d.y, 8.0, false, SUB, "Saving a month");
        d.y -= 6.0;
        d.rule(d.y);
    };
    header(&mut d);
    for p in &r.processes {
        if d.y - 20.0 < BOTTOM {
            d.new_page();
            header(&mut d);
        }
        d.y -= 14.0;
        d.text(
            LEFT,
            d.y,
            9.0,
            false,
            INK,
            &fit(&p.label, 9.0, false, 140.0),
        );
        d.text_right(
            col_calls,
            d.y,
            9.0,
            false,
            INK,
            &per_day(p.requests_per_day),
        );
        d.text(
            col_model,
            d.y,
            9.0,
            false,
            INK,
            &fit(p.model.as_deref().unwrap_or("-"), 9.0, false, 105.0),
        );
        d.text_right(
            col_month,
            d.y,
            9.0,
            false,
            INK,
            &p.monthly_cost_usd.map(money).unwrap_or_else(|| "-".into()),
        );
        let (s, color) = status(p);
        d.text(col_verdict, d.y, 9.0, p.verdict.is_some(), color, &s);
        let saving = p
            .verdict
            .as_ref()
            .and_then(|v| v.economics)
            .map(|e| money(e.saving_usd_month))
            .unwrap_or_else(|| "-".into());
        d.text_right(RIGHT, d.y, 9.0, false, INK, &saving);
        d.y -= 6.0;
        d.rule(d.y);
    }

    // One block per scored process, kept on one page when it fits.
    let scored: Vec<&ReportProcess> = r.processes.iter().filter(|p| p.verdict.is_some()).collect();
    if !scored.is_empty() {
        d.heading("Verdicts");
        let label_w = 84.0;
        let value_w = RIGHT - LEFT - label_w - 8.0;
        for p in scored {
            let Some(v) = &p.verdict else { continue };
            let wrapped: Vec<(String, Vec<String>)> = v
                .facts
                .iter()
                .map(|f| (f.label.clone(), wrap(&f.value, 9.0, false, value_w)))
                .collect();
            let height = 34.0
                + wrapped
                    .iter()
                    .map(|(_, l)| l.len() as f64 * 12.5 + 3.0)
                    .sum::<f64>();
            if d.y - height < BOTTOM && height < TOP - BOTTOM {
                d.new_page();
            }
            d.y -= 22.0;
            d.text(
                LEFT,
                d.y,
                11.0,
                true,
                INK,
                &fit(&p.label, 11.0, true, 360.0),
            );
            d.text_right(
                RIGHT,
                d.y,
                11.0,
                true,
                decision_color(v.decision),
                v.decision.title(),
            );
            d.y -= 4.0;
            for (label, lines) in wrapped {
                let color = if label == "Check" { RUST } else { INK };
                for (i, line) in lines.iter().enumerate() {
                    d.room(12.5);
                    d.y -= 12.5;
                    if i == 0 {
                        d.text(LEFT, d.y, 9.0, false, SUB, &label);
                    }
                    d.text(LEFT + label_w + 8.0, d.y, 9.0, false, color, line);
                }
                d.y -= 3.0;
            }
            d.y -= 6.0;
            d.rule(d.y);
        }
    }

    d.heading("How to read this");
    for m in METHOD {
        d.para(m, 9.0, false, SUB, 12.5);
        d.y -= 6.0;
    }
    d.y -= 6.0;
    d.para(
        &format!(
            "Made with Cledion on {} from traces read on this computer. It holds counts, costs and scores only: no case, prompt or person.",
            day(&r.generated_at)
        ),
        8.0,
        false,
        QUIET,
        11.0,
    );

    d.finish(&format!("AI process audit · {}", r.workspace))
}

/// The room a table reserves before its head: the head, its rule and the first row, when they fit
/// in `limit`; else the head and the row's first line.
fn table_room(t: &Table, limit: f64) -> f64 {
    let first = t
        .rows
        .first()
        .map_or(0, |r| wrap(&r.join(" · "), 8.5, false, RIGHT - LEFT).len());
    let header = 4.0 + wrap(&t.head.join(" · "), 8.0, true, RIGHT - LEFT).len() as f64 * 11.0 + 3.0;
    // A first row taller than the room splits anyway: then keep only its first line with the head.
    let whole = header + first as f64 * 11.5;
    if whole <= limit {
        whole
    } else {
        header + 11.5
    }
}

/// The room a section's first block reserves under its heading, so that the heading, a table's
/// head and its first row's first line are never parted.
fn first_block_room(b: &Block) -> f64 {
    match b {
        Block::Para(_) => 12.5,
        Block::Sub(_) => SUB_ROOM,
        Block::Table(t) => table_room(t, PAGE_ROOM - HEADING_ROOM),
    }
}

/// A table as lines: the head in bold, then each row with its cells joined. `limit` is the most
/// it reserves before its head: less under a heading, which shares the page with it.
fn table(d: &mut Doc, t: &Table, limit: f64) {
    let head = t.head.join(" · ");
    d.room(table_room(t, limit));
    d.y -= 4.0;
    d.para(&head, 8.0, true, SUB, 11.0);
    d.y -= 3.0;
    d.rule(d.y);
    for row in &t.rows {
        d.para(&row.join(" · "), 8.5, false, INK, 11.5);
        d.y -= 2.0;
    }
    d.y -= 4.0;
}

/// The page writer's page as a PDF: the same sections, paragraphs and tables as its HTML.
pub fn render_page(page: &Page) -> Vec<u8> {
    let mut d = Doc::new();
    for line in wrap(&page.title, 20.0, true, RIGHT - LEFT) {
        d.room(26.0);
        d.y -= 26.0;
        d.text(LEFT, d.y, 20.0, true, INK, &line);
    }
    d.y -= 4.0;
    d.para(&page.meta, 9.0, false, QUIET, 12.0);
    for s in &page.sections {
        d.heading_before(&s.title, s.blocks.first().map_or(0.0, first_block_room));
        for (i, b) in s.blocks.iter().enumerate() {
            match b {
                Block::Para(text) => {
                    d.para(text, 9.0, false, INK, 12.5);
                    d.y -= 3.0;
                }
                Block::Sub(text) => {
                    d.room(SUB_ROOM);
                    d.y -= 8.0;
                    d.para(text, 9.5, true, INK, 13.0);
                }
                Block::Table(t) if i == 0 => table(&mut d, t, PAGE_ROOM - HEADING_ROOM),
                Block::Table(t) => table(&mut d, t, PAGE_ROOM),
            }
        }
    }
    d.y -= 10.0;
    d.para(&page.footer, 8.0, false, QUIET, 11.0);
    d.finish(&page.title)
}

/// The text of each page: the content stream each `/Type /Page` object names. For tests, which
/// read a page as a viewer would rather than search the file's bytes.
#[doc(hidden)]
pub fn page_texts(pdf: &[u8]) -> Vec<Vec<u8>> {
    let find = |needle: &[u8], from: usize| {
        pdf.get(from..)?
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|i| i + from)
    };
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(page) = find(b"/Type /Page ", at) {
        at = page + 1;
        let Some(contents) = find(b"/Contents ", page) else {
            break;
        };
        let number: String = pdf[contents + 10..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .map(|b| *b as char)
            .collect();
        let Some(obj) = find(format!("\n{number} 0 obj\n").as_bytes(), 0) else {
            continue;
        };
        let (Some(start), Some(end)) = (find(b"stream\n", obj), find(b"endstream", obj)) else {
            continue;
        };
        if start < end {
            out.push(pdf[start + 7..end].to_vec());
        }
    }
    out
}

/// The text a reader takes from the PDF: each text run of its pages on a line, a hex run read
/// through the ToUnicode map, and the hex runs alone.
#[cfg(test)]
pub(crate) fn shown_text(pdf: &[u8]) -> (String, Vec<String>) {
    let mut map: Vec<(String, String)> = Vec::new();
    let mut rest = pdf;
    while let Some(at) = rest.windows(12).position(|w| w == b"beginbfchar\n") {
        rest = &rest[at + 12..];
        let end = rest.windows(9).position(|w| w == b"endbfchar").unwrap();
        for line in String::from_utf8_lossy(&rest[..end]).lines() {
            let (gid, utf16) = line.split_once(' ').unwrap();
            let units: Vec<u16> = utf16
                .trim_matches(|c| c == '<' || c == '>')
                .as_bytes()
                .chunks(4)
                .map(|h| u16::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap())
                .collect();
            let text: String = char::decode_utf16(units).map(|c| c.unwrap()).collect();
            map.push((gid.trim_matches(|c| c == '<' || c == '>').to_owned(), text));
        }
    }
    let mut all = String::new();
    let mut hex = Vec::new();
    for page in page_texts(pdf) {
        let mut i = 0;
        while let Some(at) = page[i..].windows(3).position(|w| w == b"Td ") {
            i += at + 3;
            match page[i] {
                b'<' => {
                    let end = i + page[i..].iter().position(|b| *b == b'>').unwrap();
                    let run: String = page[i + 1..end]
                        .chunks(4)
                        .map(|g| {
                            let g = std::str::from_utf8(g).unwrap();
                            map.iter().find(|(k, _)| k == g).unwrap().1.clone()
                        })
                        .collect();
                    all.push_str(&run);
                    hex.push(run);
                    i = end;
                }
                _ => {
                    let mut j = i + 1;
                    while page[j] != b')' {
                        if page[j] == b'\\' {
                            j += 1;
                        }
                        all.push(page[j] as char);
                        j += 1;
                    }
                    i = j;
                }
            }
            all.push('\n');
        }
    }
    (all, hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// Whether one page of `pdf` shows both `a` and `b`.
    fn same_page(pdf: &[u8], a: &[u8], b: &[u8]) -> bool {
        page_texts(pdf).iter().any(|p| has(p, a) && has(p, b))
    }

    /// A page of `n` paragraphs in a first section, then a second section opening on `t`.
    fn two_sections(n: usize, t: Table) -> Page {
        Page {
            title: "Title".into(),
            meta: "Meta".into(),
            sections: vec![
                crate::page::Section {
                    title: "Firsthead".into(),
                    blocks: (0..n).map(|_| Block::Para("Filler".into())).collect(),
                },
                crate::page::Section {
                    title: "Secondhead".into(),
                    blocks: vec![Block::Table(t)],
                },
            ],
            footer: "Footer".into(),
        }
    }

    #[test]
    fn wrapping_respects_the_width() {
        let lines = wrap(
            "the quick brown fox jumps over the lazy dog",
            10.0,
            false,
            80.0,
        );
        assert!(lines.len() > 1);
        for l in &lines {
            assert!(text_width(l, 10.0, false) <= 80.0, "{l}");
        }
        assert_eq!(wrap("", 10.0, false, 80.0), Vec::<String>::new());
        let long = wrap(&"x".repeat(200), 10.0, false, 80.0);
        assert!(long.iter().all(|l| text_width(l, 10.0, false) <= 80.0));
        assert_eq!(fit("short", 9.0, false, 100.0), "short");
        assert!(fit(&"long ".repeat(40), 9.0, false, 100.0).ends_with("..."));
    }

    #[test]
    fn a_tables_header_starts_on_the_page_of_its_first_row() {
        let mut t = Table::new(&["Headcell"], &[false]);
        t.row(vec!["Rowcell".into()]);
        let mut d = Doc::new();
        d.y = BOTTOM + 20.0;
        table(&mut d, &t, PAGE_ROOM);
        let page = |b: &[u8], n: &str| b.windows(n.len()).any(|w| w == n.as_bytes());
        assert_eq!(d.pages.len(), 1);
        assert!(!page(&d.pages[0], "Headcell"));
        assert!(page(&d.cur, "Headcell") && page(&d.cur, "Rowcell"));
    }

    #[test]
    fn a_row_taller_than_a_page_does_not_move_its_header_to_the_next_page() {
        let mut t = Table::new(&["Headcell"], &[false]);
        t.row(vec!["word ".repeat(2_000)]);
        let mut d = Doc::new();
        d.y = TOP - 100.0;
        table(&mut d, &t, PAGE_ROOM);
        let page = |b: &[u8], n: &str| b.windows(n.len()).any(|w| w == n.as_bytes());
        assert!(!d.pages.is_empty(), "the row runs onto a second page");
        assert!(
            page(&d.pages[0], "Headcell"),
            "the header fits on the first page"
        );
    }

    #[test]
    fn a_section_heading_stays_with_its_first_block() {
        for n in 0..60 {
            let mut t = Table::new(&["Headcell"], &[false]);
            t.row(vec!["Rowcell".into()]);
            let pdf = render_page(&two_sections(n, t));
            assert!(
                same_page(&pdf, b"Secondhead", b"Headcell"),
                "{n} paragraphs: the heading was left at the foot of a page"
            );
        }
    }

    #[test]
    fn a_heading_stays_with_a_first_row_that_nearly_fills_a_page() {
        let row = "W".repeat(3_480);
        assert_eq!(wrap(&row, 8.5, false, RIGHT - LEFT).len(), 58);
        for n in 0..60 {
            let mut t = Table::new(&["Headcell"], &[false]);
            t.row(vec![row.clone()]);
            let pdf = render_page(&two_sections(n, t));
            assert!(
                same_page(&pdf, b"Secondhead", b"Headcell"),
                "{n} paragraphs: the heading was left at the foot of a page"
            );
            assert!(
                same_page(&pdf, b"Headcell", b"WWWWWWWWWW"),
                "{n} paragraphs: the row's first line left its table's head"
            );
        }
    }

    #[test]
    fn a_long_word_is_cut_at_the_line_width() {
        let lines = wrap(&"q".repeat(8_000), 9.0, false, RIGHT - LEFT);
        assert!(lines.len() > 50);
        assert!(lines
            .iter()
            .all(|l| text_width(l, 9.0, false) <= RIGHT - LEFT));
        assert_eq!(lines.concat(), "q".repeat(8_000));
    }

    #[test]
    fn text_is_escaped_and_encoded() {
        let mut d = Doc::new();
        d.text(0.0, 0.0, 9.0, false, INK, "a (b) \\ € ü − 中");
        let s = d.cur;
        assert!(s.windows(4).any(|w| w == b"\\(b\\"));
        assert!(s.contains(&0x80));
        assert!(s.contains(&0xfc));
        assert!(s.windows(3).any(|w| w == b"- ?"));
    }

    #[test]
    fn a_line_noto_sans_shows_is_drawn_in_it_and_mapped_back_to_unicode() {
        let f = noto().unwrap();
        let mut d = Doc::new();
        d.text(0.0, 0.0, 9.0, true, INK, "Τιμή ł (x)");
        let tau = f.glyph('Τ').unwrap();
        assert!(has(
            &d.cur,
            format!("/F3 9 Tf 0 0 Td <{tau:04X}").as_bytes()
        ));
        assert!(!has(&d.cur, b"(x)"), "the whole line is in the one font");
        let pdf = d.finish("Head");
        for needle in [
            "/Subtype /Type0 /BaseFont /NotoSans-Regular /Encoding /Identity-H".to_owned(),
            "/Subtype /CIDFontType2".to_owned(),
            "/CIDToGIDMap /Identity".to_owned(),
            format!("/F3 {} 0 R", 6 + 2),
            format!("/Length1 {}", crate::font::NOTO_SANS.len()),
            format!("<{tau:04X}> <03A4>"),
            format!("<{:04X}> <0142>", f.glyph('ł').unwrap()),
            format!("{tau} [{}]", num(f.advance(tau))),
        ] {
            assert!(has(&pdf, needle.as_bytes()), "{needle}");
        }
        assert!(has(&pdf, crate::font::NOTO_SANS));
        xref_points_at_every_object(&pdf, 5 + 2 + 5);
    }

    #[test]
    fn an_arrow_on_a_noto_sans_line_is_drawn_as_its_winansi_stand_in() {
        let f = noto().unwrap();
        assert_eq!(
            f.glyph('→'),
            None,
            "the one WinAnsi character Noto Sans lacks"
        );
        let mut d = Doc::new();
        d.text(0.0, 0.0, 9.0, false, INK, "Ж→");
        let (zhe, gt) = (f.glyph('Ж').unwrap(), f.glyph('>').unwrap());
        assert!(has(&d.cur, format!("<{zhe:04X}{gt:04X}> Tj").as_bytes()));
        assert_eq!(d.glyphs.get(&gt), Some(&'>'));
    }

    #[test]
    fn invisible_characters_count_as_missing_from_noto_sans() {
        let f = noto().unwrap();
        for c in [
            '\u{0}', '\r', '\u{AD}', '\u{200B}', '\u{202E}', '\u{2028}', '\u{2066}',
        ] {
            assert!(invisible(c) && noto_has(f, c).is_none(), "{c:?}");
        }
        for c in ['\u{FEFF}', '\u{FFFC}', '\u{FFFD}', '\u{034F}'] {
            assert!(f.glyph(c).is_some() && noto_has(f, c).is_none(), "{c:?}");
        }
        for c in ['A', 'ł', 'Ω', 'Ж', ' ', '\u{A0}', '-'] {
            assert!(!invisible(c), "{c:?}");
        }
        assert!(noto_for("Τ\u{200B}").is_some() && noto_for("a\u{202E}b").is_none());
        let mut d = Doc::new();
        d.text(0.0, 0.0, 9.0, false, INK, "Ж\u{202E}");
        let (zhe, q) = (f.glyph('Ж').unwrap(), f.glyph('?').unwrap());
        assert!(has(&d.cur, format!("<{zhe:04X}{q:04X}> Tj").as_bytes()));
    }

    #[test]
    fn default_ignorable_characters_count_as_invisible() {
        let f = noto().unwrap();
        for c in [
            '\u{FE00}',
            '\u{FE0F}',
            '\u{E0100}',
            '\u{E01EF}',
            '\u{180B}',
            '\u{180F}',
            '\u{115F}',
            '\u{1160}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{17B4}',
            '\u{2065}',
            '\u{E0000}',
            '\u{E0FFF}',
        ] {
            assert!(invisible(c) && noto_has(f, c).is_none(), "{c:?}");
        }
        assert!(
            f.glyph('\u{FE00}').is_some(),
            "Noto Sans maps VS-1 to an empty glyph"
        );
        for c in ['\u{17B3}', '\u{180A}', '\u{3165}', '\u{FE10}', '\u{E1000}'] {
            assert!(!invisible(c), "{c:?}");
        }
        assert!(
            shows("Proc\u{AD}abc"),
            "a soft hyphen in WinAnsi is drawn as before"
        );
        assert!(
            !shows("Σ\u{AD}abc"),
            "a soft hyphen on a Noto Sans line has no glyph"
        );
    }

    #[test]
    fn a_document_in_winansi_embeds_no_font() {
        let mut d = Doc::new();
        d.para("Müller € – 中 −", 9.0, true, INK, 12.5);
        let pdf = d.finish("Head");
        assert!(!has(&pdf, b"/F3") && !has(&pdf, b"FontFile2"));
    }

    #[test]
    fn noto_sans_lines_are_measured_in_its_widths() {
        let f = noto().unwrap();
        let s = "Счета";
        let units: f64 = s.chars().map(|c| f.advance(f.glyph(c).unwrap())).sum();
        assert_eq!(text_width(s, 10.0, false), units * 10.0 / 1000.0);
        let text = "Τιμολόγια ".repeat(60);
        for l in wrap(&text, 9.0, true, 200.0) {
            assert!(text_width(&l, 9.0, true) <= 200.0, "{l}");
        }
        let word = format!("{}{}", "Ж".repeat(200), "i".repeat(200));
        let lines = wrap(&word, 9.0, false, 100.0);
        assert!(lines.iter().all(|l| text_width(l, 9.0, false) <= 100.0));
        assert_eq!(lines.concat(), word);
    }

    #[test]
    fn a_document_has_a_valid_xref() {
        let mut d = Doc::new();
        d.para(&"word ".repeat(2000), 9.0, false, INK, 12.5);
        let pdf = d.finish("Test");
        let find = |needle: &[u8]| pdf.windows(needle.len()).position(|w| w == needle);
        let count = |needle: &[u8]| pdf.windows(needle.len()).filter(|w| *w == needle).count();
        assert!(pdf.starts_with(b"%PDF-1.4"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        let pages = count(b"/Type /Page ");
        assert!(pages >= 2, "{pages}");
        assert!(find(format!("/Count {pages}").as_bytes()).is_some());
        assert!(find(format!("Page {pages} of {pages}").as_bytes()).is_some());
        xref_points_at_every_object(&pdf, 5 + 2 * pages);
    }

    /// Every one of the `objects` xref offsets points at the start of its object.
    fn xref_points_at_every_object(pdf: &[u8], objects: usize) {
        let find = |needle: &[u8]| pdf.windows(needle.len()).position(|w| w == needle);
        assert!(find(format!("/Size {} ", objects + 1).as_bytes()).is_some());
        let tail = find(b"startxref\n").unwrap() + 10;
        let start: usize = std::str::from_utf8(&pdf[tail..])
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(pdf[start..].starts_with(b"xref"));
        let xref = std::str::from_utf8(&pdf[start..tail]).unwrap();
        for (i, line) in xref.lines().skip(3).take(objects).enumerate() {
            let off: usize = line[..10].parse().unwrap();
            assert!(
                pdf[off..].starts_with(format!("{} 0 obj", i + 1).as_bytes()),
                "object {}",
                i + 1
            );
        }
    }
}
