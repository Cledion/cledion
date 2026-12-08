//! The page writer the map and the audit report share: a title, a line under it, sections of
//! paragraphs, sub-headings and tables, and a footer. [`render_html`] writes one self-contained
//! page that loads nothing (its policy forbids any load); `pdf::render_page` writes the same page
//! as a PDF.

/// One page, as both writers read it.
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub title: String,
    /// The line under the title.
    pub meta: String,
    pub sections: Vec<Section>,
    pub footer: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    pub title: String,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    Para(String),
    Sub(String),
    Table(Table),
}

/// A table; a column whose `numeric` entry is true is set right.
#[derive(Debug, Clone, PartialEq)]
pub struct Table {
    pub head: Vec<String>,
    pub numeric: Vec<bool>,
    pub rows: Vec<Vec<String>>,
}

impl Table {
    pub fn new(head: &[&str], numeric: &[bool]) -> Table {
        Table {
            head: head.iter().map(|h| (*h).to_owned()).collect(),
            numeric: numeric.to_vec(),
            rows: Vec::new(),
        }
    }

    pub fn row(&mut self, cells: Vec<String>) {
        self.rows.push(cells);
    }
}

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The mark of an empty cell.
pub const EMPTY: &str = "–";

/// A share as a percent with at most one decimal: `0.933` → `93.3%`, `0.1` → `10%`.
pub fn share(v: f64) -> String {
    let p = (v * 1000.0).round() / 10.0;
    let s = format!("{p:.1}");
    format!("{}%", s.strip_suffix(".0").unwrap_or(&s))
}

/// Milliseconds with thousands marked, or the empty mark: `1,890 ms`.
pub fn ms(v: Option<i64>) -> String {
    v.map_or_else(
        || EMPTY.to_owned(),
        |v| format!("{} ms", crate::report::thousands(v)),
    )
}

/// A URL as plain text without its scheme, so a page names a source without linking to it.
pub fn without_scheme(url: &str) -> &str {
    url.split_once("://").map_or(url, |(_, rest)| rest)
}

// The page is opened from a file: the policy forbids every load, so nothing it holds can reach
// the network, and only the inline style applies.
const POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'";

/// The style every page shares; the engine's own report adds its rules to it.
pub const CSS: &str = "
:root{--paper:#f5f3f2;--card:#fff;--ink:#172033;--sub:#5b6472;--quiet:#6f7785;--line:#e4e1dd}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:14px/1.5 -apple-system,'Helvetica Neue',Arial,sans-serif}
main{max-width:1040px;margin:32px auto;background:var(--card);border:1px solid var(--line);border-radius:24px;padding:48px 56px}
h1{font:400 34px/1.1 Georgia,serif;margin:0 0 6px}h2{font-size:18px;font-weight:600;margin:40px 0 12px}
h3{font-size:14px;font-weight:600;margin:20px 0 8px}.meta{color:var(--quiet);font-size:13px;margin:0 0 24px}
p{margin:0 0 8px}table{width:100%;border-collapse:collapse;font-size:13px;margin:8px 0 16px}
th{text-align:left;font-weight:500;color:var(--sub);border-bottom:1px solid var(--line);padding:8px}
td{border-bottom:1px solid var(--line);padding:8px;vertical-align:top}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
footer{margin-top:40px;color:var(--quiet);font-size:12px}
@media print{body{background:#fff}main{border:0;margin:0;padding:0;max-width:none}}
";

fn cell(tag: &str, numeric: bool, text: &str) -> String {
    let class = if numeric { " class=\"n\"" } else { "" };
    format!("<{tag}{class}>{}</{tag}>", esc(text))
}

fn table_html(t: &Table) -> String {
    let numeric = |i: usize| t.numeric.get(i).copied().unwrap_or(false);
    let mut h = String::from("<table><thead><tr>");
    for (i, head) in t.head.iter().enumerate() {
        h.push_str(&cell("th", numeric(i), head));
    }
    h.push_str("</tr></thead><tbody>\n");
    for row in &t.rows {
        h.push_str("<tr>");
        for (i, c) in row.iter().enumerate() {
            h.push_str(&cell("td", numeric(i), c));
        }
        h.push_str("</tr>\n");
    }
    h.push_str("</tbody></table>\n");
    h
}

/// The page as one HTML document with its style inline; every value is escaped.
pub fn render_html(page: &Page) -> String {
    let mut h = String::from("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str(&format!(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"{POLICY}\">"
    ));
    h.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    h.push_str(&format!(
        "<title>{}</title><style>{CSS}</style></head><body><main>\n",
        esc(&page.title)
    ));
    h.push_str(&format!("<h1>{}</h1>\n", esc(&page.title)));
    h.push_str(&format!("<p class=\"meta\">{}</p>\n", esc(&page.meta)));
    for s in &page.sections {
        h.push_str(&format!("<section><h2>{}</h2>\n", esc(&s.title)));
        for b in &s.blocks {
            match b {
                Block::Para(text) => h.push_str(&format!("<p>{}</p>\n", esc(text))),
                Block::Sub(text) => h.push_str(&format!("<h3>{}</h3>\n", esc(text))),
                Block::Table(t) => h.push_str(&table_html(t)),
            }
        }
        h.push_str("</section>\n");
    }
    h.push_str(&format!("<footer>{}</footer>\n", esc(&page.footer)));
    h.push_str("</main></body></html>\n");
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_value_is_escaped_and_nothing_is_loaded() {
        let mut t = Table::new(&["<a>", "n"], &[false, true]);
        t.row(vec!["x & y".into(), "1".into()]);
        let page = Page {
            title: "<script>".into(),
            meta: "\"m\"".into(),
            sections: vec![Section {
                title: "s'".into(),
                blocks: vec![Block::Para("<b>".into()), Block::Table(t)],
            }],
            footer: "f".into(),
        };
        let h = render_html(&page);
        assert!(!h.contains("<script>") && !h.contains("<b>") && !h.contains("<a>"));
        assert!(h.contains("&lt;script&gt;") && h.contains("x &amp; y") && h.contains("s&#39;"));
        assert!(h.contains("<td class=\"n\">1</td>"));
        for banned in ["http:", "https:", "//", "src=", "href=", "url(", "@import"] {
            assert!(!h.contains(banned), "{banned}");
        }
    }

    #[test]
    fn a_url_is_named_without_its_scheme() {
        assert_eq!(without_scheme("https://a.example/p/q"), "a.example/p/q");
        assert_eq!(without_scheme("results/run-7"), "results/run-7");
    }
}
