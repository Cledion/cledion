//! From call sites to processes: a call site's function is a process, unless it is called from
//! two or more places, when it is a wrapper and each caller is a process (up to two levels). A
//! function called from one place only is passed through, up to [`MAX_UP`] times: when the
//! function reached is called from two or more places, it is the wrapper.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::analyze::{CallRef, FuncDef, TargetRef};
use crate::walk::Lang;

/// At most this many callers of one wrapper become processes; the rest are counted.
pub const MAX_LISTED: usize = 500;

/// How many functions called from one place each the walk up from a call's function passes,
/// looking for the helper several functions call.
pub const MAX_UP: usize = 3;

/// A function the graph knows: where it is, and its name for the search.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FnId {
    pub path: String,
    pub function: String,
}

impl FnId {
    pub fn key(&self) -> String {
        format!("code:{}::{}", self.path, self.function)
    }
}

/// One caller of a function, found in the second pass.
#[derive(Debug, Clone)]
pub struct Caller {
    pub at: FnId,
    pub line: u32,
    pub end_line: u32,
    /// The call's first byte and its end.
    pub call_bytes: (usize, usize),
    pub func_lines: (u32, u32),
    pub use_lines: Vec<u32>,
}

/// The files the scan read, for finding the file a module names.
pub struct Files {
    paths: HashSet<String>,
    langs: HashMap<String, Lang>,
    /// File name without extension → files, for suffix matches.
    by_stem: HashMap<String, Vec<String>>,
    /// The path aliases of the `tsconfig.json` files, the deepest folder first.
    aliases: Vec<PathAliases>,
}

/// The extensions a JavaScript or TypeScript import may leave out.
const JS_EXT: [&str; 7] = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts"];

/// The path aliases a `tsconfig.json` (or `jsconfig.json`) declares in its folder `dir`
/// (`compilerOptions.paths`): each pattern (`#ai/*`, `@shared/*`, `config`) with its targets,
/// read from `base` (the folder joined with `baseUrl`), the longest pattern first.
#[derive(Debug, Clone, PartialEq)]
pub struct PathAliases {
    pub dir: String,
    pub base: String,
    pub paths: Vec<(String, Vec<String>)>,
}

impl PathAliases {
    /// The aliases a config file in `dir` declares, its comments and trailing commas allowed;
    /// `None` when it declares none or does not read as JSON. At most 256 patterns of 16
    /// targets each are kept.
    pub fn read(dir: &str, text: &str) -> Option<PathAliases> {
        let v: serde_json::Value = serde_json::from_str(&without_jsonc(text)).ok()?;
        let opts = v.get("compilerOptions")?;
        let paths = opts.get("paths")?.as_object()?;
        let base_url = opts
            .get("baseUrl")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(".");
        let base = normalize(&join(dir, base_url))?;
        let mut list: Vec<(String, Vec<String>)> = paths
            .iter()
            .filter(|(k, _)| k.len() <= 200 && k.matches('*').count() <= 1)
            .filter_map(|(k, v)| {
                let targets: Vec<String> = v
                    .as_array()?
                    .iter()
                    .filter_map(|t| t.as_str())
                    .filter(|t| t.len() <= 200 && t.matches('*').count() <= 1)
                    .take(16)
                    .map(str::to_string)
                    .collect();
                (!targets.is_empty()).then(|| (k.clone(), targets))
            })
            .take(256)
            .collect();
        list.sort_by_key(|(k, _)| std::cmp::Reverse(k.trim_end_matches('*').len()));
        (!list.is_empty()).then(|| PathAliases {
            dir: dir.to_string(),
            base,
            paths: list,
        })
    }
}

/// JSON with comments (`//`, `/* */`) and trailing commas, as `tsconfig.json` allows, made
/// plain JSON: both are dropped outside strings.
fn without_jsonc(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            plain.push(c);
            if c == '\\' {
                plain.extend(chars.next());
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                plain.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        plain.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = ' ';
                for n in chars.by_ref() {
                    if last == '*' && n == '/' {
                        break;
                    }
                    last = n;
                }
            }
            _ => plain.push(c),
        }
    }
    // A comma with only spaces before a closing bracket goes.
    let chars: Vec<char> = plain.chars().collect();
    let mut out = String::with_capacity(plain.len());
    let mut in_string = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 1;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
            out.push(c);
        } else if c == ',' {
            let next = chars[i + 1..].iter().find(|n| !n.is_whitespace());
            if !matches!(next, Some('}') | Some(']')) {
                out.push(c);
            }
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

/// `a/b` joined with `c`: `a/b/c`; `c` alone under the root.
fn join(dir: &str, rel: &str) -> String {
    if dir.is_empty() {
        rel.to_string()
    } else {
        format!("{dir}/{rel}")
    }
}

/// A path with its `.` and `..` folded; `None` when it climbs above the root.
fn normalize(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    Some(parts.join("/"))
}

impl Files {
    pub fn new<'a>(files: impl Iterator<Item = (&'a str, Lang)>) -> Files {
        let mut paths = HashSet::new();
        let mut langs = HashMap::new();
        let mut by_stem: HashMap<String, Vec<String>> = HashMap::new();
        for (rel, lang) in files {
            paths.insert(rel.to_string());
            langs.insert(rel.to_string(), lang);
            let name = rel.rsplit('/').next().unwrap_or(rel);
            let stem = name.split('.').next().unwrap_or(name).to_string();
            by_stem.entry(stem).or_default().push(rel.to_string());
        }
        for v in by_stem.values_mut() {
            v.sort();
        }
        Files {
            paths,
            langs,
            by_stem,
            aliases: Vec::new(),
        }
    }

    /// The path aliases of the repository's `tsconfig.json` files, for its JavaScript and
    /// TypeScript imports: a file reads those of the nearest folder above it that has some.
    pub fn with_aliases(mut self, mut aliases: Vec<PathAliases>) -> Files {
        aliases.sort_by_key(|a| std::cmp::Reverse(a.dir.len()));
        self.aliases = aliases;
        self
    }

    fn is_python(&self, rel: &str) -> bool {
        self.langs.get(rel).is_some_and(|l| l.is_python())
    }

    /// The file a module names, from the file `from`; `None` when none or more than one fits.
    pub fn resolve(&self, from: &str, module: &str) -> Option<String> {
        let python = self.langs.get(from).is_some_and(|l| l.is_python());
        if python {
            self.resolve_python(from, module)
        } else {
            self.resolve_js(from, module)
        }
    }

    fn resolve_python(&self, from: &str, module: &str) -> Option<String> {
        let dots = module.chars().take_while(|c| *c == '.').count();
        let rest = &module[dots..];
        let parts: Vec<&str> = rest.split('.').filter(|p| !p.is_empty()).collect();
        if dots > 0 {
            let mut dir: Vec<&str> = from.split('/').collect();
            dir.pop();
            for _ in 1..dots {
                dir.pop()?;
            }
            let mut base = dir.join("/");
            for p in &parts {
                if !base.is_empty() {
                    base.push('/');
                }
                base.push_str(p);
            }
            return [format!("{base}.py"), format!("{base}/__init__.py")]
                .into_iter()
                .find(|c| self.paths.contains(c));
        }
        let joined = parts.join("/");
        for c in [format!("{joined}.py"), format!("{joined}/__init__.py")] {
            if self.paths.contains(&c) {
                return Some(c);
            }
        }
        // A `src/` layout or a package below the root: a unique suffix match.
        let stem = parts.last()?;
        let want = [format!("/{joined}.py"), format!("/{joined}/__init__.py")];
        let mut found: Vec<&String> = self
            .by_stem
            .get(*stem)
            .into_iter()
            .flatten()
            .filter(|p| want.iter().any(|w| p.ends_with(w.as_str())))
            .collect();
        if let Some(init) = self.by_stem.get("__init__") {
            found.extend(init.iter().filter(|p| p.ends_with(&want[1])));
        }
        found.sort();
        found.dedup();
        match found.as_slice() {
            [one] => Some((*one).clone()),
            _ => None,
        }
    }

    fn resolve_js(&self, from: &str, module: &str) -> Option<String> {
        const EXT: [&str; 7] = JS_EXT;
        let base = if module.starts_with("./") || module.starts_with("../") {
            let mut dir: Vec<&str> = from.split('/').collect();
            dir.pop();
            for part in module.split('/') {
                match part {
                    "." | "" => {}
                    ".." => {
                        dir.pop()?;
                    }
                    p => dir.push(p),
                }
            }
            dir.join("/")
        } else {
            // A path alias the nearest `tsconfig.json` declares, then `@/` and `~/`.
            if let Some(found) = self.resolve_alias(from, module) {
                return Some(found);
            }
            let rest = module
                .strip_prefix("@/")
                .or_else(|| module.strip_prefix("~/"))?;
            // A path alias: a unique suffix match below the root.
            let stem = rest.rsplit('/').next()?;
            let stem = stem.split('.').next().unwrap_or(stem);
            let mut found: Vec<&String> = self
                .by_stem
                .get(stem)
                .into_iter()
                .flatten()
                .filter(|p| {
                    EXT.iter()
                        .any(|e| p.ends_with(&format!("/{rest}{e}")) || **p == format!("{rest}{e}"))
                })
                .collect();
            found.dedup();
            return match found.as_slice() {
                [one] => Some((*one).clone()),
                _ => None,
            };
        };
        self.file_of(&base)
    }

    /// The file a path names as a JavaScript import does: itself, with an extension, or its
    /// folder's index; `./x.js` written for a `.ts` file, as TypeScript allows.
    fn file_of(&self, base: &str) -> Option<String> {
        let trimmed = JS_EXT
            .iter()
            .find_map(|e| base.strip_suffix(e))
            .unwrap_or(base);
        if self.paths.contains(base) {
            return Some(base.to_string());
        }
        for e in JS_EXT {
            let c = format!("{trimmed}{e}");
            if self.paths.contains(&c) {
                return Some(c);
            }
        }
        for e in JS_EXT {
            let c = format!("{trimmed}/index{e}");
            if self.paths.contains(&c) {
                return Some(c);
            }
        }
        None
    }

    /// The file a module names through the path aliases of the nearest folder above `from`
    /// whose `tsconfig.json` declares some: the longest pattern that fits first, then each of
    /// its targets in order.
    fn resolve_alias(&self, from: &str, module: &str) -> Option<String> {
        let set = self
            .aliases
            .iter()
            .find(|a| a.dir.is_empty() || from.starts_with(&format!("{}/", a.dir)))?;
        for (pattern, targets) in &set.paths {
            let rest = match pattern.strip_suffix('*') {
                Some(prefix) => match module.strip_prefix(prefix) {
                    Some(r) => r,
                    None => continue,
                },
                None if pattern == module => "",
                None => continue,
            };
            for t in targets {
                let target = if pattern.ends_with('*') {
                    t.replacen('*', rest, 1)
                } else {
                    t.clone()
                };
                let Some(path) = normalize(&join(&set.base, &target)) else {
                    continue;
                };
                if let Some(found) = self.file_of(&path) {
                    return Some(found);
                }
            }
        }
        None
    }
}

/// The functions of every file, by file and qualified name, for finding a target.
pub struct Defs {
    by_file: HashMap<String, HashSet<String>>,
}

impl Defs {
    pub fn new<'a>(defs: impl Iterator<Item = (&'a str, &'a FuncDef)>) -> Defs {
        let mut by_file: HashMap<String, HashSet<String>> = HashMap::new();
        for (path, d) in defs {
            by_file
                .entry(path.to_string())
                .or_default()
                .insert(d.qualname.clone());
        }
        Defs { by_file }
    }

    fn has(&self, path: &str, qualname: &str) -> bool {
        self.by_file.get(path).is_some_and(|s| s.contains(qualname))
    }
}

/// The function a call points at, when the scan can tie it to one.
pub fn target(files: &Files, defs: &Defs, from: &str, r: &CallRef) -> Option<FnId> {
    function_at(files, defs, from, &r.target)
}

fn function_at(files: &Files, defs: &Defs, from: &str, t: &TargetRef) -> Option<FnId> {
    let (path, class, name) = match t {
        TargetRef::Local { class, name } => (from.to_string(), class.clone(), name.clone()),
        TargetRef::Module {
            module,
            class,
            name,
        } => (files.resolve(from, module)?, class.clone(), name.clone()),
        TargetRef::Returned { .. } => return None,
    };
    let function = match class {
        Some(c) => format!("{c}.{name}"),
        None => name,
    };
    defs.has(&path, &function)
        .then_some(FnId { path, function })
}

/// The functions looked for (`targets`) a call reaches: the one it points at, or, for a method
/// called on what a function of the repository returns, that method of every class that has
/// it, in files of the call's language.
pub fn targets_of(
    files: &Files,
    defs: &Defs,
    from: &str,
    r: &CallRef,
    targets: &HashSet<FnId>,
) -> Vec<FnId> {
    let TargetRef::Returned { factory, name } = &r.target else {
        return target(files, defs, from, r)
            .filter(|t| targets.contains(t))
            .into_iter()
            .collect();
    };
    if function_at(files, defs, from, factory).is_none() {
        return Vec::new();
    }
    let python = files.is_python(from);
    let mut out: Vec<FnId> = targets
        .iter()
        .filter(|t| {
            t.function.rsplit_once('.').is_some_and(|(class, method)| {
                method == name && !class.is_empty() && !class.contains('<')
            }) && files.is_python(&t.path) == python
        })
        .cloned()
        .collect();
    out.sort();
    out
}

/// What the graph decided: the processes (each with its calls and how it was found) and the
/// wrappers.
#[derive(Debug, Default)]
pub struct Graph {
    pub processes: BTreeMap<FnId, ProcessFound>,
    pub wrappers: Vec<WrapperFound>,
}

#[derive(Debug, Default, Clone)]
pub struct ProcessFound {
    /// The call sites, as indices into the scan's list.
    pub sites: Vec<u32>,
    pub via_wrapper: Option<FnId>,
    pub callers: Vec<Caller>,
    pub approximate: bool,
}

#[derive(Debug, Clone)]
pub struct WrapperFound {
    pub at: FnId,
    pub level: u32,
    pub callers: u32,
    pub listed: u32,
}

/// Builds the processes. `sites_of` holds, for each function with call sites, the indices of
/// its sites; `callers_of` every caller found of every function looked for.
pub fn build(
    sites_of: &BTreeMap<FnId, Vec<u32>>,
    callers_of: &HashMap<FnId, Vec<Caller>>,
) -> Graph {
    let mut g = Graph::default();
    let mut wrappers: BTreeMap<FnId, WrapperFound> = BTreeMap::new();
    for (f, sites) in sites_of {
        // Up through functions called from one place each, to the one several places call.
        let chain = walk_up(f, callers_of);
        let w = chain.last().unwrap_or(f);
        let level = chain.len() as u32;
        let callers = if w.function == "<module>" {
            Vec::new()
        } else {
            callers_of.get(w).cloned().unwrap_or_default()
        };
        if callers.len() < 2 {
            add(&mut g, f.clone(), sites, None, Vec::new(), false);
            continue;
        }
        let listed = record_wrapper(&mut wrappers, w, level, &callers);
        // Each caller's function, or, when it is itself called from two or more places, its
        // callers (the second level).
        for (caller_fn, lines) in group(&callers[..listed]) {
            let up = if caller_fn.function == "<module>" {
                Vec::new()
            } else {
                callers_of.get(&caller_fn).cloned().unwrap_or_default()
            };
            if up.len() >= 2 && !chain.contains(&caller_fn) {
                let listed2 = record_wrapper(&mut wrappers, &caller_fn, level + 1, &up);
                for (top, top_lines) in group(&up[..listed2]) {
                    add(&mut g, top, sites, Some(caller_fn.clone()), top_lines, true);
                }
            } else {
                add(&mut g, caller_fn, sites, Some(w.clone()), lines, true);
            }
        }
    }
    g.wrappers = wrappers.into_values().collect();
    g
}

/// `f`, then its only caller, and so on while each is called from one place only (never from
/// the top level of a file), at most [`MAX_UP`] steps.
fn walk_up(f: &FnId, callers_of: &HashMap<FnId, Vec<Caller>>) -> Vec<FnId> {
    let mut chain = vec![f.clone()];
    if f.function == "<module>" {
        return chain;
    }
    while chain.len() <= MAX_UP {
        let at = chain.last().unwrap_or(f);
        match callers_of.get(at).map(Vec::as_slice) {
            Some([one]) if one.at.function != "<module>" && !chain.contains(&one.at) => {
                chain.push(one.at.clone());
            }
            _ => break,
        }
    }
    chain
}

/// The functions whose callers the processes still need: the next step of each walk up, and
/// the callers of the wrapper it ends at (each may be a wrapper too). `asked` holds those
/// already looked for.
pub fn to_ask(
    sites_of: &BTreeMap<FnId, Vec<u32>>,
    callers_of: &HashMap<FnId, Vec<Caller>>,
    asked: &HashSet<FnId>,
) -> HashSet<FnId> {
    let mut out = HashSet::new();
    for f in sites_of.keys().filter(|f| f.function != "<module>") {
        let chain = walk_up(f, callers_of);
        let w = chain.last().unwrap_or(f);
        if !asked.contains(w) {
            out.insert(w.clone());
            continue;
        }
        let callers = callers_of.get(w).map(Vec::as_slice).unwrap_or_default();
        if callers.len() >= 2 {
            out.extend(
                callers[..callers.len().min(MAX_LISTED)]
                    .iter()
                    .map(|c| c.at.clone())
                    .filter(|c| c.function != "<module>" && !asked.contains(c)),
            );
        }
    }
    out
}

fn record_wrapper(
    wrappers: &mut BTreeMap<FnId, WrapperFound>,
    f: &FnId,
    level: u32,
    callers: &[Caller],
) -> usize {
    let listed = callers.len().min(MAX_LISTED);
    let w = wrappers.entry(f.clone()).or_insert(WrapperFound {
        at: f.clone(),
        level,
        callers: callers.len() as u32,
        listed: listed as u32,
    });
    w.level = w.level.min(level);
    listed
}

/// Callers grouped by their function, in order.
fn group(callers: &[Caller]) -> Vec<(FnId, Vec<Caller>)> {
    let mut out: BTreeMap<FnId, Vec<Caller>> = BTreeMap::new();
    for c in callers {
        out.entry(c.at.clone()).or_default().push(c.clone());
    }
    out.into_iter().collect()
}

fn add(
    g: &mut Graph,
    at: FnId,
    sites: &[u32],
    via: Option<FnId>,
    callers: Vec<Caller>,
    approximate: bool,
) {
    let p = g.processes.entry(at).or_default();
    for s in sites {
        if !p.sites.contains(s) {
            p.sites.push(*s);
        }
    }
    p.sites.sort_unstable();
    if p.via_wrapper.is_none() {
        p.via_wrapper = via;
    }
    p.callers.extend(callers);
    p.approximate |= approximate;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(list: &[&str]) -> Files {
        Files::new(list.iter().map(|p| {
            let lang = if p.ends_with(".py") {
                Lang::Python
            } else {
                Lang::TypeScript
            };
            (*p, lang)
        }))
    }

    #[test]
    fn python_modules_resolve_absolute_relative_and_by_suffix() {
        let f = files(&[
            "app/llm.py",
            "app/jobs/run.py",
            "src/pkg/util.py",
            "src/pkg/__init__.py",
        ]);
        assert_eq!(
            f.resolve("app/jobs/run.py", "app.llm").as_deref(),
            Some("app/llm.py")
        );
        assert_eq!(
            f.resolve("app/jobs/run.py", "..llm").as_deref(),
            Some("app/llm.py")
        );
        assert_eq!(
            f.resolve("app/jobs/run.py", "pkg.util").as_deref(),
            Some("src/pkg/util.py")
        );
        assert_eq!(
            f.resolve("app/jobs/run.py", "pkg").as_deref(),
            Some("src/pkg/__init__.py")
        );
        assert_eq!(f.resolve("app/jobs/run.py", "missing"), None);
    }

    #[test]
    fn javascript_modules_resolve_relative_and_by_alias() {
        let f = files(&["src/lib/llm.ts", "src/app/page.tsx", "src/lib/index.ts"]);
        assert_eq!(
            f.resolve("src/app/page.tsx", "../lib/llm").as_deref(),
            Some("src/lib/llm.ts")
        );
        assert_eq!(
            f.resolve("src/app/page.tsx", "../lib/llm.js").as_deref(),
            Some("src/lib/llm.ts")
        );
        assert_eq!(
            f.resolve("src/app/page.tsx", "../lib").as_deref(),
            Some("src/lib/index.ts")
        );
        assert_eq!(
            f.resolve("src/app/page.tsx", "@/lib/llm").as_deref(),
            Some("src/lib/llm.ts")
        );
        assert_eq!(f.resolve("src/app/page.tsx", "openai"), None);
    }

    #[test]
    fn tsconfig_aliases_resolve_from_the_nearest_config() {
        let root = r##"{
  // the packages, by alias
  "compilerOptions": { "baseUrl": ".", /* all */ "paths": {
    "#ai/*": ["packages/ai/src/*",], "config": ["src/config.ts"], }, },
}"##;
        let web = r##"{"compilerOptions": {"paths": {"#ai/*": ["../../packages/other/*"]}}}"##;
        let f = files(&[
            "packages/ai/src/client.ts",
            "packages/other/client.ts",
            "src/config.ts",
            "apps/web/page.ts",
            "apps/api/route.ts",
        ])
        .with_aliases(vec![
            PathAliases::read("", root).unwrap(),
            PathAliases::read("apps/web", web).unwrap(),
        ]);
        assert_eq!(
            f.resolve("apps/api/route.ts", "#ai/client").as_deref(),
            Some("packages/ai/src/client.ts")
        );
        assert_eq!(
            f.resolve("apps/api/route.ts", "config").as_deref(),
            Some("src/config.ts")
        );
        assert_eq!(
            f.resolve("apps/web/page.ts", "#ai/client").as_deref(),
            Some("packages/other/client.ts")
        );
        assert_eq!(f.resolve("apps/api/route.ts", "openai"), None);
        assert_eq!(PathAliases::read("", "{\"compilerOptions\": {}}"), None);
    }

    fn caller(path: &str, function: &str, line: u32) -> Caller {
        Caller {
            at: FnId {
                path: path.into(),
                function: function.into(),
            },
            line,
            end_line: line,
            call_bytes: (0, 0),
            func_lines: (1, 10),
            use_lines: Vec::new(),
        }
    }

    #[test]
    fn a_function_called_twice_is_a_wrapper_and_its_callers_are_processes() {
        let w = FnId {
            path: "a.py".into(),
            function: "ask".into(),
        };
        let mut sites = BTreeMap::new();
        sites.insert(w.clone(), vec![0]);
        let mut callers = HashMap::new();
        callers.insert(
            w.clone(),
            vec![
                caller("b.py", "one", 3),
                caller("c.py", "two", 4),
                caller("c.py", "two", 9),
            ],
        );
        let g = build(&sites, &callers);
        assert_eq!(g.wrappers.len(), 1);
        assert_eq!(g.wrappers[0].callers, 3);
        assert_eq!(g.processes.len(), 2);
        let two = &g.processes[&FnId {
            path: "c.py".into(),
            function: "two".into(),
        }];
        assert_eq!(two.callers.len(), 2);
        assert!(two.approximate);
        assert_eq!(two.via_wrapper.as_ref(), Some(&w));
    }

    #[test]
    fn a_function_called_from_one_place_is_passed_on_the_way_up_to_the_helper() {
        let f = FnId {
            path: "p.py".into(),
            function: "Provider.reply".into(),
        };
        let helper = FnId {
            path: "u.py".into(),
            function: "complete".into(),
        };
        let mut sites = BTreeMap::new();
        sites.insert(f.clone(), vec![0]);
        let mut callers = HashMap::new();
        callers.insert(f.clone(), vec![caller("u.py", "complete", 9)]);
        // Before the helper's callers are known, they are what to look for next.
        let asked: HashSet<FnId> = [f.clone()].into();
        assert_eq!(
            to_ask(&sites, &callers, &asked),
            [helper.clone()].into_iter().collect()
        );
        callers.insert(
            helper.clone(),
            vec![caller("a.py", "intro", 5), caller("b.py", "plan", 8)],
        );
        let g = build(&sites, &callers);
        let keys: Vec<String> = g.processes.keys().map(FnId::key).collect();
        assert_eq!(keys, ["code:a.py::intro", "code:b.py::plan"]);
        for p in g.processes.values() {
            assert_eq!(p.via_wrapper.as_ref(), Some(&helper));
        }
        assert_eq!(g.wrappers.len(), 1);
        assert_eq!(
            (g.wrappers[0].at.clone(), g.wrappers[0].level),
            (helper.clone(), 2)
        );
    }

    #[test]
    fn one_caller_leaves_the_function_its_own_process() {
        let f = FnId {
            path: "a.py".into(),
            function: "ask".into(),
        };
        let mut sites = BTreeMap::new();
        sites.insert(f.clone(), vec![0, 1]);
        let mut callers = HashMap::new();
        callers.insert(f.clone(), vec![caller("b.py", "one", 3)]);
        let g = build(&sites, &callers);
        assert!(g.wrappers.is_empty());
        assert_eq!(g.processes[&f].sites, vec![0, 1]);
        assert!(!g.processes[&f].approximate);
    }

    #[test]
    fn callers_past_the_cap_are_counted_not_listed() {
        let f = FnId {
            path: "a.py".into(),
            function: "ask".into(),
        };
        let mut sites = BTreeMap::new();
        sites.insert(f.clone(), vec![0]);
        let many: Vec<Caller> = (0..(MAX_LISTED as u32 + 20))
            .map(|i| caller(&format!("m{i}.py"), "go", 1))
            .collect();
        let mut callers = HashMap::new();
        callers.insert(f, many);
        let g = build(&sites, &callers);
        assert_eq!(g.wrappers[0].callers, MAX_LISTED as u32 + 20);
        assert_eq!(g.wrappers[0].listed, MAX_LISTED as u32);
        assert_eq!(g.processes.len(), MAX_LISTED);
    }
}
