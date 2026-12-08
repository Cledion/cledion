//! From call sites to processes: a call site's function is a process, unless it is called from
//! two or more places, when it is a wrapper and each caller is a process (up to two levels).

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::analyze::{CallRef, FuncDef, TargetRef};
use crate::walk::Lang;

/// At most this many callers of one wrapper become processes; the rest are counted.
pub const MAX_LISTED: usize = 500;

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
    pub func_lines: (u32, u32),
    pub use_lines: Vec<u32>,
}

/// The files the scan read, for finding the file a module names.
pub struct Files {
    paths: HashSet<String>,
    langs: HashMap<String, Lang>,
    /// File name without extension → files, for suffix matches.
    by_stem: HashMap<String, Vec<String>>,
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
        }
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
        const EXT: [&str; 7] = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts"];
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
        // `./x.js` written for a `.ts` file, as TypeScript allows.
        let trimmed = EXT
            .iter()
            .find_map(|e| base.strip_suffix(e))
            .unwrap_or(&base)
            .to_string();
        if self.paths.contains(&base) {
            return Some(base);
        }
        for b in [&trimmed] {
            for e in EXT {
                let c = format!("{b}{e}");
                if self.paths.contains(&c) {
                    return Some(c);
                }
            }
            for e in EXT {
                let c = format!("{b}/index{e}");
                if self.paths.contains(&c) {
                    return Some(c);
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
    let (path, class, name) = match &r.target {
        TargetRef::Local { class, name } => (from.to_string(), class.clone(), name.clone()),
        TargetRef::Module {
            module,
            class,
            name,
        } => (files.resolve(from, module)?, class.clone(), name.clone()),
    };
    let function = match class {
        Some(c) => format!("{c}.{name}"),
        None => name,
    };
    defs.has(&path, &function)
        .then_some(FnId { path, function })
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
        let module = f.function == "<module>";
        let callers = if module {
            Vec::new()
        } else {
            callers_of.get(f).cloned().unwrap_or_default()
        };
        if callers.len() < 2 {
            add(&mut g, f.clone(), sites, None, Vec::new(), false);
            continue;
        }
        let listed = record_wrapper(&mut wrappers, f, 1, &callers);
        // Each caller's function, or, when it is itself called from two or more places, its
        // callers (the second level).
        for (caller_fn, lines) in group(&callers[..listed]) {
            let up = if caller_fn.function == "<module>" {
                Vec::new()
            } else {
                callers_of.get(&caller_fn).cloned().unwrap_or_default()
            };
            if up.len() >= 2 && caller_fn != *f {
                let listed2 = record_wrapper(&mut wrappers, &caller_fn, 2, &up);
                for (top, top_lines) in group(&up[..listed2]) {
                    add(&mut g, top, sites, Some(caller_fn.clone()), top_lines, true);
                }
            } else {
                add(&mut g, caller_fn, sites, Some(f.clone()), lines, true);
            }
        }
    }
    g.wrappers = wrappers.into_values().collect();
    g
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

    fn caller(path: &str, function: &str, line: u32) -> Caller {
        Caller {
            at: FnId {
                path: path.into(),
                function: function.into(),
            },
            line,
            end_line: line,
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
