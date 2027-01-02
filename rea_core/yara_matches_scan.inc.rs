struct CompileError {
    kind: &'static str,
    source: Option<String>,
    line: Option<u32>,
    rule: Option<String>,
    message: String,
    index: i64,
}

struct Rule {
    name: String,
    line: u32,
    private: bool,
    global: bool,
    tags: Vec<String>,
    meta: Vec<Meta>,
    strings: Vec<YStr>,
    condition: Expr,
    source_index: i64,
    source_path: String,
}

struct Meta {
    identifier: String,
    type_name: &'static str,
    value: Json,
}

struct YStr {
    ident: String,
    anonymous: bool,
    private: bool,
    job: usize,
    line: u32,
}

struct Job {
    needle: Needle,
    gap: Option<String>,
    fullword: bool,
}

enum Needle {
    Text { raw: Vec<u8>, ascii: bool, wide: bool, nocase: bool, fullword: bool, xor: Option<(u8, u8)>, base64: bool, base64wide: bool, alphabet: Vec<u8> },
    Hex(Vec<HItem>),
    Regex { source: String, nocase: bool, dotall: bool },
    None,
}

#[derive(Clone)]
enum HItem {
    Byte { value: u8, mask: u8 },
    Jump { min: u32, max: u32 },
    Alt(Vec<Vec<HItem>>),
}

#[derive(Clone)]
enum Re {
    Empty,
    Byte(u8),
    Set(Box<[u64; 4]>),
    Any(bool),
    Cat(Vec<Re>),
    Alt(Vec<Re>),
    Rep { inner: Box<Re>, min: u32, max: u32, greedy: bool },
    Bol,
    Eol,
    Bound(bool),
}

#[derive(Clone)]
enum Expr {
    Bool(bool),
    Num(i128),
    Filesize,
    Entrypoint,
    Literal(Vec<u8>),
    RegexLit(String, bool, bool),
    Name(String),
    Module(Vec<String>),
    Defined(Box<Expr>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    BitNot(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cmp(Cmp, Box<Expr>, Box<Expr>),
    Arith(Arith, Box<Expr>, Box<Expr>),
    StrBool(String),
    StrAt(String, Box<Expr>),
    StrIn(String, Box<Expr>, Box<Expr>),
    Count(String),
    Offset(String, Option<Box<Expr>>),
    Length(String, Option<Box<Expr>>),
    Of { quant: Quant, set: StringSet, range: Option<(Box<Expr>, Box<Expr>)> },
    For { quant: Quant, var: Option<String>, iter: Iter, body: Box<Expr> },
    Read(IntKind, Box<Expr>),
    Gap(String),
}

#[derive(Clone)]
enum Quant { Any, All, None, Num(Box<Expr>) }
#[derive(Clone)]
enum StringSet { Them, List(Vec<StrPat>) }
#[derive(Clone)]
enum StrPat { Exact(String), Prefix(String), All }
#[derive(Clone)]
enum Iter { Range(Box<Expr>, Box<Expr>), List(Vec<Expr>), Strings(StringSet) }
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cmp { Eq, Ne, Lt, Le, Gt, Ge, Contains, IContains, Starts, Ends, IStarts, IEnds, IEq, Matches }
#[derive(Clone, Copy)]
enum Arith { Add, Sub, Mul, Div, Mod, BitAnd, BitOr, BitXor, Shl, Shr }
#[derive(Clone, Copy)]
enum IntKind { I8, I16, I32, U8, U16, U32, I16Be, I32Be, U16Be, U32Be }

#[derive(Clone)]
struct Hit {
    offset: u64,
    length: u64,
    hex: bool,
}

#[derive(Clone, Copy)]
struct Cur<'a> {
    b: &'a [u8],
    i: usize,
    line: u32,
    path: &'a str,
    index: i64,
}

struct Parser<'a> {
    cur: Cur<'a>,
    rule: Option<String>,
}

fn compile_failure(errors: &[CompileError]) -> String {
    let remediation_for = |kind: &str| match kind {
        "syntax" => "Fix the rule syntax at the reported line.",
        "undefined" => "Define the identifier or string. External variables and module data are named when a rule uses them and are not a reason to refuse the rest of the scan.",
        "duplicate" => "Names must be unique in their scope: rule names across all selected files, and string and tag identifiers within their rule. Rename or remove the duplicated identifier at the reported source and line.",
        "unreadable_file" => "Select a rule file that exists and is readable, or remove it from rule_paths.",
        _ => "Fix the reported rule source, or remove that file from rule_paths.",
    };
    let mut seen = Vec::new();
    for error in errors {
        let sentence = remediation_for(error.kind);
        if !seen.contains(&sentence) {
            seen.push(sentence);
        }
    }
    seen.push("Then retry.");
    let mut issues = Vec::new();
    let mut listed = Vec::new();
    for error in errors {
        let loc = match (&error.source, error.line) {
            (Some(source), Some(line)) => format!("{source}({line}): "),
            (Some(source), None) => format!("{source}: "),
            _ => String::new(),
        };
        let rule = error.rule.as_ref().map(|name| format!("rule \"{name}\": ")).unwrap_or_default();
        let message = format!("{loc}{rule}{}", error.message);
        let path = if error.index < 0 {
            Arr(vec![s("rule_paths")])
        } else {
            Arr(vec![s("rule_paths"), Num(error.index.to_string())])
        };
        issues.push(obj(vec![
            ("path", path),
            ("reason", s("invalid_value")),
            ("message", s(&message)),
        ]));
        listed.push(obj(vec![
            ("kind", s(error.kind)),
            ("source", error.source.as_deref().map(s).unwrap_or(Null)),
            ("line", error.line.map(|line| Num(line.to_string())).unwrap_or(Null)),
            ("rule", error.rule.as_deref().map(s).unwrap_or(Null)),
            ("message", s(&error.message)),
        ]));
    }
    let joined = issues.iter().filter_map(|issue| issue.get("message").ok().and_then(|value| value.text().ok())).collect::<Vec<_>>().join("; ");
    error_object(
        "invalid_request",
        "invalid_input",
        &format!("The selected rules could not be compiled: {joined}"),
        false,
        &seen.join(" "),
        vec![
            ("issues", Arr(issues)),
            ("diagnostics", obj(vec![("compile_errors", Arr(listed))])),
        ],
    )
}

fn duplicate_rules(rules: &[Rule]) -> Option<CompileError> {
    let mut seen = BTreeMap::<&str, &Rule>::new();
    for rule in rules {
        if let Some(previous) = seen.insert(rule.name.as_str(), rule) {
            return Some(CompileError {
                kind: "duplicate",
                source: Some(rule.source_path.clone()),
                line: Some(rule.line),
                rule: Some(rule.name.clone()),
                message: format!("duplicated rule \"{}\", previous declaration is {}:{}", rule.name, previous.source_path, previous.line),
                index: rule.source_index,
            });
        }
    }
    None
}

fn reference_errors(rules: &[Rule]) -> Option<CompileError> {
    let mut names = BTreeMap::new();
    for (index, rule) in rules.iter().enumerate() {
        names.insert(rule.name.as_str(), index);
    }
    let mut color = vec![0u8; rules.len()];
    fn walk(index: usize, rules: &[Rule], names: &BTreeMap<&str, usize>, color: &mut [u8]) -> Option<CompileError> {
        if color[index] == 1 {
            return Some(CompileError {
                kind: "other",
                source: Some(rules[index].source_path.clone()),
                line: Some(rules[index].line),
                rule: Some(rules[index].name.clone()),
                message: format!("circular dependency on rule \"{}\"", rules[index].name),
                index: rules[index].source_index,
            });
        }
        if color[index] == 2 {
            return None;
        }
        color[index] = 1;
        let mut refs = Vec::new();
        collect_rule_refs(&rules[index].condition, &mut refs);
        for name in refs {
            if let Some(&next) = names.get(name.as_str()) {
                if let Some(error) = walk(next, rules, names, color) {
                    return Some(error);
                }
            }
        }
        color[index] = 2;
        None
    }
    for index in 0..rules.len() {
        if let Some(error) = walk(index, rules, &names, &mut color) {
            return Some(error);
        }
    }
    for rule in rules {
        if let Some(error) = undefined_strings(rule) {
            return Some(error);
        }
    }
    None
}

fn collect_rule_refs(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Name(name) => out.push(name.clone()),
        Expr::Defined(inner) | Expr::Not(inner) | Expr::Neg(inner) | Expr::BitNot(inner) | Expr::Read(_, inner) => collect_rule_refs(inner, out),
        Expr::And(left, right) | Expr::Or(left, right) | Expr::Cmp(_, left, right) | Expr::Arith(_, left, right) => {
            collect_rule_refs(left, out);
            collect_rule_refs(right, out);
        }
        Expr::StrAt(_, right) => collect_rule_refs(right, out),
        Expr::StrIn(_, left, right) => {
            collect_rule_refs(left, out);
            collect_rule_refs(right, out);
        }
        Expr::Offset(_, Some(inner)) | Expr::Length(_, Some(inner)) => collect_rule_refs(inner, out),
        Expr::Of { quant, range, .. } => {
            if let Quant::Num(inner) = quant { collect_rule_refs(inner, out); }
            if let Some((left, right)) = range {
                collect_rule_refs(left, out);
                collect_rule_refs(right, out);
            }
        }
        Expr::For { quant, iter, body, .. } => {
            if let Quant::Num(inner) = quant { collect_rule_refs(inner, out); }
            match iter {
                Iter::Range(left, right) => { collect_rule_refs(left, out); collect_rule_refs(right, out); }
                Iter::List(items) => items.iter().for_each(|item| collect_rule_refs(item, out)),
                Iter::Strings(_) => {}
            }
            collect_rule_refs(body, out);
        }
        _ => {}
    }
}

fn undefined_strings(rule: &Rule) -> Option<CompileError> {
    let mut used = Vec::new();
    collect_string_refs(&rule.condition, &mut used);
    for (pattern, line_name) in used {
        let ok = match pattern {
            StrPat::All => !rule.strings.is_empty(),
            StrPat::Exact(name) => {
                if name.is_empty() { rule.strings.iter().any(|item| item.anonymous) } else { rule.strings.iter().any(|item| item.ident == name) }
            }
            StrPat::Prefix(name) => rule.strings.iter().any(|item| item.ident.starts_with(&name)),
        };
        if !ok {
            return Some(CompileError {
                kind: "undefined",
                source: Some(rule.source_path.clone()),
                line: Some(rule.line),
                rule: Some(rule.name.clone()),
                message: format!("undefined string \"{line_name}\""),
                index: rule.source_index,
            });
        }
    }
    None
}

fn collect_string_refs(expr: &Expr, out: &mut Vec<(StrPat, String)>) {
    let push_exact = |out: &mut Vec<(StrPat, String)>, name: &str| {
        let shown = if name.is_empty() { "$".into() } else { format!("${name}") };
        out.push((StrPat::Exact(name.to_string()), shown));
    };
    match expr {
        Expr::StrBool(name) | Expr::Count(name) => push_exact(out, name),
        Expr::StrAt(name, inner) => { push_exact(out, name); collect_string_refs(inner, out); }
        Expr::StrIn(name, left, right) => { push_exact(out, name); collect_string_refs(left, out); collect_string_refs(right, out); }
        Expr::Offset(name, inner) | Expr::Length(name, inner) => {
            push_exact(out, name);
            if let Some(inner) = inner { collect_string_refs(inner, out); }
        }
        Expr::Of { quant, set, range } => {
            push_set(set, out);
            if let Quant::Num(inner) = quant { collect_string_refs(inner, out); }
            if let Some((left, right)) = range { collect_string_refs(left, out); collect_string_refs(right, out); }
        }
        Expr::For { quant, iter, body, .. } => {
            if let Quant::Num(inner) = quant { collect_string_refs(inner, out); }
            if let Iter::Strings(set) = iter { push_set(set, out); }
            if let Iter::Range(left, right) = iter { collect_string_refs(left, out); collect_string_refs(right, out); }
            if let Iter::List(items) = iter { items.iter().for_each(|item| collect_string_refs(item, out)); }
            collect_string_refs(body, out);
        }
        Expr::Defined(inner) | Expr::Not(inner) | Expr::Neg(inner) | Expr::BitNot(inner) | Expr::Read(_, inner) => collect_string_refs(inner, out),
        Expr::And(left, right) | Expr::Or(left, right) | Expr::Cmp(_, left, right) | Expr::Arith(_, left, right) => {
            collect_string_refs(left, out);
            collect_string_refs(right, out);
        }
        _ => {}
    }
}

fn push_set(set: &StringSet, out: &mut Vec<(StrPat, String)>) {
    match set {
        StringSet::Them => out.push((StrPat::All, "them".into())),
        StringSet::List(items) => {
            for item in items {
                let shown = match item {
                    StrPat::All => "$*".into(),
                    StrPat::Exact(name) => if name.is_empty() { "$".into() } else { format!("${name}") },
                    StrPat::Prefix(name) => format!("${name}*"),
                };
                out.push((item.clone(), shown));
            }
        }
    }
}

fn compile_source(index: i64, source: &Loaded, jobs: &mut Vec<Job>, warnings: &mut Vec<String>) -> Result<Vec<Rule>, Vec<CompileError>> {
    let mut parser = Parser {
        cur: Cur { b: &source.bytes, i: 0, line: 1, path: &source.path, index },
        rule: None,
    };
    parser.parse_file(jobs, warnings)
}

impl<'a> Parser<'a> {
    fn parse_file(&mut self, jobs: &mut Vec<Job>, warnings: &mut Vec<String>) -> Result<Vec<Rule>, Vec<CompileError>> {
        let mut rules = Vec::new();
        loop {
            self.skip().map_err(|error| vec![error])?;
            if self.eof() { break; }
            if self.eat_kw("import") {
                let text = self.read_text().map_err(|error| vec![error])?;
                let module = String::from_utf8_lossy(&text).into_owned();
                warnings.push(format!("warning: {}:{}: import \"{module}\" is not evaluated; a condition that reads it is reported as unhandled", self.cur.path, self.cur.line));
                continue;
            }
            rules.push(self.parse_rule(jobs, warnings).map_err(|error| vec![error])?);
        }
        Ok(rules)
    }

    fn parse_rule(&mut self, jobs: &mut Vec<Job>, warnings: &mut Vec<String>) -> Result<Rule, CompileError> {
        let mut private = false;
        let mut global = false;
        loop {
            if self.eat_kw("private") { private = true; continue; }
            if self.eat_kw("global") { global = true; continue; }
            break;
        }
        if !self.eat_kw("rule") {
            return Err(self.err("syntax", "expected rule"));
        }
        let name = self.read_ident()?;
        self.rule = Some(name.clone());
        let line = self.cur.line;
        let mut tags = Vec::new();
        if self.eat_byte(b':')? {
            loop {
                self.skip()?;
                if self.peek_ident() {
                    let tag = self.read_ident()?;
                    if tags.iter().any(|item: &String| item == &tag) {
                        return Err(self.err("duplicate", format!("duplicated tag \"{tag}\"")));
                    }
                    tags.push(tag);
                } else { break; }
            }
        }
        self.expect(b'{')?;
        let mut meta = Vec::new();
        let mut strings = Vec::new();
        let mut condition = None;
        loop {
            self.skip()?;
            if self.eat_byte(b'}')? { break; }
            if self.eat_kw("meta") {
                self.expect(b':')?;
                meta = self.parse_meta()?;
                continue;
            }
            if self.eat_kw("strings") {
                self.expect(b':')?;
                strings = self.parse_strings(jobs)?;
                continue;
            }
            if self.eat_kw("condition") {
                self.expect(b':')?;
                condition = Some(self.parse_expr()?);
                continue;
            }
            return Err(self.err("syntax", "expected meta, strings, condition, or the end of the rule"));
        }
        let condition = condition.ok_or_else(|| self.err("syntax", "rule is missing a condition"))?;
        self.warn_unused(&name, &strings, &condition, warnings);
        self.rule = None;
        Ok(Rule { name, line, private, global, tags, meta, strings, condition, source_index: self.cur.index, source_path: self.cur.path.to_string() })
    }

    fn warn_unused(&self, name: &str, strings: &[YStr], condition: &Expr, warnings: &mut Vec<String>) {
        let mut used = Vec::new();
        collect_string_refs(condition, &mut used);
        if used.iter().any(|(pattern, _)| matches!(pattern, StrPat::All)) { return; }
        for item in strings {
            let covered = used.iter().any(|(pattern, _)| match pattern {
                StrPat::All => true,
                StrPat::Exact(ident) => ident == &item.ident || (ident.is_empty() && item.anonymous),
                StrPat::Prefix(prefix) => item.ident.starts_with(prefix),
            });
            if !covered {
                let shown = if item.anonymous { "$".into() } else { format!("${}", item.ident) };
                warnings.push(format!("warning: rule \"{name}\" in {}({}): string \"{shown}\" may be unused", self.cur.path, item.line));
            }
        }
    }

    fn parse_meta(&mut self) -> Result<Vec<Meta>, CompileError> {
        let mut meta = Vec::new();
        loop {
            self.skip()?;
            if !self.peek_ident() { break; }
            let mark = self.cur;
            let identifier = self.read_ident()?;
            self.skip()?;
            if self.peek() != Some(b'=') {
                self.cur = mark;
                break;
            }
            self.bump();
            self.skip()?;
            let (type_name, value) = if self.peek() == Some(b'"') {
                let bytes = self.read_text()?;
                match String::from_utf8(bytes.clone()) {
                    Ok(text) => ("string", s(&text)),
                    Err(_) => ("bytes", s(&hex_lower(&bytes))),
                }
            } else if self.eat_kw("true") {
                ("boolean", Bool(true))
            } else if self.eat_kw("false") {
                ("boolean", Bool(false))
            } else if self.peek_number() || self.peek() == Some(b'-') {
                let negative = self.eat_byte(b'-')?;
                let number = self.read_number()?;
                let number = if negative { -number } else { number };
                let value = if (-SAFE_INT..=SAFE_INT).contains(&number) { Num(number.to_string()) } else { Str(number.to_string()) };
                ("integer", value)
            } else {
                return Err(self.err("syntax", "metadata value must be a string, integer, or boolean"));
            };
            meta.push(Meta { identifier, type_name, value });
        }
        Ok(meta)
    }

    fn parse_strings(&mut self, jobs: &mut Vec<Job>) -> Result<Vec<YStr>, CompileError> {
        let mut strings = Vec::new();
        loop {
            self.skip()?;
            if self.peek() != Some(b'$') { break; }
            let line = self.cur.line;
            self.bump();
            let ident = self.read_ident_tail();
            let anonymous = ident.is_empty();
            if !anonymous && strings.iter().any(|item: &YStr| !item.anonymous && item.ident == ident) {
                return Err(self.err("duplicate", format!("duplicated string identifier \"${ident}\"")));
            }
            self.skip()?;
            self.expect(b'=')?;
            self.skip()?;
            let (needle, gap) = self.parse_pattern()?;
            let mods = self.parse_modifiers()?;
            let mut needle = apply_mods(needle, &mods);
            let mut gap = gap;
            if mods.nocase && (mods.base64 || mods.base64wide) {
                gap = Some("nocase combined with base64".into());
            }
            if let Needle::Regex { .. } = needle {
                if mods.wide {
                    if gap.is_none() { gap = Some("wide regular expression".into()); }
                    if !mods.ascii { needle = Needle::None; }
                }
            }
            if mods.xor.is_some() && (mods.base64 || mods.base64wide) {
                return Err(self.err("syntax", "xor cannot be combined with base64 or base64wide"));
            }
            let job = jobs.len();
            jobs.push(Job { needle, gap, fullword: mods.fullword });
            strings.push(YStr { ident, anonymous, private: mods.private, job, line });
        }
        Ok(strings)
    }

    fn parse_pattern(&mut self) -> Result<(Needle, Option<String>), CompileError> {
        self.skip()?;
        if self.peek() == Some(b'"') {
            return Ok((Needle::Text { raw: self.read_text()?, ascii: false, wide: false, nocase: false, fullword: false, xor: None, base64: false, base64wide: false, alphabet: standard_alphabet() }, None));
        }
        if self.peek() == Some(b'/') {
            let (source, nocase, dotall) = self.read_regex_literal()?;
            return match compile_regex(&source, nocase, dotall) {
                Ok(_) => Ok((Needle::Regex { source, nocase, dotall }, None)),
                Err(reason) if reason.starts_with("syntax: ") => Err(self.err("syntax", reason.trim_start_matches("syntax: ").to_string())),
                Err(reason) => Ok((Needle::None, Some(reason))),
            };
        }
        if self.peek() == Some(b'{') {
            self.bump();
            return match self.parse_hex() {
                Ok(items) => Ok((Needle::Hex(items), None)),
                Err(reason) if reason.starts_with("unhandled ") => {
                    self.finish_hex_token()?;
                    Ok((Needle::None, Some(reason.trim_start_matches("unhandled ").to_string())))
                }
                Err(reason) => Err(self.err("syntax", reason)),
            };
        }
        Err(self.err("syntax", "expected a text string, a regular expression, or a hex string"))
    }

    fn parse_modifiers(&mut self) -> Result<Mods, CompileError> {
        let mut mods = Mods::default();
        loop {
            self.skip()?;
            if self.eat_kw("ascii") { mods.ascii = true; }
            else if self.eat_kw("wide") { mods.wide = true; }
            else if self.eat_kw("nocase") { mods.nocase = true; }
            else if self.eat_kw("fullword") { mods.fullword = true; }
            else if self.eat_kw("private") { mods.private = true; }
            else if self.eat_kw("xor") { mods.xor = Some(self.parse_xor_range()?); }
            else if self.eat_kw("base64wide") { mods.base64wide = true; mods.alphabet = self.parse_alphabet()?; }
            else if self.eat_kw("base64") { mods.base64 = true; mods.alphabet = self.parse_alphabet()?; }
            else { break; }
        }
        Ok(mods)
    }

    fn parse_xor_range(&mut self) -> Result<(u8, u8), CompileError> {
        self.skip()?;
        if !self.eat_byte(b'(')? { return Ok((0, 255)); }
        let low = self.read_number()? as u32;
        self.skip()?;
        self.expect(b'-')?;
        let high = self.read_number()? as u32;
        self.expect(b')')?;
        if low > 255 || high > 255 || low > high {
            return Err(self.err("syntax", "xor range must be inside 0..255"));
        }
        Ok((low as u8, high as u8))
    }

    fn parse_alphabet(&mut self) -> Result<Vec<u8>, CompileError> {
        self.skip()?;
        if !self.eat_byte(b'(')? { return Ok(standard_alphabet()); }
        let bytes = self.read_text()?;
        self.expect(b')')?;
        if bytes.len() != 64 || bytes.iter().collect::<BTreeSet<_>>().len() != 64 {
            return Err(self.err("syntax", "base64 alphabet must be 64 distinct bytes"));
        }
        Ok(bytes)
    }

    fn parse_expr(&mut self) -> Result<Expr, CompileError> { self.parse_or() }

    fn parse_or(&mut self) -> Result<Expr, CompileError> {
        let mut left = self.parse_and()?;
        while self.eat_kw("or") {
            left = Expr::Or(Box::new(left), Box::new(self.parse_and()?));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, CompileError> {
        let mut left = self.parse_not()?;
        while self.eat_kw("and") {
            left = Expr::And(Box::new(left), Box::new(self.parse_not()?));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, CompileError> {
        if self.eat_kw("not") { Ok(Expr::Not(Box::new(self.parse_not()?))) } else { self.parse_cmp() }
    }

    fn parse_cmp(&mut self) -> Result<Expr, CompileError> {
        if self.looks_like_for() { return self.parse_for(); }
        if self.looks_like_of() { return self.parse_of(); }
        let mut left = self.parse_bitor()?;
        loop {
            let op = if self.eat_kw("icontains") { Some(Cmp::IContains) }
                else if self.eat_kw("istartswith") { Some(Cmp::IStarts) }
                else if self.eat_kw("iendswith") { Some(Cmp::IEnds) }
                else if self.eat_kw("iequals") { Some(Cmp::IEq) }
                else if self.eat_kw("contains") { Some(Cmp::Contains) }
                else if self.eat_kw("startswith") { Some(Cmp::Starts) }
                else if self.eat_kw("endswith") { Some(Cmp::Ends) }
                else if self.eat_kw("matches") { Some(Cmp::Matches) }
                else if self.eat_op("==") { Some(Cmp::Eq) }
                else if self.eat_op("!=") { Some(Cmp::Ne) }
                else if self.eat_op("<=") { Some(Cmp::Le) }
                else if self.eat_op(">=") { Some(Cmp::Ge) }
                else if self.eat_op("<") { Some(Cmp::Lt) }
                else if self.eat_op(">") { Some(Cmp::Gt) }
                else { None };
            let Some(op) = op else { break; };
            let right = if op == Cmp::Matches { self.parse_regex_expr()? } else { self.parse_bitor()? };
            left = Expr::Cmp(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_regex_expr(&mut self) -> Result<Expr, CompileError> {
        self.skip()?;
        if self.peek() == Some(b'/') {
            let (source, nocase, dotall) = self.read_regex_literal()?;
            return Ok(Expr::RegexLit(source, nocase, dotall));
        }
        self.parse_bitor()
    }

    fn parse_bitor(&mut self) -> Result<Expr, CompileError> {
        let mut left = self.parse_bitxor()?;
        while self.eat_op("|") { left = Expr::Arith(Arith::BitOr, Box::new(left), Box::new(self.parse_bitxor()?)); }
        Ok(left)
    }
    fn parse_bitxor(&mut self) -> Result<Expr, CompileError> {
        let mut left = self.parse_bitand()?;
        while self.eat_op("^") { left = Expr::Arith(Arith::BitXor, Box::new(left), Box::new(self.parse_bitand()?)); }
        Ok(left)
    }
    fn parse_bitand(&mut self) -> Result<Expr, CompileError> {
        let mut left = self.parse_shift()?;
        while self.eat_op("&") { left = Expr::Arith(Arith::BitAnd, Box::new(left), Box::new(self.parse_shift()?)); }
        Ok(left)
    }
    fn parse_shift(&mut self) -> Result<Expr, CompileError> {
        let mut left = self.parse_sum()?;
        loop {
            let op = if self.eat_op("<<") { Some(Arith::Shl) } else if self.eat_op(">>") { Some(Arith::Shr) } else { None };
            let Some(op) = op else { break; };
            left = Expr::Arith(op, Box::new(left), Box::new(self.parse_sum()?));
        }
        Ok(left)
    }
    fn parse_sum(&mut self) -> Result<Expr, CompileError> {
        let mut left = self.parse_prod()?;
        loop {
            let op = if self.eat_op("+") { Some(Arith::Add) } else if self.eat_op("-") { Some(Arith::Sub) } else { None };
            let Some(op) = op else { break; };
            left = Expr::Arith(op, Box::new(left), Box::new(self.parse_prod()?));
        }
        Ok(left)
    }
    fn parse_prod(&mut self) -> Result<Expr, CompileError> {
        let mut left = self.parse_unary()?;
        loop {
            let op = if self.eat_op("*") { Some(Arith::Mul) } else if self.eat_op("%") { Some(Arith::Mod) } else if self.eat_op("/") { Some(Arith::Div) } else { None };
            let Some(op) = op else { break; };
            left = Expr::Arith(op, Box::new(left), Box::new(self.parse_unary()?));
        }
        Ok(left)
    }
    fn parse_unary(&mut self) -> Result<Expr, CompileError> {
        if self.eat_op("-") { return Ok(Expr::Neg(Box::new(self.parse_unary()?))); }
        if self.eat_op("~") { return Ok(Expr::BitNot(Box::new(self.parse_unary()?))); }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, CompileError> {
        self.skip()?;
        if self.eat_kw("true") { return Ok(Expr::Bool(true)); }
        if self.eat_kw("false") { return Ok(Expr::Bool(false)); }
        if self.eat_kw("filesize") { return Ok(Expr::Filesize); }
        if self.eat_kw("entrypoint") || self.eat_kw("entry_point") { return Ok(Expr::Entrypoint); }
        if self.eat_kw("defined") { return Ok(Expr::Defined(Box::new(self.parse_unary()?))); }
        if self.eat_byte(b'(')? {
            let inner = self.parse_expr()?;
            self.expect(b')')?;
            return Ok(inner);
        }
        if self.peek() == Some(b'$') {
            let name = self.read_sigil_name()?;
            return self.string_postfix(name);
        }
        if self.peek() == Some(b'#') {
            self.bump();
            return Ok(Expr::Count(self.read_ident_tail()));
        }
        if self.peek() == Some(b'@') {
            self.bump();
            let name = self.read_ident_tail();
            if self.eat_byte(b'[')? {
                let index = self.parse_expr()?;
                self.expect(b']')?;
                return Ok(Expr::Offset(name, Some(Box::new(index))));
            }
            return Ok(Expr::Offset(name, None));
        }
        if self.peek() == Some(b'!') {
            self.bump();
            let name = self.read_ident_tail();
            if self.eat_byte(b'[')? {
                let index = self.parse_expr()?;
                self.expect(b']')?;
                return Ok(Expr::Length(name, Some(Box::new(index))));
            }
            return Ok(Expr::Length(name, None));
        }
        if self.peek() == Some(b'"') { return Ok(Expr::Literal(self.read_text()?)); }
        if self.peek() == Some(b'/') {
            let (source, nocase, dotall) = self.read_regex_literal()?;
            return Ok(Expr::RegexLit(source, nocase, dotall));
        }
        if self.peek_number() { return Ok(Expr::Num(self.read_number()?)); }
        if self.peek_ident() {
            let name = self.read_ident()?;
            if matches!(name.as_str(), "int64" | "uint64" | "int64be" | "uint64be") {
                self.skip()?;
                if self.peek() == Some(b'(') {
                    self.bump();
                    let _argument = self.parse_expr()?;
                    self.expect(b')')?;
                    return Ok(Expr::Gap("64-bit integer read".into()));
                }
            }
            if let Some(kind) = int_kind(&name) {
                self.skip()?;
                if self.peek() == Some(b'(') {
                    self.bump();
                    let arg = self.parse_expr()?;
                    self.expect(b')')?;
                    return Ok(Expr::Read(kind, Box::new(arg)));
                }
            }
            if self.eat_byte(b'.')? {
                let mut path = vec![name];
                loop {
                    path.push(self.read_ident()?);
                    self.skip()?;
                    if self.peek() != Some(b'.') { break; }
                    self.bump();
                }
                return Ok(Expr::Module(path));
            }
            return Ok(Expr::Name(name));
        }
        Err(self.err("syntax", "unexpected token in condition"))
    }

    fn string_postfix(&mut self, name: String) -> Result<Expr, CompileError> {
        if self.eat_kw("at") {
            return Ok(Expr::StrAt(name, Box::new(self.parse_unary()?)));
        }
        if self.eat_kw("in") {
            self.expect(b'(')?;
            let low = self.parse_bitor()?;
            self.expect_op("..")?;
            let high = self.parse_bitor()?;
            self.expect(b')')?;
            return Ok(Expr::StrIn(name, Box::new(low), Box::new(high)));
        }
        Ok(Expr::StrBool(name))
    }

    fn looks_like_for(&self) -> bool {
        let mut probe = self.clone();
        let _ = probe.skip();
        probe.eat_kw("for")
    }
    fn looks_like_of(&self) -> bool {
        let mut probe = self.clone();
        let _ = probe.skip();
        let quant = probe.eat_kw("any") || probe.eat_kw("all") || probe.eat_kw("none") || probe.peek_number();
        if probe.peek_number() { let _ = probe.read_number(); }
        quant && probe.eat_kw("of")
    }

    fn parse_for(&mut self) -> Result<Expr, CompileError> {
        self.eat_kw("for");
        let quant = self.parse_quant()?;
        if self.eat_kw("of") {
            let set = self.parse_string_set()?;
            self.expect(b':')?;
            self.expect(b'(')?;
            let body = self.parse_expr()?;
            self.expect(b')')?;
            return Ok(Expr::For { quant, var: None, iter: Iter::Strings(set), body: Box::new(body) });
        }
        let var = self.read_ident()?;
        if !self.eat_kw("in") { return Err(self.err("syntax", "expected in")); }
        let iter = self.parse_iter()?;
        self.expect(b':')?;
        self.expect(b'(')?;
        let body = self.parse_expr()?;
        self.expect(b')')?;
        Ok(Expr::For { quant, var: Some(var), iter, body: Box::new(body) })
    }

    fn parse_of(&mut self) -> Result<Expr, CompileError> {
        let quant = self.parse_quant()?;
        if !self.eat_kw("of") { return Err(self.err("syntax", "expected of")); }
        let set = self.parse_string_set()?;
        let range = if self.eat_kw("in") {
            self.expect(b'(')?;
            let low = self.parse_bitor()?;
            self.expect_op("..")?;
            let high = self.parse_bitor()?;
            self.expect(b')')?;
            Some((Box::new(low), Box::new(high)))
        } else { None };
        Ok(Expr::Of { quant, set, range })
    }

    fn parse_quant(&mut self) -> Result<Quant, CompileError> {
        if self.eat_kw("any") { Ok(Quant::Any) }
        else if self.eat_kw("all") { Ok(Quant::All) }
        else if self.eat_kw("none") { Ok(Quant::None) }
        else { Ok(Quant::Num(Box::new(self.parse_unary()?))) }
    }

    fn parse_string_set(&mut self) -> Result<StringSet, CompileError> {
        if self.eat_kw("them") { return Ok(StringSet::Them); }
        self.expect(b'(')?;
        let mut items = Vec::new();
        loop {
            items.push(self.parse_string_pattern()?);
            self.skip()?;
            if !self.eat_byte(b',')? { break; }
        }
        self.expect(b')')?;
        Ok(StringSet::List(items))
    }

    fn parse_string_pattern(&mut self) -> Result<StrPat, CompileError> {
        self.skip()?;
        if self.eat_kw("them") { return Ok(StrPat::All); }
        self.expect(b'$')?;
        let name = self.read_ident_tail();
        if self.eat_byte(b'*')? {
            if name.is_empty() { return Ok(StrPat::All); }
            return Ok(StrPat::Prefix(name));
        }
        Ok(StrPat::Exact(name))
    }

    fn parse_iter(&mut self) -> Result<Iter, CompileError> {
        self.expect(b'(')?;
        self.skip()?;
        if self.peek() == Some(b'$') || self.at_kw("them") {
            let set = if self.at_kw("them") && !self.followed_by_comma_or_dollar() {
                self.eat_kw("them");
                let set = StringSet::Them;
                self.expect(b')')?;
                return Ok(Iter::Strings(set));
            } else {
                let mut items = Vec::new();
                loop {
                    items.push(self.parse_string_pattern()?);
                    self.skip()?;
                    if !self.eat_byte(b',')? { break; }
                }
                StringSet::List(items)
            };
            self.expect(b')')?;
            return Ok(Iter::Strings(set));
        }
        let first = self.parse_bitor()?;
        if self.eat_op("..") {
            let second = self.parse_bitor()?;
            self.expect(b')')?;
            return Ok(Iter::Range(Box::new(first), Box::new(second)));
        }
        let mut items = vec![first];
        while self.eat_byte(b',')? { items.push(self.parse_expr()?); }
        self.expect(b')')?;
        Ok(Iter::List(items))
    }

    fn followed_by_comma_or_dollar(&self) -> bool {
        let mut probe = self.clone();
        let _ = probe.skip();
        if !probe.eat_kw("them") { return false; }
        let _ = probe.skip();
        probe.peek() == Some(b',')
    }

    fn finish_hex_token(&mut self) -> Result<(), CompileError> {
        let mut depth = 0i32;
        loop {
            self.skip()?;
            match self.peek() {
                None => return Err(self.err("syntax", "unclosed hex string")),
                Some(b'(') => {
                    self.bump();
                    depth += 1;
                }
                Some(b')') => {
                    self.bump();
                    if depth > 0 { depth -= 1; }
                }
                Some(b'}') if depth == 0 => {
                    self.bump();
                    return Ok(());
                }
                Some(_) => { self.bump(); }
            }
        }
    }

    fn parse_hex(&mut self) -> Result<Vec<HItem>, String> {
        let items = self.parse_hex_seq()?;
        if items.is_empty() { return Err("empty hex strings are not allowed".into()); }
        self.skip().map_err(|error| error.message)?;
        if self.peek() != Some(b'}') { return Err("expected the end of the hex string".into()); }
        self.bump();
        Ok(items)
    }

    fn parse_hex_seq(&mut self) -> Result<Vec<HItem>, String> {
        let mut items = Vec::new();
        loop {
            self.skip().map_err(|error| error.message)?;
            match self.peek() {
                Some(b'}' | b')' | b'|') | None => break,
                Some(b'(') => {
                    self.bump();
                    let mut options = Vec::new();
                    loop {
                        options.push(self.parse_hex_seq()?);
                        self.skip().map_err(|error| error.message)?;
                        if self.peek() == Some(b'|') { self.bump(); continue; }
                        break;
                    }
                    if self.peek() != Some(b')') { return Err("unclosed hex alternative".into()); }
                    self.bump();
                    items.push(HItem::Alt(options));
                }
                Some(b'[') => items.push(self.parse_hex_jump()?),
                Some(b'~') => return Err("unhandled hex negation".into()),
                Some(byte) if byte.is_ascii_hexdigit() || byte == b'?' => items.push(self.parse_hex_byte()?),
                _ => return Err("invalid hex string token".into()),
            }
        }
        Ok(items)
    }

    fn parse_hex_byte(&mut self) -> Result<HItem, String> {
        let high = self.hex_nibble()?;
        let low = self.hex_nibble()?;
        let mut value = 0u8;
        let mut mask = 0u8;
        if let Some(nibble) = high { value |= nibble << 4; mask |= 0xf0; }
        if let Some(nibble) = low { value |= nibble; mask |= 0x0f; }
        Ok(HItem::Byte { value, mask })
    }

    fn hex_nibble(&mut self) -> Result<Option<u8>, String> {
        let byte = self.bump().ok_or_else(|| "truncated hex byte".to_string())?;
        if byte == b'?' { return Ok(None); }
        if byte.is_ascii_hexdigit() { return Ok(Some(hex_val(byte))); }
        Err("invalid hex nibble".into())
    }

    fn parse_hex_jump(&mut self) -> Result<HItem, String> {
        self.bump();
        self.skip().map_err(|error| error.message)?;
        let low = if self.peek().is_some_and(|byte| byte.is_ascii_digit()) { self.read_number().map_err(|error| error.message)? as u32 } else { 0 };
        self.skip().map_err(|error| error.message)?;
        let high = if self.peek() == Some(b'-') {
            self.bump();
            self.skip().map_err(|error| error.message)?;
            if self.peek().is_some_and(|byte| byte.is_ascii_digit()) { self.read_number().map_err(|error| error.message)? as u32 } else { u32::MAX }
        } else { low };
        self.skip().map_err(|error| error.message)?;
        if self.peek() != Some(b']') { return Err("unclosed hex jump".into()); }
        self.bump();
        if low > high && high != u32::MAX { return Err("hex jump range is reversed".into()); }
        Ok(HItem::Jump { min: low, max: high })
    }

    fn err(&self, kind: &'static str, message: impl Into<String>) -> CompileError {
        CompileError { kind, source: Some(self.cur.path.to_string()), line: Some(self.cur.line), rule: self.rule.clone(), message: message.into(), index: self.cur.index }
    }
    fn eof(&self) -> bool { self.cur.i >= self.cur.b.len() }
    fn peek(&self) -> Option<u8> { self.cur.b.get(self.cur.i).copied() }
    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.cur.i += 1;
        if byte == b'\n' { self.cur.line += 1; }
        Some(byte)
    }
    fn skip(&mut self) -> Result<(), CompileError> {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) { self.bump(); }
            if self.starts(b"//") {
                while let Some(byte) = self.bump() { if byte == b'\n' { break; } }
                continue;
            }
            if self.starts(b"/*") {
                self.bump(); self.bump();
                let mut closed = false;
                while self.peek().is_some() {
                    if self.starts(b"*/") { self.bump(); self.bump(); closed = true; break; }
                    self.bump();
                }
                if !closed { return Err(self.err("syntax", "unclosed block comment")); }
                continue;
            }
            break;
        }
        Ok(())
    }
    fn starts(&self, prefix: &[u8]) -> bool { self.cur.b[self.cur.i..].starts_with(prefix) }
    fn eat_byte(&mut self, byte: u8) -> Result<bool, CompileError> {
        self.skip()?;
        if self.peek() == Some(byte) { self.bump(); Ok(true) } else { Ok(false) }
    }
    fn expect(&mut self, byte: u8) -> Result<(), CompileError> {
        if self.eat_byte(byte)? { Ok(()) } else { Err(self.err("syntax", format!("expected '{}'", byte as char))) }
    }
    fn eat_kw(&mut self, word: &str) -> bool {
        if self.skip().is_err() { return false; }
        let rest = &self.cur.b[self.cur.i..];
        let bytes = word.as_bytes();
        if rest.len() >= bytes.len() && rest[..bytes.len()].eq_ignore_ascii_case(bytes) && !rest.get(bytes.len()).copied().is_some_and(is_ident) {
            let line = self.cur.line;
            self.cur.i += bytes.len();
            self.cur.line = line + rest[..bytes.len()].iter().filter(|byte| **byte == b'\n').count() as u32;
            true
        } else { false }
    }
    fn at_kw(&self, word: &str) -> bool {
        let mut probe = self.clone();
        probe.eat_kw(word)
    }
    fn eat_op(&mut self, op: &str) -> bool {
        if self.skip().is_err() { return false; }
        if self.starts(op.as_bytes()) {
            for _ in 0..op.len() { self.bump(); }
            true
        } else { false }
    }
    fn expect_op(&mut self, op: &str) -> Result<(), CompileError> {
        if self.eat_op(op) { Ok(()) } else { Err(self.err("syntax", format!("expected {op}"))) }
    }
    fn peek_ident(&mut self) -> bool {
        if self.skip().is_err() { return false; }
        self.peek().is_some_and(|byte| is_letter(byte) || byte == b'_')
    }
    fn peek_number(&mut self) -> bool {
        if self.skip().is_err() { return false; }
        self.peek().is_some_and(|byte| byte.is_ascii_digit())
    }
    fn read_ident(&mut self) -> Result<String, CompileError> {
        self.skip()?;
        if !self.peek().is_some_and(|byte| is_letter(byte) || byte == b'_') {
            return Err(self.err("syntax", "expected an identifier"));
        }
        Ok(self.read_ident_tail())
    }
    fn read_ident_tail(&mut self) -> String {
        let mut out = String::new();
        while self.peek().is_some_and(is_ident) {
            out.push(self.bump().unwrap() as char);
        }
        out
    }
    fn read_sigil_name(&mut self) -> Result<String, CompileError> {
        self.bump();
        Ok(self.read_ident_tail())
    }
    fn read_number(&mut self) -> Result<i128, CompileError> {
        self.skip()?;
        let start_line = self.cur.line;
        let mut text = String::new();
        if self.peek() == Some(b'0') {
            text.push(self.bump().unwrap() as char);
            if self.peek() == Some(b'x') || self.peek() == Some(b'X') {
                self.bump();
                let mut hex = String::new();
                while self.peek().is_some_and(|byte| byte.is_ascii_hexdigit()) { hex.push(self.bump().unwrap() as char); }
                if hex.is_empty() { return Err(self.err("syntax", "incomplete hexadecimal number")); }
                return i128::from_str_radix(&hex, 16).map_err(|_| self.err("syntax", "hexadecimal number is out of range"));
            }
            if self.peek() == Some(b'o') || self.peek() == Some(b'O') {
                self.bump();
                let mut oct = String::new();
                while self.peek().is_some_and(|byte| (b'0'..=b'7').contains(&byte)) { oct.push(self.bump().unwrap() as char); }
                if oct.is_empty() { return Err(self.err("syntax", "incomplete octal number")); }
                return i128::from_str_radix(&oct, 8).map_err(|_| self.err("syntax", "octal number is out of range"));
            }
        }
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) { text.push(self.bump().unwrap() as char); }
        if text.is_empty() { return Err(CompileError { kind: "syntax", source: Some(self.cur.path.to_string()), line: Some(start_line), rule: self.rule.clone(), message: "expected a number".into(), index: self.cur.index }); }
        let mut value = text.parse::<i128>().map_err(|_| self.err("syntax", "number is out of range"))?;
        if self.peek() == Some(b'K') || self.peek() == Some(b'M') {
            let unit = self.bump().unwrap();
            if self.peek() != Some(b'B') { return Err(self.err("syntax", "expected KB or MB")); }
            self.bump();
            let scale: i128 = if unit == b'K' { 1024 } else { 1024 * 1024 };
            value = value.checked_mul(scale).ok_or_else(|| self.err("syntax", "number is out of range"))?;
        }
        Ok(value)
    }
    fn read_text(&mut self) -> Result<Vec<u8>, CompileError> {
        self.skip()?;
        if self.peek() != Some(b'"') { return Err(self.err("syntax", "expected a string")); }
        self.bump();
        let mut out = Vec::new();
        loop {
            let Some(byte) = self.bump() else { return Err(self.err("syntax", "unclosed string")); };
            if byte == b'"' { break; }
            if byte == b'\n' { return Err(self.err("syntax", "unclosed string")); }
            if byte == b'\\' {
                let Some(esc) = self.bump() else { return Err(self.err("syntax", "unclosed string escape")); };
                match esc {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'\'' => out.push(b'\''),
                    b'x' => {
                        let high = self.bump().ok_or_else(|| self.err("syntax", "bad hex escape"))?;
                        let low = self.bump().ok_or_else(|| self.err("syntax", "bad hex escape"))?;
                        if !high.is_ascii_hexdigit() || !low.is_ascii_hexdigit() { return Err(self.err("syntax", "bad hex escape")); }
                        out.push((hex_val(high) << 4) | hex_val(low));
                    }
                    b'0'..=b'7' => {
                        let mut value = (esc - b'0') as u16;
                        for _ in 0..2 {
                            if self.peek().is_some_and(|byte| (b'0'..=b'7').contains(&byte)) {
                                value = (value << 3) | (self.bump().unwrap() - b'0') as u16;
                            }
                        }
                        out.push(value as u8);
                    }
                    _ => return Err(self.err("syntax", "unknown string escape")),
                }
            } else { out.push(byte); }
        }
        if out.is_empty() { return Err(self.err("syntax", "empty strings are not allowed")); }
        Ok(out)
    }
    fn read_regex_literal(&mut self) -> Result<(String, bool, bool), CompileError> {
        self.skip()?;
        if self.peek() != Some(b'/') { return Err(self.err("syntax", "expected a regular expression")); }
        self.bump();
        let mut out = String::new();
        loop {
            let Some(byte) = self.bump() else { return Err(self.err("syntax", "unclosed regular expression")); };
            if byte == b'\n' { return Err(self.err("syntax", "unclosed regular expression")); }
            if byte == b'\\' {
                let Some(esc) = self.bump() else { return Err(self.err("syntax", "unclosed regular expression")); };
                out.push('\\');
                out.push(esc as char);
                continue;
            }
            if byte == b'/' { break; }
            out.push(byte as char);
        }
        let nocase = if self.peek() == Some(b'i') { self.bump(); true } else { false };
        let dotall = if self.peek() == Some(b's') { self.bump(); true } else { false };
        if out.is_empty() { return Err(self.err("syntax", "empty regular expressions are not allowed")); }
        Ok((out, nocase, dotall))
    }
}

impl Clone for Parser<'_> {
    fn clone(&self) -> Self { Self { cur: self.cur, rule: self.rule.clone() } }
}

#[derive(Clone, Default)]
struct Mods {
    ascii: bool,
    wide: bool,
    nocase: bool,
    fullword: bool,
    private: bool,
    xor: Option<(u8, u8)>,
    base64: bool,
    base64wide: bool,
    alphabet: Vec<u8>,
}

fn apply_mods(needle: Needle, mods: &Mods) -> Needle {
    match needle {
        Needle::Text { raw, .. } => Needle::Text {
            raw,
            ascii: mods.ascii || !mods.wide,
            wide: mods.wide,
            nocase: mods.nocase,
            fullword: mods.fullword,
            xor: mods.xor,
            base64: mods.base64,
            base64wide: mods.base64wide,
            alphabet: if mods.alphabet.is_empty() { standard_alphabet() } else { mods.alphabet.clone() },
        },
        Needle::Regex { source, nocase, dotall } => Needle::Regex {
            source,
            nocase: nocase || mods.nocase,
            dotall,
        },
        other => other,
    }
}

fn standard_alphabet() -> Vec<u8> { b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".to_vec() }
fn hex_val(byte: u8) -> u8 { match byte { b'0'..=b'9' => byte - b'0', b'a'..=b'f' => byte - b'a' + 10, _ => byte - b'A' + 10 } }
fn hex_lower(bytes: &[u8]) -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() }

fn int_kind(name: &str) -> Option<IntKind> {
    Some(match name {
        "int8" | "int8be" => IntKind::I8,
        "int16" => IntKind::I16,
        "int16be" => IntKind::I16Be,
        "int32" => IntKind::I32,
        "int32be" => IntKind::I32Be,
        "uint8" | "uint8be" => IntKind::U8,
        "uint16" => IntKind::U16,
        "uint16be" => IntKind::U16Be,
        "uint32" => IntKind::U32,
        "uint32be" => IntKind::U32Be,
        _ => return None,
    })
}

include!("yara_matches_eval.inc.rs");
