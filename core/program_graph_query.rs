//! Pattern query language over a program graph.
//!
//! A query names node and edge patterns, joins them into a chain, filters the
//! bindings, projects columns and orders the result:
//!
//! ```
//! MATCH (a:Function {name: "load"})-[r:calls]->(b:Method)
//! WHERE NOT b.kind = "Local"
//! RETURN a.name AS callee, b.label AS target, count(*) AS hits
//! ORDER BY callee ASC
//! LIMIT 10 OFFSET 0
//! ```
//!
//! Node patterns carry an optional label, an optional kind and property
//! filters. Edge patterns carry an optional label, an optional kind, property
//! filters and a hop range; `*` alone means one to eight hops. Filters
//! compare a property with a literal and support equality, inequality and
//! ordering. A query that does not parse is rejected with the reason; it is
//! never silently reduced to something else.
use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;
use super::program_graph::*;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Num(String),
    Punct(String),
    Eof,
}

fn lex(source: &str) -> Result<Vec<Tok>> {
    let chars: Vec<char> = source.chars().collect();
    let mut out: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("Query error: unterminated block comment".into());
            }
            continue;
        }
        if c == '"' || c == '\'' {
            let quote = c;
            i += 1;
            let mut text = String::new();
            let mut closed = false;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' {
                    i += 1;
                    let Some(esc) = chars.get(i).copied() else { break };
                    match esc {
                        'n' => text.push('\n'),
                        'r' => text.push('\r'),
                        't' => text.push('\t'),
                        '0' => text.push('\0'),
                        '\\' => text.push('\\'),
                        '"' => text.push('"'),
                        '\'' => text.push('\''),
                        'u' => {
                            let hex: String = chars.iter().skip(i + 1).take(4).collect();
                            if hex.len() == 4 {
                                if let Ok(code) = u32::from_str_radix(&hex, 16) {
                                    if let Some(decoded) = char::from_u32(code) {
                                        text.push(decoded);
                                    }
                                }
                                i += 4;
                            }
                        }
                        other => text.push(other),
                    }
                    i += 1;
                    continue;
                }
                if ch == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                text.push(ch);
                i += 1;
            }
            if !closed {
                return Err("Query error: unterminated string literal".into());
            }
            out.push(Tok::Str(text));
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            if chars.get(i) == Some(&'.') && chars.get(i + 1).is_some_and(|d| d.is_ascii_digit()) {
                i += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
            }
            out.push(Tok::Num(chars[start..i].iter().collect()));
            continue;
        }
        if c.is_alphabetic() || c == '_' || c == '$' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '$') {
                i += 1;
            }
            out.push(Tok::Ident(chars[start..i].iter().collect()));
            continue;
        }
        let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        if matches!(two.as_str(), "!=" | "<>" | "<=" | ">=" | "->" | "<-" | "..") {
            out.push(Tok::Punct(two));
            i += 2;
            continue;
        }
        if "()[]{}:,=.!<>-+*".contains(c) {
            out.push(Tok::Punct(c.to_string()));
            i += 1;
            continue;
        }
        return Err(format!("Query error: unexpected character {c}"));
    }
    out.push(Tok::Eof);
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dir {
    Out,
    In,
}

#[derive(Clone, Debug, PartialEq)]
struct Filter {
    key: String,
    op: Op,
    value: Json,
}

#[derive(Clone, Debug, PartialEq)]
struct NodePat {
    var: Option<String>,
    kind: Option<NodeKind>,
    filters: Vec<Filter>,
}

#[derive(Clone, Debug, PartialEq)]
struct RelPat {
    var: Option<String>,
    kind: Option<EdgeKind>,
    dir: Dir,
    min: usize,
    max: usize,
    filters: Vec<Filter>,
}

#[derive(Clone, Debug, PartialEq)]
struct Link {
    rel: RelPat,
    node: NodePat,
}

#[derive(Clone, Debug, PartialEq)]
struct Chain {
    first: NodePat,
    links: Vec<Link>,
}

#[derive(Clone, Debug, PartialEq)]
enum Expr {
    Lit(Json),
    Var(String),
    Prop(String, String),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cmp(Op, Box<Expr>, Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
enum ProjExpr {
    Value(Expr),
    Count(Option<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
struct Proj {
    expr: ProjExpr,
    label: String,
    alias: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct Projection {
    star: bool,
    items: Vec<Proj>,
}

#[derive(Clone, Debug, PartialEq)]
struct OrderTerm {
    expr: Expr,
    descending: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct Query {
    chains: Vec<Chain>,
    filter: Option<Expr>,
    projection: Projection,
    order: Vec<OrderTerm>,
    limit: Option<usize>,
    offset: Option<usize>,
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn bump(&mut self) -> Tok {
        let tok = self.toks.get(self.pos).cloned().unwrap_or(Tok::Eof);
        self.pos += 1;
        tok
    }

    fn fail(&self, what: &str) -> String {
        format!("Query error: expected {what} at token {}", self.pos)
    }

    fn is_word(&self, word: &str) -> bool {
        matches!(self.peek(), Tok::Ident(text) if text.eq_ignore_ascii_case(word))
    }

    fn eat_word(&mut self, word: &str) -> bool {
        if self.is_word(word) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn is_punct(&self, punct: &str) -> bool {
        matches!(self.peek(), Tok::Punct(text) if text == punct)
    }

    fn eat_punct(&mut self, punct: &str) -> bool {
        if self.is_punct(punct) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, punct: &str) -> Result<()> {
        if self.eat_punct(punct) {
            Ok(())
        } else {
            Err(self.fail(&format!("'{punct}'")))
        }
    }

    fn word(&mut self) -> Result<String> {
        match self.bump() {
            Tok::Ident(text) => Ok(text),
            _ => {
                self.pos -= 1;
                Err(self.fail("a name"))
            }
        }
    }

    fn number(&mut self) -> Result<usize> {
        match self.peek().clone() {
            Tok::Num(text) => {
                self.pos += 1;
                text.parse::<usize>()
                    .map_err(|_| format!("Query error: {text} is not a whole number"))
            }
            _ => Err(self.fail("a whole number")),
        }
    }
}

fn parse_query(source: &str) -> Result<Query> {
    let toks = lex(source)?;
    let mut parser = Parser { toks, pos: 0 };
    if !parser.eat_word("MATCH") {
        return Err("Query error: a query starts with MATCH".into());
    }
    let mut chains = Vec::new();
    loop {
        chains.push(parse_chain(&mut parser)?);
        if !parser.eat_punct(",") {
            break;
        }
    }
    let filter = if parser.eat_word("WHERE") {
        Some(parse_expr(&mut parser)?)
    } else {
        None
    };
    if !parser.eat_word("RETURN") {
        return Err("Query error: a query needs a RETURN clause".into());
    }
    let projection = parse_projection(&mut parser)?;
    let mut order = Vec::new();
    if parser.eat_word("ORDER") {
        if !parser.eat_word("BY") {
            return Err("Query error: ORDER must be followed by BY".into());
        }
        loop {
            let expr = parse_expr(&mut parser)?;
            let descending = if parser.eat_word("DESC") {
                true
            } else {
                parser.eat_word("ASC");
                false
            };
            order.push(OrderTerm { expr, descending });
            if !parser.eat_punct(",") {
                break;
            }
        }
    }
    let limit = if parser.eat_word("LIMIT") {
        Some(parser.number()?)
    } else {
        None
    };
    let offset = if parser.eat_word("OFFSET") {
        Some(parser.number()?)
    } else {
        None
    };
    if !matches!(parser.peek(), Tok::Eof) {
        return Err(format!(
            "Query error: unexpected trailing input at token {}",
            parser.pos
        ));
    }
    Ok(Query {
        chains,
        filter,
        projection,
        order,
        limit,
        offset,
    })
}

fn parse_chain(parser: &mut Parser) -> Result<Chain> {
    let first = parse_node_pattern(parser)?;
    let mut links = Vec::new();
    while parser.is_punct("-") || parser.is_punct("<-") {
        let rel = parse_rel_pattern(parser)?;
        let node = parse_node_pattern(parser)?;
        links.push(Link { rel, node });
    }
    Ok(Chain { first, links })
}

fn parse_node_pattern(parser: &mut Parser) -> Result<NodePat> {
    parser.expect_punct("(")?;
    let var = if matches!(parser.peek(), Tok::Ident(_)) {
        Some(parser.word()?)
    } else {
        None
    };
    let kind = if parser.eat_punct(":") {
        let name = parser.word()?;
        Some(NodeKind::parse(&name).ok_or_else(|| format!("Query error: unknown node kind {name}"))?)
    } else {
        None
    };
    let filters = parse_filters(parser)?;
    parser.expect_punct(")")?;
    Ok(NodePat { var, kind, filters })
}

fn parse_rel_pattern(parser: &mut Parser) -> Result<RelPat> {
    let dir = if parser.eat_punct("<-") {
        Dir::In
    } else {
        parser.expect_punct("-")?;
        Dir::Out
    };
    parser.expect_punct("[")?;
    let var = if matches!(parser.peek(), Tok::Ident(_)) && !parser.is_word("WHERE") {
        Some(parser.word()?)
    } else {
        None
    };
    let kind = if parser.eat_punct(":") {
        let name = parser.word()?;
        Some(EdgeKind::parse(&name).ok_or_else(|| format!("Query error: unknown edge kind {name}"))?)
    } else {
        None
    };
    let (min, max) = if parser.eat_punct("*") {
        if matches!(parser.peek(), Tok::Num(_)) {
            let low = parser.number()?;
            if parser.eat_punct("..") {
                let high = parser.number()?;
                (low, high)
            } else {
                (low, low)
            }
        } else if parser.eat_punct("..") {
            let high = parser.number()?;
            (1usize, high)
        } else {
            (1usize, MAX_VARIABLE_LENGTH)
        }
    } else {
        (1usize, 1usize)
    };
    let filters = parse_filters(parser)?;
    parser.expect_punct("]")?;
    if parser.eat_punct("->") {
    } else {
        return Err(parser.fail("'->' or '<-' after the edge pattern"));
    }
    Ok(RelPat {
        var,
        kind,
        dir,
        min,
        max,
        filters,
    })
}

fn parse_filters(parser: &mut Parser) -> Result<Vec<Filter>> {
    let mut filters = Vec::new();
    if !parser.eat_punct("{") {
        return Ok(filters);
    }
    if parser.eat_punct("}") {
        return Ok(filters);
    }
    loop {
        let key = parser.word()?;
        let op = if parser.eat_punct("!=") || parser.eat_punct("<>") {
            Op::Ne
        } else if parser.eat_punct("<=") {
            Op::Le
        } else if parser.eat_punct(">=") {
            Op::Ge
        } else if parser.eat_punct("<") {
            Op::Lt
        } else if parser.eat_punct(">") {
            Op::Gt
        } else if parser.eat_punct("=") {
            Op::Eq
        } else if parser.eat_punct(":") {
            if parser.eat_punct("!=") || parser.eat_punct("<>") {
                Op::Ne
            } else if parser.eat_punct("<=") {
                Op::Le
            } else if parser.eat_punct(">=") {
                Op::Ge
            } else if parser.eat_punct("<") {
                Op::Lt
            } else if parser.eat_punct(">") {
                Op::Gt
            } else {
                Op::Eq
            }
        } else {
            return Err(parser.fail("a property comparison"));
        };
        let value = parse_literal(parser)?;
        filters.push(Filter { key, op, value });
        if parser.eat_punct(",") {
            continue;
        }
        parser.expect_punct("}")?;
        break;
    }
    Ok(filters)
}

fn parse_literal(parser: &mut Parser) -> Result<Json> {
    match parser.peek().clone() {
        Tok::Str(text) => {
            parser.pos += 1;
            Ok(Str(text))
        }
        Tok::Num(text) => {
            parser.pos += 1;
            Ok(Num(text))
        }
        Tok::Ident(text) => {
            parser.pos += 1;
            Ok(match text.to_ascii_lowercase().as_str() {
                "true" => Bool(true),
                "false" => Bool(false),
                "null" => Null,
                _ => {
                    return Err(format!("Query error: {text} is not a literal"));
                }
            })
        }
        _ => Err(parser.fail("a literal")),
    }
}

fn parse_expr(parser: &mut Parser) -> Result<Expr> {
    parse_or(parser)
}

fn parse_or(parser: &mut Parser) -> Result<Expr> {
    let mut left = parse_and(parser)?;
    while parser.eat_word("OR") {
        let right = parse_and(parser)?;
        left = Expr::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(parser: &mut Parser) -> Result<Expr> {
    let mut left = parse_not(parser)?;
    while parser.eat_word("AND") {
        let right = parse_not(parser)?;
        left = Expr::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_not(parser: &mut Parser) -> Result<Expr> {
    if parser.eat_word("NOT") {
        let inner = parse_not(parser)?;
        return Ok(Expr::Not(Box::new(inner)));
    }
    parse_cmp(parser)
}

fn parse_cmp(parser: &mut Parser) -> Result<Expr> {
    let left = parse_additive(parser)?;
    let op = if parser.eat_punct("!=") || parser.eat_punct("<>") {
        Some(Op::Ne)
    } else if parser.eat_punct("<=") {
        Some(Op::Le)
    } else if parser.eat_punct(">=") {
        Some(Op::Ge)
    } else if parser.eat_punct("=") {
        Some(Op::Eq)
    } else if parser.eat_punct("<") {
        Some(Op::Lt)
    } else if parser.eat_punct(">") {
        Some(Op::Gt)
    } else {
        None
    };
    let Some(op) = op else {
        return Ok(left);
    };
    let right = parse_additive(parser)?;
    Ok(Expr::Cmp(op, Box::new(left), Box::new(right)))
}

fn parse_additive(parser: &mut Parser) -> Result<Expr> {
    let mut left = parse_primary(parser)?;
    loop {
        if parser.eat_punct("+") {
            let right = parse_primary(parser)?;
            left = Expr::Add(Box::new(left), Box::new(right));
        } else if parser.eat_punct("-") {
            let right = parse_primary(parser)?;
            left = Expr::Sub(Box::new(left), Box::new(right));
        } else {
            return Ok(left);
        }
    }
}

fn parse_primary(parser: &mut Parser) -> Result<Expr> {
    if parser.eat_punct("(") {
        let inner = parse_expr(parser)?;
        parser.expect_punct(")")?;
        return Ok(inner);
    }
    match parser.peek().clone() {
        Tok::Str(text) => {
            parser.pos += 1;
            Ok(Expr::Lit(Str(text)))
        }
        Tok::Num(text) => {
            parser.pos += 1;
            Ok(Expr::Lit(Num(text)))
        }
        Tok::Ident(text) => {
            parser.pos += 1;
            if text.eq_ignore_ascii_case("true") {
                return Ok(Expr::Lit(Bool(true)));
            }
            if text.eq_ignore_ascii_case("false") {
                return Ok(Expr::Lit(Bool(false)));
            }
            if text.eq_ignore_ascii_case("null") {
                return Ok(Expr::Lit(Null));
            }
            if parser.eat_punct(".") {
                let key = parser.word()?;
                return Ok(Expr::Prop(text, key));
            }
            Ok(Expr::Var(text))
        }
        _ => Err(parser.fail("an expression")),
    }
}

fn parse_projection(parser: &mut Parser) -> Result<Projection> {
    if parser.eat_punct("*") {
        return Ok(Projection {
            star: true,
            items: Vec::new(),
        });
    }
    let mut items = Vec::new();
    loop {
        let (expr, label) = if parser.is_word("COUNT") && matches!(parser.toks.get(parser.pos + 1), Some(Tok::Punct(p)) if p == "(")
        {
            parser.pos += 2;
            let inner = if parser.eat_punct("*") {
                None
            } else {
                Some(parse_expr(parser)?)
            };
            parser.expect_punct(")")?;
            (ProjExpr::Count(inner), "count".to_string())
        } else {
            let expr = parse_expr(parser)?;
            let label = describe(&expr);
            (ProjExpr::Value(expr), label)
        };
        let alias = if parser.eat_word("AS") {
            Some(parser.word()?)
        } else {
            None
        };
        items.push(Proj { expr, label, alias });
        if !parser.eat_punct(",") {
            break;
        }
    }
    Ok(Projection {
        star: false,
        items,
    })
}

fn describe(expr: &Expr) -> String {
    match expr {
        Expr::Lit(_) => "literal".to_string(),
        Expr::Var(name) => name.clone(),
        Expr::Prop(name, key) => format!("{name}.{key}"),
        Expr::Not(inner) => format!("not {}", describe(inner)),
        Expr::And(left, right) => format!("{} and {}", describe(left), describe(right)),
        Expr::Or(left, right) => format!("{} or {}", describe(left), describe(right)),
        Expr::Cmp(op, left, right) => format!("{} {} {}", describe(left), op.as_str(), describe(right)),
        Expr::Add(left, right) => format!("{} + {}", describe(left), describe(right)),
        Expr::Sub(left, right) => format!("{} - {}", describe(left), describe(right)),
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Bound {
    Node(String),
    Edge(usize),
}

type Bindings = Vec<(String, Bound)>;

fn binding<'a>(bindings: &'a Bindings, name: &str) -> Option<&'a Bound> {
    bindings
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn bind_value(bindings: &mut Bindings, name: &str, value: Bound) -> bool {
    if let Some(existing) = binding(bindings, name) {
        return *existing == value;
    }
    bindings.push((name.to_string(), value));
    true
}

#[derive(Clone, Debug, PartialEq)]
enum Val {
    Json(Json),
    Node(String),
    Edge(usize),
}

fn node_matches(pattern: &NodePat, node: &Node) -> bool {
    if let Some(kind) = pattern.kind {
        if node.kind != kind {
            return false;
        }
    }
    for filter in &pattern.filters {
        let Some(value) = node.prop(&filter.key) else {
            return false;
        };
        if !compare(value, &filter.value, filter.op) {
            return false;
        }
    }
    true
}

fn edge_matches(pattern: &RelPat, edge: &Edge) -> bool {
    if let Some(kind) = pattern.kind {
        if edge.kind != kind {
            return false;
        }
    }
    for filter in &pattern.filters {
        let Some(value) = edge.prop(&filter.key) else {
            return false;
        };
        if !compare(value, &filter.value, filter.op) {
            return false;
        }
    }
    true
}

/// Every path of one to eight hops that leaves `current` through a matching
/// edge. The hop range of the pattern bounds the walk.
fn walk(graph: &Graph, pattern: &RelPat, current: &str, out: &mut Vec<(Vec<usize>, String)>) {
    let mut path: Vec<usize> = Vec::new();
    walk_step(graph, pattern, current, 0, &mut path, out);
}

fn walk_step(
    graph: &Graph,
    pattern: &RelPat,
    current: &str,
    depth: usize,
    path: &mut Vec<usize>,
    out: &mut Vec<(Vec<usize>, String)>,
) {
    if depth >= pattern.min {
        out.push((path.clone(), current.to_string()));
    }
    if depth >= pattern.max {
        return;
    }
    for (index, edge) in graph.edges.iter().enumerate() {
        if !edge_matches(pattern, edge) {
            continue;
        }
        let next = match pattern.dir {
            Dir::Out => {
                if edge.from != current {
                    continue;
                }
                edge.to.clone()
            }
            Dir::In => {
                if edge.to != current {
                    continue;
                }
                edge.from.clone()
            }
        };
        if path.contains(&index) {
            continue;
        }
        path.push(index);
        walk_step(graph, pattern, &next, depth + 1, path, out);
        path.pop();
    }
}

fn match_chain(
    graph: &Graph,
    chain: &Chain,
    bindings: &mut Bindings,
    found: &mut Vec<Bindings>,
    budget: &mut usize,
) {
    if *budget == 0 {
        return;
    }
    for node in &graph.nodes {
        if !node_matches(&chain.first, node) {
            continue;
        }
        let mut local = bindings.clone();
        if let Some(var) = &chain.first.var {
            if !bind_value(&mut local, var, Bound::Node(node.id.clone())) {
                continue;
            }
        }
        match_links(graph, chain, 0, &node.id, local, found, budget);
    }
}

fn match_links(
    graph: &Graph,
    chain: &Chain,
    index: usize,
    current: &str,
    bindings: Bindings,
    found: &mut Vec<Bindings>,
    budget: &mut usize,
) {
    if index >= chain.links.len() {
        found.push(bindings);
        return;
    }
    let link = &chain.links[index];
    let mut paths: Vec<(Vec<usize>, String)> = Vec::new();
    walk(graph, &link.rel, current, &mut paths);
    for (edges, end) in paths {
        if *budget == 0 {
            return;
        }
        let mut local = bindings.clone();
        let mut consistent = true;
        for edge_index in &edges {
            if let Some(var) = &link.rel.var {
                if !bind_value(&mut local, var, Bound::Edge(*edge_index)) {
                    consistent = false;
                    break;
                }
            }
        }
        if !consistent {
            continue;
        }
        let Some(node) = graph.node(&end) else {
            continue;
        };
        if !node_matches(&link.node, node) {
            continue;
        }
        if let Some(var) = &link.node.var {
            if !bind_value(&mut local, var, Bound::Node(end.clone())) {
                continue;
            }
        }
        match_links(graph, chain, index + 1, &end, local, found, budget);
    }
}

fn eval(graph: &Graph, expr: &Expr, bindings: &Bindings) -> Val {
    match expr {
        Expr::Lit(value) => Val::Json(value.clone()),
        Expr::Var(name) => match binding(bindings, name) {
            Some(Bound::Node(id)) => Val::Node(id.clone()),
            Some(Bound::Edge(index)) => Val::Edge(*index),
            None => Val::Json(Null),
        },
        Expr::Prop(name, key) => match binding(bindings, name) {
            Some(Bound::Node(id)) => match graph.node(id) {
                Some(node) => Val::Json(match key.as_str() {
                    "id" => s(&node.id),
                    "kind" => s(node.kind.as_str()),
                    "label" => s(&node.label),
                    other => node.prop(other).cloned().unwrap_or(Null),
                }),
                None => Val::Json(Null),
            },
            Some(Bound::Edge(index)) => match graph.edges.get(*index) {
                Some(edge) => Val::Json(match key.as_str() {
                    "kind" => s(edge.kind.as_str()),
                    "from" => s(&edge.from),
                    "to" => s(&edge.to),
                    other => edge.prop(other).cloned().unwrap_or(Null),
                }),
                None => Val::Json(Null),
            },
            None => Val::Json(Null),
        },
        Expr::Not(inner) => Val::Json(Bool(!truthy(&eval(graph, inner, bindings)))),
        Expr::And(left, right) => Val::Json(Bool(
            truthy(&eval(graph, left, bindings)) && truthy(&eval(graph, right, bindings)),
        )),
        Expr::Or(left, right) => Val::Json(Bool(
            truthy(&eval(graph, left, bindings)) || truthy(&eval(graph, right, bindings)),
        )),
        Expr::Cmp(op, left, right) => {
            let a = comparable(&eval(graph, left, bindings));
            let b = comparable(&eval(graph, right, bindings));
            Val::Json(Bool(compare(&a, &b, *op)))
        }
        Expr::Add(left, right) => {
            let a = comparable(&eval(graph, left, bindings));
            let b = comparable(&eval(graph, right, bindings));
            match (number_of(&a), number_of(&b)) {
                (Some(x), Some(y)) => Val::Json(Num((x + y).to_string())),
                _ => Val::Json(Str(format!("{}{}", a.string(), b.string()))),
            }
        }
        Expr::Sub(left, right) => {
            let a = comparable(&eval(graph, left, bindings));
            let b = comparable(&eval(graph, right, bindings));
            match (number_of(&a), number_of(&b)) {
                (Some(x), Some(y)) => Val::Json(Num((x - y).to_string())),
                _ => Val::Json(Null),
            }
        }
    }
}

fn truthy(value: &Val) -> bool {
    match value {
        Val::Json(Json::Bool(flag)) => *flag,
        Val::Json(Json::Null) => false,
        Val::Json(Json::Str(text)) => !text.is_empty(),
        Val::Json(Json::Num(text)) => text.parse::<f64>().map(|v| v != 0.0).unwrap_or(true),
        Val::Json(Json::Arr(items)) => !items.is_empty(),
        Val::Json(Json::Obj(_)) => true,
        Val::Node(id) => !id.is_empty(),
        Val::Edge(_) => true,
    }
}

fn comparable(value: &Val) -> Json {
    match value {
        Val::Json(json) => json.clone(),
        Val::Node(id) => s(id),
        Val::Edge(index) => s(&format!("edge:{index}")),
    }
}

fn node_json(node: &Node) -> Json {
    obj(vec![
        ("id", s(&node.id)),
        ("kind", s(node.kind.as_str())),
        ("label", s(&node.label)),
        ("properties", props_json(&node.props)),
    ])
}

fn edge_json(edge: &Edge) -> Json {
    obj(vec![
        ("from", s(&edge.from)),
        ("to", s(&edge.to)),
        ("kind", s(edge.kind.as_str())),
        ("properties", props_json(&edge.props)),
    ])
}

fn projection_value(graph: &Graph, proj: &Proj, bindings: &Bindings) -> Json {
    match &proj.expr {
        ProjExpr::Count(inner) => match inner {
            None => n(1u64),
            Some(expr) => match eval(graph, expr, bindings) {
                Val::Json(Json::Bool(flag)) => n(if flag { 1u64 } else { 0u64 }),
                Val::Json(Json::Num(text)) => Num(text.clone()),
                Val::Json(Json::Str(text)) => match text.parse::<u64>() {
                    Ok(value) => Num(value.to_string()),
                    Err(_) => Num("0".into()),
                },
                _ => Num("0".into()),
            },
        },
        ProjExpr::Value(expr) => match eval(graph, expr, bindings) {
            Val::Json(json) => json,
            Val::Node(id) => graph.node(&id).map(node_json).unwrap_or(Null),
            Val::Edge(index) => graph.edges.get(index).map(edge_json).unwrap_or(Null),
        },
    }
}

/// Run a parsed query over a graph.
pub fn execute(graph: &Graph, query: &Query, source: &str) -> Result<Json> {
    let mut found: Vec<Bindings> = Vec::new();
    let mut budget = MAX_MATCHES;
    let mut truncated = false;
    for chain in &query.chains {
        let mut bindings: Bindings = Vec::new();
        match_chain(graph, chain, &mut bindings, &mut found, &mut budget);
        if budget == 0 {
            truncated = true;
            break;
        }
    }
    let mut kept: Vec<Bindings> = Vec::new();
    for bindings in found {
        if let Some(filter) = &query.filter {
            if !truthy(&eval(graph, filter, &bindings)) {
                continue;
            }
        }
        kept.push(bindings);
        if kept.len() >= MAX_MATCHES {
            truncated = true;
            break;
        }
    }
    let matched = kept.len();
    let has_count = query
        .projection
        .items
        .iter()
        .any(|proj| matches!(proj.expr, ProjExpr::Count(_)));
    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<Json> = Vec::new();
    let mut row_keys: Vec<Vec<Json>> = Vec::new();
    let mut row_bindings: Vec<Bindings> = Vec::new();
    if query.projection.star {
        let mut names: Vec<String> = Vec::new();
        for bindings in &kept {
            for (name, _) in bindings {
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
        }
        columns = names;
        for bindings in &kept {
            let mut fields: Vec<(String, Json)> = Vec::new();
            for name in &columns {
                let value = match binding(bindings, name) {
                    Some(Bound::Node(id)) => graph.node(id).map(node_json).unwrap_or(Null),
                    Some(Bound::Edge(index)) => graph.edges.get(*index).map(edge_json).unwrap_or(Null),
                    None => Null,
                };
                fields.push((name.clone(), value));
            }
            row_keys.push(fields.iter().map(|(_, value)| value.clone()).collect());
            row_bindings.push(bindings.clone());
            rows.push(props_json(&fields));
        }
    } else if has_count {
        let mut groups: Vec<(Vec<Json>, Bindings, usize)> = Vec::new();
        for bindings in &kept {
            let values: Vec<Json> = query
                .projection
                .items
                .iter()
                .map(|proj| match &proj.expr {
                    ProjExpr::Count(_) => Null,
                    ProjExpr::Value(expr) => projection_value(graph, &Proj {
                        expr: ProjExpr::Value(expr.clone()),
                        label: String::new(),
                        alias: None,
                    }, bindings),
                })
                .collect();
            match groups.iter_mut().find(|(key, _, _)| *key == values) {
                Some((_, _, count)) => *count += 1,
                None => groups.push((values, bindings.clone(), 1)),
            }
        }
        columns = query
            .projection
            .items
            .iter()
            .map(|proj| proj.alias.clone().unwrap_or_else(|| proj.label.clone()))
            .collect();
        if groups.is_empty() {
            // A count over an empty match set is zero, not no row at all.
            let values = query
                .projection
                .items
                .iter()
                .map(|_| Null)
                .collect();
            groups.push((values, Bindings::new(), 0));
        }
        for (values, bindings, count) in groups {
            let mut fields: Vec<(String, Json)> = Vec::new();
            for (index, proj) in query.projection.items.iter().enumerate() {
                let value = match &proj.expr {
                    ProjExpr::Count(_) => n(count),
                    ProjExpr::Value(_) => values[index].clone(),
                };
                fields.push((columns[index].clone(), value));
            }
            row_keys.push(fields.iter().map(|(_, value)| value.clone()).collect());
            row_bindings.push(bindings);
            rows.push(props_json(&fields));
        }
    } else {
        columns = query
            .projection
            .items
            .iter()
            .map(|proj| proj.alias.clone().unwrap_or_else(|| proj.label.clone()))
            .collect();
        for bindings in &kept {
            let mut fields: Vec<(String, Json)> = Vec::new();
            let mut keys: Vec<Json> = Vec::new();
            for (index, proj) in query.projection.items.iter().enumerate() {
                let value = projection_value(graph, proj, bindings);
                keys.push(value.clone());
                fields.push((columns[index].clone(), value));
            }
            row_keys.push(keys);
            row_bindings.push(bindings.clone());
            rows.push(props_json(&fields));
        }
    }
    if !query.order.is_empty() {
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by(|left, right| {
            for term in &query.order {
                let a = order_value(graph, term, &row_bindings[*left], &row_keys[*left], &columns);
                let b = order_value(graph, term, &row_bindings[*right], &row_keys[*right], &columns);
                let ordering = a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal));
                if ordering != std::cmp::Ordering::Equal {
                    return if term.descending { ordering.reverse() } else { ordering };
                }
            }
            std::cmp::Ordering::Equal
        });
        let sorted: Vec<Json> = order.iter().map(|index| rows[*index].clone()).collect();
        rows = sorted;
    }
    let total = rows.len();
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(MAX_QUERY_ROWS);
    let window: Vec<Json> = rows.into_iter().skip(offset).take(limit).collect();
    if window.len() < total.min(limit + offset) {
        truncated = true;
    }
    if offset + limit < total {
        truncated = true;
    }
    Ok(obj(vec![
        ("schema", s(SCHEMA)),
        ("kind", s("program_graph_query_result")),
        ("graph_id", s(&graph.id)),
        ("query", s(source)),
        ("columns", Arr(columns.into_iter().map(|name| s(&name)).collect())),
        ("count", n(window.len())),
        ("matched", n(matched)),
        ("truncated", Bool(truncated)),
        ("rows", Arr(window)),
    ]))
}

fn order_value(
    graph: &Graph,
    term: &OrderTerm,
    bindings: &Bindings,
    row: &[Json],
    columns: &[String],
) -> (u8, String, f64) {
    if let Expr::Var(name) = &term.expr {
        if let Some(index) = columns.iter().position(|column| column == name) {
            if let Some(value) = row.get(index) {
                return order_key(value);
            }
        }
    }
    order_key(&comparable(&eval(graph, &term.expr, bindings)))
}

/// Tool entry point.
pub fn run(args: &Json) -> Result<Json> {
    let graph = graph_for(args)?;
    let source = text(args, "query");
    if source.trim().is_empty() {
        return Err("Query text is empty".into());
    }
    let query = parse_query(source)?;
    execute(&graph, &query, source)
}
