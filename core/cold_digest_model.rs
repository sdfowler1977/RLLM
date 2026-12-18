//! Compact fold of cold explore nodes, and a restore of one node's full text.
//!
//! The nodes belong to the assessment journal. This model does not keep a copy
//! of that journal. A cold explore node that is not already folded is low
//! activity. The body keeps a short prefix. The caller still holds the full label.

pub const MIN_FOLD: usize = 2;
pub const MAX_FOLD: usize = 32;
pub const LABEL_CLIP: usize = 24;
pub const BODY_MAX: usize = 240;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Review,
    Limited,
    Yolo,
}

impl Mode {
    pub fn parse(value: &str) -> Self {
        match value {
            "yolo" => Self::Yolo,
            "limited" => Self::Limited,
            _ => Self::Review,
        }
    }
}

/// Same branch as the product permission check for a tool with no review path.
pub fn stands_down(mode: Mode, mutating: bool) -> bool {
    match mode {
        Mode::Yolo => true,
        Mode::Limited => !mutating,
        Mode::Review => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeView {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub cold: bool,
    pub covered: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldPlan {
    pub body: String,
    pub members: Vec<String>,
}

pub fn low_activity(node: &NodeView) -> bool {
    node.kind == "explore" && node.cold && !node.covered
}

pub fn clip(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_string();
    }
    let end = value.floor_char_boundary(max);
    value[..end].to_string()
}

pub fn plan(nodes: &[NodeView]) -> Result<FoldPlan, String> {
    Ok(plan_for_cap(nodes, BODY_MAX)?.0)
}

/// Fold body limited to `summary_cap` bytes. Zero uses the built-in body limit.
/// The bool is true when the body was shortened to fit. The fold still returns
/// the members; the cap never refuses the fold by itself.
pub fn plan_for_cap(nodes: &[NodeView], summary_cap: usize) -> Result<(FoldPlan, bool), String> {
    let mut chosen: Vec<&NodeView> = nodes.iter().filter(|node| low_activity(node)).collect();
    chosen.sort_by(|left, right| left.id.cmp(&right.id));
    if chosen.len() < MIN_FOLD {
        return Err(format!("A digest needs at least {MIN_FOLD} cold explore nodes"));
    }
    if chosen.len() > MAX_FOLD {
        chosen.truncate(MAX_FOLD);
    }
    let parts = chosen
        .iter()
        .map(|node| format!("{}:{}", node.id, clip(&node.label, LABEL_CLIP)))
        .collect::<Vec<_>>()
        .join(";");
    let natural = format!("cold {}|{parts}", chosen.len());
    let cap = if summary_cap == 0 { BODY_MAX } else { summary_cap };
    let advisory = natural.len() > cap;
    Ok((
        FoldPlan {
            body: clip(&natural, cap),
            members: chosen.iter().map(|node| node.id.clone()).collect(),
        },
        advisory,
    ))
}

pub fn full_content(label: &str, notes: &[String]) -> String {
    let mut out = label.to_string();
    for note in notes {
        if note.is_empty() {
            continue;
        }
        out.push('\n');
        out.push_str(note);
    }
    out
}

