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

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, label: &str, cold: bool, covered: bool) -> NodeView {
        NodeView {
            id: id.into(),
            label: label.into(),
            kind: "explore".into(),
            cold,
            covered,
        }
    }

    #[test]
    fn folds_cold_nodes_without_the_full_label_and_restore_keeps_it() {
        let alpha = "ALPHA-FULL-CONTENT-the-ledger-margin-note-that-must-survive-the-fold";
        let bravo = "BRAVO-FULL-CONTENT-the-second-cold-explore-record-kept-in-the-journal";
        let charlie = "CHARLIE-FULL-CONTENT-the-third-cold-explore-record-kept-in-the-journal";
        let nodes = vec![
            node("n-charlie", charlie, true, false),
            node("n-alpha", alpha, true, false),
            NodeView {
                id: "surface".into(),
                label: "hot surface stays out".into(),
                kind: "attack_surface".into(),
                cold: false,
                covered: false,
            },
            node("n-bravo", bravo, true, false),
            node("n-hot", "still being read", false, false),
        ];
        let folded = plan(&nodes).unwrap();
        assert_eq!(folded.members, vec!["n-alpha".to_string(), "n-bravo".to_string(), "n-charlie".to_string()]);
        assert!(!folded.body.contains(alpha));
        assert!(folded.body.contains("cold 3|"));
        assert_eq!(full_content(alpha, &["receipt note".into()]), format!("{alpha}\nreceipt note"));
        let mut covered = nodes.clone();
        for node in &mut covered {
            if folded.members.iter().any(|id| id == &node.id) {
                node.covered = true;
            }
        }
        assert!(plan(&covered).is_err());
    }

    #[test]
    fn a_tighter_summary_cap_shortens_the_body_and_a_wider_cap_keeps_it() {
        let mut nodes = Vec::new();
        for index in 0..8 {
            nodes.push(node(
                &format!("n-{index:02}"),
                "a label long enough that eight cold nodes pass the built-in body limit",
                true,
                false,
            ));
        }
        let (wide, wide_note) = plan_for_cap(&nodes, 4000).unwrap();
        let (tight, tight_note) = plan_for_cap(&nodes, 24).unwrap();
        let built_in = plan(&nodes).unwrap();
        assert!(wide.body.len() > BODY_MAX);
        assert!(!wide_note);
        assert!(tight_note);
        assert!(tight.body.len() <= 24);
        assert_eq!(tight.members, wide.members);
        assert!(built_in.body.len() <= BODY_MAX);
        assert!(built_in.body.starts_with("cold 8|"));
    }

    #[test]
    fn yolo_stands_down_for_a_mutation() {
        assert!(stands_down(Mode::Yolo, true));
        assert!(stands_down(Mode::Limited, false));
        assert!(!stands_down(Mode::Limited, true));
        assert!(!stands_down(Mode::Review, true));
    }
}
