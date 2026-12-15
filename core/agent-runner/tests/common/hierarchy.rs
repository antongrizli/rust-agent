#![allow(dead_code)]

use serde_json::{Value, json};
use span_export::SpanRecord;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TreeNode {
    pub kind: String,
    pub name: String,
    pub children: Vec<TreeNode>,
}

impl TreeNode {
    pub fn normalized(mut self) -> Self {
        self.children = self
            .children
            .into_iter()
            .map(TreeNode::normalized)
            .collect();
        self.children.sort();
        self
    }

    pub fn to_json(&self) -> Value {
        json!({
            "kind": self.kind,
            "name": self.name,
            "children": self.children.iter().map(TreeNode::to_json).collect::<Vec<_>>(),
        })
    }
}

pub fn node(kind: &str, name: &str, children: Vec<TreeNode>) -> TreeNode {
    TreeNode {
        kind: kind.to_owned(),
        name: name.to_owned(),
        children,
    }
    .normalized()
}

pub fn tree_to_json(trees: &[TreeNode]) -> Value {
    let mut sorted: Vec<TreeNode> = trees.iter().cloned().map(TreeNode::normalized).collect();
    sorted.sort();
    Value::Array(sorted.iter().map(TreeNode::to_json).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HierarchyError {
    DuplicateSpanId {
        trace_id: String,
        span_id: String,
    },
    MultipleRoots {
        trace_id: String,
    },
    OrphanRoot {
        trace_id: String,
        span_id: String,
        kind: String,
        name: String,
    },
    DanglingParent {
        trace_id: String,
        span_id: String,
        missing_parent: String,
        name: String,
    },
    CycleDetected {
        trace_id: String,
    },
    TreeMismatch {
        expected: Value,
        actual: Value,
    },
}

fn build_subtree(
    trace_id: &str,
    span_id: &str,
    by_id: &HashMap<&str, &SpanRecord>,
    children_map: &HashMap<&str, Vec<&str>>,
    visiting: &mut HashSet<String>,
    visited: &mut HashSet<String>,
    errors: &mut Vec<HierarchyError>,
) -> Option<TreeNode> {
    if !visiting.insert(span_id.to_owned()) {
        errors.push(HierarchyError::CycleDetected {
            trace_id: trace_id.to_owned(),
        });
        return None;
    }
    visited.insert(span_id.to_owned());

    let span = by_id.get(span_id)?;
    let mut children = Vec::new();
    if let Some(child_ids) = children_map.get(span_id) {
        for &cid in child_ids {
            if let Some(child_node) = build_subtree(
                trace_id,
                cid,
                by_id,
                children_map,
                visiting,
                visited,
                errors,
            ) {
                children.push(child_node);
            }
        }
    }
    visiting.remove(span_id);
    children.sort();

    Some(TreeNode {
        kind: span.kind.clone(),
        name: span.name.clone(),
        children,
    })
}

pub fn build_trees(
    spans: &[SpanRecord],
    allowed_root_kinds: &[&str],
) -> Result<Vec<TreeNode>, Vec<HierarchyError>> {
    let mut by_trace: BTreeMap<&str, Vec<&SpanRecord>> = BTreeMap::new();
    for sp in spans {
        by_trace.entry(sp.trace_id.as_str()).or_default().push(sp);
    }

    let mut errors = Vec::new();
    let mut trees = Vec::new();

    for (trace_id, trace_spans) in by_trace {
        let mut by_id: HashMap<&str, &SpanRecord> = HashMap::new();
        for sp in &trace_spans {
            if by_id.insert(sp.span_id.as_str(), sp).is_some() {
                errors.push(HierarchyError::DuplicateSpanId {
                    trace_id: trace_id.to_owned(),
                    span_id: sp.span_id.clone(),
                });
            }
        }

        if by_id.len() != trace_spans.len() {
            continue;
        }
        let mut children_map: HashMap<&str, Vec<&str>> = HashMap::new();
        let mut roots: Vec<&SpanRecord> = Vec::new();

        for sp in &trace_spans {
            match sp.parent_span_id.as_deref() {
                None | Some("") => roots.push(sp),
                Some(pid) => {
                    if !by_id.contains_key(pid) {
                        errors.push(HierarchyError::DanglingParent {
                            trace_id: trace_id.to_owned(),
                            span_id: sp.span_id.clone(),
                            missing_parent: pid.to_owned(),
                            name: sp.name.clone(),
                        });
                    } else {
                        children_map
                            .entry(pid)
                            .or_default()
                            .push(sp.span_id.as_str());
                    }
                }
            }
        }

        if roots.len() > 1 {
            errors.push(HierarchyError::MultipleRoots {
                trace_id: trace_id.to_owned(),
            });
        }
        let mut visited = HashSet::new();
        for root in roots {
            let child_only = root.kind == "CLIENT"
                && [
                    "db.system",
                    "db.system.name",
                    "dns.question.name",
                    "messaging.system",
                ]
                .iter()
                .any(|key| root.attributes.contains_key(*key));
            if child_only || !allowed_root_kinds.iter().any(|&k| k == root.kind) {
                errors.push(HierarchyError::OrphanRoot {
                    trace_id: trace_id.to_owned(),
                    span_id: root.span_id.clone(),
                    kind: root.kind.clone(),
                    name: root.name.clone(),
                });
            }
            let mut visiting = HashSet::new();
            if let Some(tree) = build_subtree(
                trace_id,
                root.span_id.as_str(),
                &by_id,
                &children_map,
                &mut visiting,
                &mut visited,
                &mut errors,
            ) {
                trees.push(tree);
            }
        }

        // Any span not reachable from a root (and not already reported as dangling) is in a cycle.
        for sp in &trace_spans {
            if !visited.contains(sp.span_id.as_str())
                && sp
                    .parent_span_id
                    .as_deref()
                    .is_some_and(|pid| by_id.contains_key(pid))
            {
                errors.push(HierarchyError::CycleDetected {
                    trace_id: trace_id.to_owned(),
                });
                break;
            }
        }
    }

    if errors.is_empty() {
        trees.sort();
        Ok(trees)
    } else {
        Err(errors)
    }
}

pub fn verify_hierarchy(
    spans: &[SpanRecord],
    expected_trees: &[TreeNode],
    allowed_root_kinds: &[&str],
) -> Result<(), Vec<HierarchyError>> {
    let actual = build_trees(spans, allowed_root_kinds)?;
    let mut expected: Vec<TreeNode> = expected_trees
        .iter()
        .cloned()
        .map(TreeNode::normalized)
        .collect();
    expected.sort();

    if actual != expected {
        return Err(vec![HierarchyError::TreeMismatch {
            expected: tree_to_json(&expected),
            actual: tree_to_json(&actual),
        }]);
    }
    Ok(())
}
