use anyhow::{Result, anyhow};
use kdl::{KdlDocument, KdlNode, KdlValue};
use serde_json::{Map, Value};

// --- KDL support ---

pub(super) fn parse_kdl_to_json(body: &str) -> Result<Value> {
    let doc: KdlDocument = body.parse().map_err(|e: kdl::KdlError| anyhow!("{e}"))?;
    kdl_document_to_json(&doc)
}

fn kdl_document_to_json(doc: &KdlDocument) -> Result<Value> {
    let mut map = Map::new();
    for node in doc.nodes() {
        let name = node.name().value();
        if name == "-" || map.contains_key(name) {
            anyhow::bail!("invalid or duplicate KDL object key {name}");
        }
        map.insert(name.to_string(), kdl_node_to_json_value(node)?);
    }
    Ok(Value::Object(map))
}

fn kdl_node_to_json_value(node: &KdlNode) -> Result<Value> {
    let entries = node.entries();
    if node.ty().is_some()
        || entries
            .iter()
            .any(|e| e.name().is_some() || e.ty().is_some())
    {
        anyhow::bail!("unexpected property or type annotation on {}", node.name());
    }
    if let Some(children) = node.children() {
        if !entries.is_empty() {
            anyhow::bail!("{} mixes arguments and children", node.name());
        }
        if !children.nodes().is_empty() && children.nodes().iter().all(|n| n.name().value() == "-")
        {
            return children
                .nodes()
                .iter()
                .map(kdl_node_to_json_value)
                .collect::<Result<_>>()
                .map(Value::Array);
        }
        return kdl_document_to_json(children);
    }
    match entries {
        [] => Ok(Value::Null),
        [entry] => kdl_scalar_to_json(entry.value()),
        values => values
            .iter()
            .map(|entry| kdl_scalar_to_json(entry.value()))
            .collect::<Result<_>>()
            .map(Value::Array),
    }
}

fn kdl_scalar_to_json(value: &KdlValue) -> Result<Value> {
    Ok(match value {
        KdlValue::String(s) => Value::String(s.clone()),
        KdlValue::Integer(n) => Value::Number(
            serde_json::Number::from_i128(*n).ok_or_else(|| anyhow!("integer is out of range"))?,
        ),
        KdlValue::Float(f) => Value::Number(
            serde_json::Number::from_f64(*f).ok_or_else(|| anyhow!("expected finite number"))?,
        ),
        KdlValue::Bool(b) => Value::Bool(*b),
        KdlValue::Null => Value::Null,
    })
}
