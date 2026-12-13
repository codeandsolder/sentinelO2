//! JSON object schema construction shared by direct and Hub tool catalogs.

use serde_json::{Map, Value, json};

pub fn object_schema(
    required: &[&str],
    properties: impl IntoIterator<Item = (&'static str, Value)>,
) -> Value {
    let mut props = Map::new();
    for (name, schema) in properties {
        props.insert(name.to_owned(), schema);
    }
    json!({
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": false
    })
}

pub fn nullable_string() -> Value {
    json!({"type": ["string", "null"]})
}

pub fn opaque_ref_schema() -> Value {
    json!({"type": ["string", "null"], "maxLength": 256})
}

pub fn with_host_and_ref(mut fields: Vec<(&'static str, Value)>) -> Vec<(&'static str, Value)> {
    fields.push(("host_id", nullable_string()));
    fields.push(("opaque_ref", opaque_ref_schema()));
    fields
}
