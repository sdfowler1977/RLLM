use super::Command;
use crate::{Json, JsonObject};

pub fn project(command: &Command, arguments: &Json, value: Json) -> Result<Json, String> {
    if command.operation == "inspect_pe_imports" {
        if let Some(record) = super::pe_imports::project(arguments, &value)? {
            return Ok(record);
        }
    }
    Ok(value)
}

impl Command {
    pub(crate) fn project_mcp_result(&self, arguments: &Json, value: Json) -> Result<Json, String> {
        project(self, arguments, value)
    }
}

pub(super) fn reorder_record(record: Json) -> Result<Json, String> {
    let fields = match record {
        Json::Obj(fields) => fields,
        _ => return Err("Evidence projection did not produce an object".into()),
    };
    let names = [
        "evidence_id",
        "evidence_format",
        "subject",
        "provider",
        "analysis_profile",
        "predicate_type",
        "operation",
        "parameters",
        "raw_result",
        "normalized_result",
        "confidence",
        "authority",
        "environment",
        "limitations",
        "relationship_coverage",
        "locations",
        "evidence_links",
        "caller_input_path",
    ];
    let mut ordered = JsonObject::new();
    for name in names {
        if let Some(value) = fields.get(name) {
            ordered.insert(name.into(), value.clone());
        }
    }
    Ok(Json::Obj(ordered))
}

