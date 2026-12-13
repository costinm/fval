//! Export a generated `api_json` catalog directly to `syntax = "proto3";` `.proto` source
//! via canonical [`fval_schema::SchemaDoc`] with typed `(fval.*)` custom options.

use serde_json::Value;

/// Render a `fval_gen::apijson::api_json(...)` document as `syntax = "proto3";`.
pub fn api_proto(doc: &Value) -> String {
    let mut schema = fval_schema::SchemaDoc::from_json_value(doc)
        .expect("convert api_json document to SchemaDoc for .proto export");
    if schema.package.as_deref().is_none_or(|p| p.is_empty())
        && let Some(first_comp) = schema.components.first()
        && !first_comp.name.is_empty()
    {
        schema.package = Some(format!("mesh.{}", first_comp.name));
    }
    crate::proto_export::schema_doc_to_proto(&schema)
}
