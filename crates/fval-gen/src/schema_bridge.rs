//! Convert canonical [`fval_schema::SchemaDoc`] into [`crate::ApiMethod`] and
//! [`crate::document::DocIndex`] so legacy emitters (`tools.json`, `rust`, `manifest`,
//! `java`, `ids`, `specs`, `component`, `api.json`) work seamlessly from `.proto`, `.pb`,
//! `schema.fval`, and annotated `.rs` sources.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use fval_schema::api_schema::{FieldDef, MapKeyKind, SchemaDoc, ShapeDef, TypeDef, TypeKind};
use serde_json::Value;

use crate::document::{DocIndex, EnumDoc, EnumValue};
use crate::{ApiError, ApiField, ApiMethod, ApiShape, RowType};

/// Convert a [`SchemaDoc`] into `(Vec<ApiMethod>, DocIndex)`.
pub fn schema_doc_to_api_methods(doc: &SchemaDoc) -> Result<(Vec<ApiMethod>, DocIndex)> {
    let mut types_by_name: BTreeMap<&str, &TypeDef> = BTreeMap::new();
    for ty in &doc.types {
        types_by_name.insert(ty.name.as_str(), ty);
    }
    let comp_ids: BTreeMap<&str, u32> = doc
        .components
        .iter()
        .filter_map(|c| c.index.map(|idx| (c.name.as_str(), idx)))
        .collect();

    let mut docs = DocIndex::default();
    for c in &doc.components {
        if let Some(cdoc) = c.doc.as_deref().filter(|s| !s.is_empty()) {
            docs.component_docs.insert(c.name.clone(), cdoc.to_owned());
        }
    }

    for ty in &doc.types {
        match ty.kind {
            TypeKind::Enum => {
                docs.enums.push(EnumDoc {
                    name: ty.name.clone(),
                    doc: ty.doc.clone().unwrap_or_default(),
                    values: ty
                        .values
                        .iter()
                        .map(|ev| EnumValue {
                            value: ev.value,
                            name: ev.name.clone(),
                            description: ev.description.clone().unwrap_or_default(),
                        })
                        .collect(),
                });
            }
            TypeKind::Record => {
                if let Some(tdoc) = ty.doc.as_deref().filter(|s| !s.is_empty()) {
                    docs.record_docs.insert(ty.name.clone(), tdoc.to_owned());
                }
                if let Some(rust_name) = ty
                    .options
                    .get("c")
                    .and_then(|v| v.get("rust"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    docs.c_types.insert(ty.name.clone(), rust_name.to_owned());
                }
                record_descriptions(&mut docs, &format!("type:{}", ty.name), &ty.fields);
            }
            TypeKind::Row => {
                record_descriptions(&mut docs, &format!("row:{}", ty.name), &ty.fields);
            }
        }
    }

    let mut methods = Vec::with_capacity(doc.methods.len());
    for m in &doc.methods {
        if let Some(mdoc) = m.doc.as_deref().filter(|s| !s.is_empty()) {
            docs.method_docs.insert(m.name.clone(), mdoc.to_owned());
        }
        if let Some(c_map) = m.options.get("c").and_then(Value::as_object)
            && let (Some(comp), Some(table), Some(member)) = (
                c_map.get("component").and_then(Value::as_str),
                c_map.get("table").and_then(Value::as_str),
                c_map.get("member").and_then(Value::as_str),
            )
        {
            docs.c_functions
                .insert(m.name.clone(), format!("{comp}/{table}.{member}"));
        }

        if let Some(tref) = m
            .request
            .type_ref
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "Empty")
        {
            docs.request_types.insert(m.name.clone(), tref.to_owned());
        } else {
            record_descriptions(&mut docs, &format!("{}#request", m.name), &m.request.fields);
        }

        if let Some(tref) = m
            .response
            .type_ref
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "Empty")
        {
            docs.response_types.insert(m.name.clone(), tref.to_owned());
        } else {
            record_descriptions(
                &mut docs,
                &format!("{}#response", m.name),
                &m.response.fields,
            );
        }

        let request = shape_to_api_shape(&m.request, &types_by_name);
        let response = shape_to_api_shape(&m.response, &types_by_name);

        let mut row_names_seen = BTreeSet::new();
        let mut row_types = Vec::new();
        for f in request.fields.iter().chain(response.fields.iter()) {
            let elem = f.value_type.strip_suffix("[]").unwrap_or(&f.value_type);
            if let Some(ty) = types_by_name.get(elem)
                && ty.kind == TypeKind::Row
                && row_names_seen.insert(ty.name.clone())
            {
                row_types.push(RowType {
                    name: ty.name.clone(),
                    fields: fields_to_api_fields(&ty.fields),
                });
            }
        }

        methods.push(ApiMethod {
            id: m.name.clone(),
            component: m.component.clone(),
            method: m.method.clone(),
            summary: m.summary.clone(),
            visibility: m.visibility.clone(),
            component_index: m
                .component_index
                .or_else(|| comp_ids.get(m.component.as_str()).copied()),
            method_index: m.index,
            ui_visibility: option_str(&m.options, "ui"),
            execution: option_str(&m.options, "execution"),
            recommended_timeout: option_str(&m.options, "timeout")
                .or_else(|| option_str(&m.options, "recommended_timeout")),
            access: option_str(&m.options, "access"),
            tier: option_str(&m.options, "tier"),
            rust_cbor: m
                .options
                .get("rust_cbor")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            errors: m
                .errors
                .iter()
                .map(|e| ApiError {
                    name: e.name.clone(),
                    description: e.description.clone(),
                })
                .collect(),
            request,
            response,
            row_types,
        });
    }

    Ok((methods, docs))
}

fn option_str(opts: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    opts.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn record_descriptions(docs: &mut DocIndex, owner: &str, fields: &[FieldDef]) {
    let mut map = BTreeMap::new();
    for f in fields {
        if let Some(desc) = f.description.as_deref().filter(|s| !s.is_empty()) {
            map.insert(f.name.clone(), desc.to_owned());
        }
    }
    if !map.is_empty() {
        docs.descriptions.insert(owner.to_owned(), map);
    }
}

fn shape_to_api_shape(shape: &ShapeDef, types_by_name: &BTreeMap<&str, &TypeDef>) -> ApiShape {
    if let Some(tref) = shape
        .type_ref
        .as_deref()
        .filter(|s| !s.is_empty() && *s != "Empty")
        && let Some(ty) = types_by_name.get(tref)
        && ty.kind != TypeKind::Enum
    {
        return ApiShape {
            fields: fields_to_api_fields(&ty.fields),
            max_encoded_size: shape.max_encoded_size.clone().or_else(|| {
                ty.options
                    .get("max_encoded_size")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            }),
        };
    }
    ApiShape {
        fields: fields_to_api_fields(&shape.fields),
        max_encoded_size: shape.max_encoded_size.clone(),
    }
}

fn fields_to_api_fields(fields: &[FieldDef]) -> Vec<ApiField> {
    fields
        .iter()
        .map(|f| {
            let value_type = if let Some(mk) = f.map_key {
                let key = match mk {
                    MapKeyKind::String => "string",
                    MapKeyKind::Int => "int",
                    MapKeyKind::Bool => "bool",
                };
                format!("map<{key}, {}>", f.field_type)
            } else if f.repeated && !f.field_type.ends_with("[]") {
                format!("{}[]", f.field_type)
            } else {
                f.field_type.clone()
            };
            ApiField {
                name: f.name.clone(),
                index: f.tag,
                value_type,
                required: f.required,
                default: f.default.clone(),
                max: f.max.clone(),
            }
        })
        .collect()
}
