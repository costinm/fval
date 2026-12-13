//! Render a canonical [`fval_schema::SchemaDoc`] back to `API.md` Markdown so `.proto`,
//! `.pb`, `schema.fval`, and annotated `.rs` sources can project cleanly into human-readable
//! documentation that round-trips through [`crate::parse_api_markdown`] and [`crate::document::scan`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use fval_schema::api_schema::{
    ComponentDef, FieldDef, MapKeyKind, MethodDef, SchemaDoc, ShapeDef, TypeDef, TypeKind,
};

/// Render a [`SchemaDoc`] into `API.md` Markdown compatible with [`crate::parse_api_markdown`]
/// and [`crate::document::scan`].
pub fn schema_doc_to_markdown(doc: &SchemaDoc) -> String {
    let mut out = String::new();
    let types_by_name: BTreeMap<&str, &TypeDef> =
        doc.types.iter().map(|t| (t.name.as_str(), t)).collect();
    let row_names: BTreeSet<&str> = doc
        .types
        .iter()
        .filter(|t| t.kind == TypeKind::Row)
        .map(|t| t.name.as_str())
        .collect();

    let mut comp_order: Vec<String> = Vec::new();
    let mut comp_map: BTreeMap<&str, &ComponentDef> = BTreeMap::new();
    for c in &doc.components {
        if !comp_map.contains_key(c.name.as_str()) {
            comp_map.insert(c.name.as_str(), c);
            comp_order.push(c.name.clone());
        }
    }
    for m in &doc.methods {
        if !comp_order.iter().any(|c| c == &m.component) {
            comp_order.push(m.component.clone());
        }
    }
    if comp_order.is_empty() && !doc.types.is_empty() {
        let fallback = doc
            .package
            .as_deref()
            .and_then(|p| p.rsplit('.').next())
            .filter(|s| !s.is_empty())
            .unwrap_or("api");
        comp_order.push(fallback.to_owned());
    }

    let mut emitted_rows: BTreeSet<String> = BTreeSet::new();

    for (idx, comp_name) in comp_order.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let comp_def = comp_map.get(comp_name.as_str()).copied();
        match comp_def.and_then(|c| c.index) {
            Some(cidx) => {
                let _ = writeln!(out, "# `{comp_name}` API ({cidx})\n");
            }
            None => {
                let _ = writeln!(out, "# `{comp_name}` API\n");
            }
        }
        if let Some(comp_doc) = comp_def.and_then(|c| c.doc.as_deref()) {
            let trimmed = comp_doc.trim();
            if !trimmed.is_empty() {
                out.push_str(trimmed);
                out.push_str("\n\n");
            }
        }

        for m in doc.methods.iter().filter(|m| m.component == *comp_name) {
            write_method(&mut out, m, &types_by_name, &row_names, &mut emitted_rows);
        }
    }

    let top_types: Vec<&TypeDef> = doc
        .types
        .iter()
        .filter(|t| t.kind != TypeKind::Row || !emitted_rows.contains(&t.name))
        .collect();
    if !top_types.is_empty() {
        out.push_str("\n# Types\n");
        for ty in top_types {
            out.push('\n');
            write_type_def(&mut out, ty);
        }
    }

    out
}

fn write_method(
    out: &mut String,
    m: &MethodDef,
    types_by_name: &BTreeMap<&str, &TypeDef>,
    row_names: &BTreeSet<&str>,
    emitted_rows: &mut BTreeSet<String>,
) {
    let summary = m.summary.trim();
    match (m.index, summary.is_empty()) {
        (Some(mid), false) => {
            let _ = writeln!(out, "## {mid}. `{}` — {summary}\n", m.method);
        }
        (Some(mid), true) => {
            let _ = writeln!(out, "## {mid}. `{}`\n", m.method);
        }
        (None, false) => {
            let _ = writeln!(out, "## `{}` — {summary}\n", m.method);
        }
        (None, true) => {
            let _ = writeln!(out, "## `{}`\n", m.method);
        }
    }

    let mut meta_written = false;
    if !m.visibility.is_empty() && m.visibility != "public" {
        let _ = writeln!(out, "**Visibility:** {}", m.visibility);
        meta_written = true;
    }
    if let Some(access) = m.options.get("access").and_then(|v| v.as_str()) {
        let _ = writeln!(out, "**Access:** {access}");
        meta_written = true;
    }
    if let Some(tier) = m.options.get("tier").and_then(|v| v.as_str()) {
        let _ = writeln!(out, "**Tier:** {tier}");
        meta_written = true;
    }
    if let Some(ui) = m.options.get("ui").and_then(|v| v.as_str()) {
        let _ = writeln!(out, "**UI:** {ui}");
        meta_written = true;
    }
    if let Some(exec) = m.options.get("execution").and_then(|v| v.as_str()) {
        let _ = writeln!(out, "**Execution:** {exec}");
        meta_written = true;
    }
    if let Some(timeout) = m
        .options
        .get("timeout")
        .or_else(|| m.options.get("recommended_timeout"))
        .and_then(|v| v.as_str())
    {
        let _ = writeln!(out, "**Recommended timeout:** `{timeout}`");
        meta_written = true;
    }
    if m.options
        .get("rust_cbor")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        out.push_str("**Rust codec:** generated\n");
        meta_written = true;
    }
    if let Some(c_map) = m.options.get("c").and_then(|v| v.as_object())
        && let (Some(comp), Some(table), Some(member)) = (
            c_map.get("component").and_then(|v| v.as_str()),
            c_map.get("table").and_then(|v| v.as_str()),
            c_map.get("member").and_then(|v| v.as_str()),
        )
    {
        let _ = writeln!(out, "**C function:** `{comp}/{table}.{member}`");
        meta_written = true;
    }
    if let Some(tref) = m
        .request
        .type_ref
        .as_deref()
        .filter(|s| !s.is_empty() && *s != "Empty")
    {
        let _ = writeln!(out, "**Request:** [`{tref}`](#{})", anchor_slug(tref));
        meta_written = true;
    }
    if let Some(tref) = m
        .response
        .type_ref
        .as_deref()
        .filter(|s| !s.is_empty() && *s != "Empty")
    {
        let _ = writeln!(out, "**Response:** [`{tref}`](#{})", anchor_slug(tref));
        meta_written = true;
    }
    if meta_written {
        out.push('\n');
    }

    if let Some(doc) = m.doc.as_deref() {
        let body = doc.trim();
        if !body.is_empty() && body != summary {
            out.push_str(body);
            out.push_str("\n\n");
        }
    }

    let mut method_rows: Vec<&TypeDef> = Vec::new();
    collect_shape_rows(
        &m.request,
        types_by_name,
        row_names,
        emitted_rows,
        &mut method_rows,
    );
    collect_shape_rows(
        &m.response,
        types_by_name,
        row_names,
        emitted_rows,
        &mut method_rows,
    );

    if m.request.type_ref.as_deref().is_none_or(|s| s.is_empty() || s == "Empty")
        && (!m.request.fields.is_empty() || m.request.max_encoded_size.is_some())
    {
        out.push_str("### Request\n\n");
        if let Some(max_sz) = m.request.max_encoded_size.as_deref() {
            let _ = writeln!(out, "**Max encoded size:** `{max_sz}`\n");
        }
        if !m.request.fields.is_empty() {
            write_field_table(out, &m.request.fields);
            out.push('\n');
        }
    }

    if m.response.type_ref.as_deref().is_none_or(|s| s.is_empty() || s == "Empty")
        && (!m.response.fields.is_empty() || m.response.max_encoded_size.is_some())
    {
        out.push_str("### Response\n\n");
        if let Some(max_sz) = m.response.max_encoded_size.as_deref() {
            let _ = writeln!(out, "**Max encoded size:** `{max_sz}`\n");
        }
        if !m.response.fields.is_empty() {
            write_field_table(out, &m.response.fields);
            out.push('\n');
        }
    }

    for row_ty in method_rows {
        let _ = writeln!(out, "`{}` fields:\n", row_ty.name);
        write_field_table(out, &row_ty.fields);
        out.push('\n');
    }

    if !m.errors.is_empty() {
        out.push_str("### Errors\n\n");
        out.push_str("| Error | Meaning |\n|---|---|\n");
        for e in &m.errors {
            let _ = writeln!(
                out,
                "| `{}` | {} |",
                escape_cell(&e.name),
                escape_cell(&e.description)
            );
        }
        out.push('\n');
    }
}

fn collect_shape_rows<'a>(
    shape: &ShapeDef,
    types_by_name: &BTreeMap<&str, &'a TypeDef>,
    row_names: &BTreeSet<&str>,
    emitted_rows: &mut BTreeSet<String>,
    out: &mut Vec<&'a TypeDef>,
) {
    for f in &shape.fields {
        let elem = f.field_type.strip_suffix("[]").unwrap_or(&f.field_type);
        if row_names.contains(elem)
            && emitted_rows.insert(elem.to_owned())
            && let Some(ty) = types_by_name.get(elem)
        {
            out.push(*ty);
        }
    }
}

fn write_type_def(out: &mut String, ty: &TypeDef) {
    match ty.kind {
        TypeKind::Enum => {
            let _ = writeln!(out, "## enum `{}`\n", ty.name);
            if let Some(doc) = ty.doc.as_deref() {
                let d = doc.trim();
                if !d.is_empty() {
                    out.push_str(d);
                    out.push_str("\n\n");
                }
            }
            out.push_str("| Value | Name | Description |\n|---:|---|---|\n");
            for ev in &ty.values {
                let desc = ev.description.as_deref().unwrap_or("");
                let _ = writeln!(
                    out,
                    "| {} | `{}` | {} |",
                    ev.value,
                    escape_cell(&ev.name),
                    escape_cell(desc)
                );
            }
        }
        TypeKind::Record | TypeKind::Row => {
            let _ = writeln!(out, "## `{}`\n", ty.name);
            let mut has_meta = false;
            if let Some(max_sz) = ty
                .options
                .get("max_encoded_size")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let _ = writeln!(out, "**Max encoded size:** `{max_sz}`");
                has_meta = true;
            }
            if let Some(rust_name) = ty
                .options
                .get("c")
                .and_then(|v| v.get("rust"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let _ = writeln!(out, "**C type:** `{rust_name}`");
                has_meta = true;
            }
            if has_meta {
                out.push('\n');
            }
            if let Some(doc) = ty.doc.as_deref() {
                let d = doc.trim();
                if !d.is_empty() {
                    out.push_str(d);
                    out.push_str("\n\n");
                }
            }
            if !ty.fields.is_empty() {
                write_field_table(out, &ty.fields);
            }
        }
    }
}

fn write_field_table(out: &mut String, fields: &[FieldDef]) {
    out.push_str("| Tag | Field | Type | Required | Default | Max | Description |\n");
    out.push_str("|---:|---|---|---|---|---|---|\n");
    for f in fields {
        let ty = render_field_type(f);
        let req = if f.required { "yes" } else { "no" };
        let def = match &f.default {
            Some(v) => format!("`{v}`"),
            None => String::new(),
        };
        let max = f
            .max
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!("`{}`", escape_cell(s)))
            .unwrap_or_default();
        let desc = escape_cell(f.description.as_deref().unwrap_or(""));
        let _ = writeln!(
            out,
            "| {} | `{}` | `{}` | {} | {} | {} | {} |",
            f.tag,
            escape_cell(&f.name),
            escape_cell(&ty),
            req,
            def,
            max,
            desc
        );
    }
}

fn render_field_type(f: &FieldDef) -> String {
    if let Some(mk) = f.map_key {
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
    }
}

fn anchor_slug(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn escape_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
