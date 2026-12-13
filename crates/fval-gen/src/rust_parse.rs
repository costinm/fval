//! Parse annotated Rust source files (`.rs` with `//!`/`///` doc comments,
//! `#[repr(C)]` structs, `pub enum`s, and `pub trait` RPCs) into canonical
//! [`fval_schema::SchemaDoc`].

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use fval_schema::api_schema::{
    ComponentDef, EnumValueDef, ErrorDef, FieldDef, MapKeyKind, MethodDef, SCHEMA_FORMAT,
    SchemaDoc, ShapeDef, TypeDef, TypeKind,
};
use serde_json::{Map, Value};

#[derive(Clone, Debug, Default)]
struct Directive {
    key: String,
    args: String,
}

#[derive(Default)]
struct DocBlock {
    prose: String,
    directives: Vec<Directive>,
}

/// Parse annotated Rust source into canonical [`SchemaDoc`].
pub fn schema_doc_from_rust(source: &str, component_override: Option<&str>) -> Result<SchemaDoc> {
    let file_doc = parse_crate_doc(source);
    let mut package: Option<String> = None;
    let mut version: Option<String> = None;
    let mut c_prefix: Option<String> = None;
    let mut imports: Vec<String> = Vec::new();
    let mut components: Vec<ComponentDef> = Vec::new();

    for d in &file_doc.directives {
        match d.key.as_str() {
            "package" if !d.args.is_empty() => package = Some(d.args.clone()),
            "version" if !d.args.is_empty() => version = Some(d.args.clone()),
            "c_prefix" if !d.args.is_empty() => c_prefix = Some(d.args.clone()),
            "import" if !d.args.is_empty() => imports.push(d.args.clone()),
            "component" => {
                if let Some(c) = parse_component_directive(&d.args, &file_doc.prose) {
                    push_unique_component(&mut components, c);
                }
            }
            _ => {}
        }
    }

    let items = scan_top_level_items(source);
    let mut types: Vec<TypeDef> = Vec::new();
    let mut enum_names: BTreeSet<String> = BTreeSet::new();
    let mut raw_traits: Vec<ParsedTrait> = Vec::new();

    for item in items {
        match item.kind {
            ItemKind::Struct => {
                let mut ty = parse_struct_item(&item, c_prefix.as_deref())?;
                if item.doc.directives.iter().any(|d| d.key == "c_struct")
                    || item.attrs.iter().any(|a| is_repr_c(a) || attr_name(a) == "c_struct")
                    || item.doc.directives.iter().any(|d| d.key == "c_size_field" || d.key == "c_name")
                {
                    let c_map = ensure_c_opt(&mut ty.options);
                    c_map.insert("struct".to_owned(), Value::Bool(true));
                    c_map
                        .entry("rust".to_owned())
                        .or_insert_with(|| Value::String(ty.name.clone()));
                    if !c_map.contains_key("c") {
                        let cname = match c_prefix.as_deref() {
                            Some(p) if !p.is_empty() => format!("{p}{}", to_snake(&ty.name)),
                            _ => to_snake(&ty.name),
                        };
                        c_map.insert("c".to_owned(), Value::String(cname));
                    }
                }
                types.push(ty);
            }
            ItemKind::Enum => {
                let ty = parse_enum_item(&item)?;
                enum_names.insert(ty.name.clone());
                types.push(ty);
            }
            ItemKind::Trait => {
                raw_traits.push(parse_trait_item(&item)?);
            }
        }
    }

    let known_type_names: BTreeSet<String> = types.iter().map(|t| t.name.clone()).collect();
    let mut methods: Vec<MethodDef> = Vec::new();

    for tr in raw_traits {
        let mut comp_name = to_snake(
            tr.name
                .strip_suffix("Service")
                .or_else(|| tr.name.strip_suffix("Api"))
                .or_else(|| tr.name.strip_suffix("Trait"))
                .unwrap_or(&tr.name),
        );
        let mut comp_id = None;
        let mut comp_doc = (!tr.doc.prose.is_empty()).then_some(tr.doc.prose.clone());
        let mut deprecated = tr.deprecated;

        for d in &tr.doc.directives {
            match d.key.as_str() {
                "component" => {
                    if let Some(c) = parse_component_directive(&d.args, "") {
                        comp_name = c.name;
                        if c.index.is_some() {
                            comp_id = c.index;
                        }
                    }
                }
                "component_id" => comp_id = d.args.parse().ok(),
                "deprecated" => deprecated = true,
                _ => {}
            }
        }
        if let Some(ovr) = component_override.filter(|s| !s.is_empty())
            && !tr.doc.directives.iter().any(|d| d.key == "component")
        {
            comp_name = ovr.to_owned();
        }
        if comp_doc.is_none() && !file_doc.prose.is_empty() {
            comp_doc = Some(file_doc.prose.clone());
        }
        push_unique_component(
            &mut components,
            ComponentDef {
                name: comp_name.clone(),
                index: comp_id,
                doc: comp_doc,
                deprecated,
                options: BTreeMap::new(),
            },
        );

        let mut next_mid = 1u32;
        for m in tr.methods {
            let mut method_name = m.name.clone();
            let mut method_id = None;
            let mut visibility = "public".to_owned();
            let mut errors = Vec::new();
            let mut opts = BTreeMap::new();
            let mut m_deprecated = m.deprecated;

            for d in &m.doc.directives {
                match d.key.as_str() {
                    "method" if !d.args.is_empty() => {
                        if let Ok(id) = d.args.parse::<u32>() {
                            method_id = Some(id);
                        } else if let Some((left, right)) = d.args.split_once(',') {
                            method_name = unquote(left.trim());
                            method_id = right.trim().parse().ok();
                        } else {
                            method_name = unquote(d.args.trim());
                        }
                    }
                    "id" | "method_id" => method_id = d.args.parse().ok(),
                    "visibility" if !d.args.is_empty() => visibility = unquote(&d.args),
                    "access" if !d.args.is_empty() => {
                        opts.insert("access".to_owned(), Value::String(unquote(&d.args)));
                    }
                    "tier" if !d.args.is_empty() => {
                        opts.insert("tier".to_owned(), Value::String(unquote(&d.args)));
                    }
                    "ui" if !d.args.is_empty() => {
                        opts.insert("ui".to_owned(), Value::String(unquote(&d.args)));
                    }
                    "execution" if !d.args.is_empty() => {
                        opts.insert("execution".to_owned(), Value::String(unquote(&d.args)));
                    }
                    "timeout" | "recommended_timeout" if !d.args.is_empty() => {
                        opts.insert("timeout".to_owned(), Value::String(unquote(&d.args)));
                    }
                    "error" if !d.args.is_empty() => {
                        let (ename, edesc) = match d.args.split_once(':') {
                            Some((n, desc)) => (unquote(n.trim()), desc.trim().to_owned()),
                            None => (unquote(d.args.trim()), String::new()),
                        };
                        if !ename.is_empty() {
                            errors.push(ErrorDef {
                                name: ename,
                                description: edesc,
                            });
                        }
                    }
                    "deprecated" => m_deprecated = true,
                    _ => {}
                }
            }
            if let Some(id) = method_id {
                next_mid = next_mid.max(id + 1);
            } else {
                method_id = Some(next_mid);
                next_mid += 1;
            }

            let summary = m
                .doc
                .prose
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(str::trim)
                .unwrap_or_default()
                .to_owned();
            let doc = if m.doc.prose.trim() != summary && !m.doc.prose.trim().is_empty() {
                Some(m.doc.prose.trim().to_owned())
            } else {
                None
            };

            let request = params_to_shape(&m.params, &known_type_names);
            let response = return_to_shape(&m.ret_type, &known_type_names);

            methods.push(MethodDef {
                name: format!("{comp_name}.{method_name}"),
                component: comp_name.clone(),
                method: method_name,
                index: method_id,
                component_index: comp_id,
                summary,
                doc,
                visibility,
                request,
                response,
                errors,
                deprecated: m_deprecated,
                options: opts,
            });
        }
    }

    if components.is_empty() {
        let name = component_override
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                package
                    .as_deref()
                    .and_then(|p| p.rsplit('.').next())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            });
        if let Some(name) = name {
            components.push(ComponentDef {
                name,
                index: None,
                doc: (!file_doc.prose.is_empty()).then_some(file_doc.prose),
                deprecated: false,
                options: BTreeMap::new(),
            });
        }
    }

    let mut root_opts = BTreeMap::new();
    if let Some(prefix) = c_prefix.filter(|s| !s.is_empty()) {
        ensure_c_opt(&mut root_opts).insert("prefix".to_owned(), Value::String(prefix));
    }

    Ok(SchemaDoc {
        format: SCHEMA_FORMAT.to_owned(),
        package,
        version,
        imports,
        components,
        types,
        methods,
        options: root_opts,
    })
}

fn push_unique_component(list: &mut Vec<ComponentDef>, comp: ComponentDef) {
    if let Some(existing) = list.iter_mut().find(|c| c.name == comp.name) {
        if existing.index.is_none() {
            existing.index = comp.index;
        }
        if existing.doc.is_none() {
            existing.doc = comp.doc;
        }
        existing.deprecated |= comp.deprecated;
    } else {
        list.push(comp);
    }
}

fn ensure_c_opt(target: &mut BTreeMap<String, Value>) -> &mut Map<String, Value> {
    if !matches!(target.get("c"), Some(Value::Object(_))) {
        target.insert("c".to_owned(), Value::Object(Map::new()));
    }
    match target.get_mut("c").unwrap() {
        Value::Object(m) => m,
        _ => unreachable!(),
    }
}

fn parse_component_directive(args: &str, prose: &str) -> Option<ComponentDef> {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (name, idx) = if let Some((n, id_str)) = trimmed.split_once(',') {
        (unquote(n.trim()), id_str.trim().parse().ok())
    } else if let Some((n, id_str)) = trimmed.split_once(' ') {
        (unquote(n.trim()), id_str.trim().parse().ok())
    } else {
        (unquote(trimmed), None)
    };
    if name.is_empty() {
        return None;
    }
    Some(ComponentDef {
        name,
        index: idx,
        doc: (!prose.is_empty()).then_some(prose.to_owned()),
        deprecated: false,
        options: BTreeMap::new(),
    })
}

fn parse_crate_doc(source: &str) -> DocBlock {
    let mut doc_lines = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("//!") {
            doc_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
        } else if !trimmed.is_empty()
            && !trimmed.starts_with("//")
            && !trimmed.starts_with("#!")
        {
            break;
        }
    }
    parse_doc_lines(&doc_lines)
}

fn parse_doc_lines(lines: &[String]) -> DocBlock {
    let mut prose = Vec::new();
    let mut directives = Vec::new();
    for line in lines {
        let t = line.trim();
        if t.starts_with('@') {
            directives.extend(parse_directives_on_line(t));
        } else {
            prose.push(line.as_str());
        }
    }
    DocBlock {
        prose: prose.join("\n").trim().to_owned(),
        directives,
    }
}

fn parse_directives_on_line(line: &str) -> Vec<Directive> {
    let mut out = Vec::new();
    let b = line.as_bytes();
    let mut pos = 0usize;
    while pos < b.len() {
        while pos < b.len() && b[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= b.len() || b[pos] != b'@' {
            break;
        }
        pos += 1;
        let k_start = pos;
        while pos < b.len() && (b[pos].is_ascii_alphanumeric() || b[pos] == b'_') {
            pos += 1;
        }
        let key = line[k_start..pos].trim().to_owned();
        while pos < b.len() && b[pos] == b' ' {
            pos += 1;
        }
        let args = if pos < b.len() && b[pos] == b'(' {
            pos += 1;
            let a_start = pos;
            let mut depth = 1usize;
            while pos < b.len() && depth > 0 {
                match b[pos] {
                    b'"' => skip_string(line, &mut pos),
                    b'(' => {
                        depth += 1;
                        pos += 1;
                    }
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        pos += 1;
                    }
                    _ => pos += 1,
                }
            }
            let inner = line[a_start..pos].trim().to_owned();
            if pos < b.len() && b[pos] == b')' {
                pos += 1;
            }
            inner
        } else if pos < b.len() && b[pos] == b'=' {
            pos += 1;
            let rest = &line[pos..];
            let next_at = rest.find(" @").map_or(line.len(), |i| pos + i);
            let inner = line[pos..next_at].trim().to_owned();
            pos = next_at;
            inner
        } else if pos < b.len() && b[pos] != b'@' {
            let rest = &line[pos..];
            let next_at = rest.find(" @").map_or(line.len(), |i| pos + i);
            let inner = line[pos..next_at].trim().to_owned();
            pos = next_at;
            inner
        } else {
            String::new()
        };
        if !key.is_empty() {
            out.push(Directive { key, args });
        }
    }
    out
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum ItemKind {
    Struct,
    Enum,
    Trait,
}

struct RawItem {
    kind: ItemKind,
    name: String,
    doc: DocBlock,
    attrs: Vec<String>,
    body: String,
}

fn scan_top_level_items(source: &str) -> Vec<RawItem> {
    let bytes = source.as_bytes();
    let mut pos = 0usize;
    let mut items = Vec::new();
    let mut doc_lines: Vec<String> = Vec::new();
    let mut attrs: Vec<String> = Vec::new();

    while pos < bytes.len() {
        skip_ws(source, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if source[pos..].starts_with("//!") {
            advance_line(source, &mut pos);
            continue;
        }
        if source[pos..].starts_with("///") {
            let line = advance_line(source, &mut pos);
            let rest = line.trim_start().strip_prefix("///").unwrap_or("");
            doc_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
            continue;
        }
        if source[pos..].starts_with("//") {
            advance_line(source, &mut pos);
            continue;
        }
        if source[pos..].starts_with("/*") {
            skip_block_comment(source, &mut pos);
            continue;
        }
        if source[pos..].starts_with("#![") {
            pos += 2;
            let _ = read_balanced(source, &mut pos, '[', ']');
            continue;
        }
        if source[pos..].starts_with("#[") {
            pos += 1;
            let inner = read_balanced(source, &mut pos, '[', ']');
            attrs.push(inner);
            continue;
        }

        // Check item keyword at top level
        let rest = &source[pos..];
        let kind_kw = if let Some(after) = strip_vis_prefix(rest) {
            after
        } else {
            // Non-pub or unknown statement: reset pending docs/attrs & skip statement/block
            doc_lines.clear();
            attrs.clear();
            skip_item_or_stmt(source, &mut pos);
            continue;
        };

        let kind = if starts_with_kw(kind_kw, "struct") {
            Some((ItemKind::Struct, "struct"))
        } else if starts_with_kw(kind_kw, "enum") {
            Some((ItemKind::Enum, "enum"))
        } else if starts_with_kw(kind_kw, "trait") {
            Some((ItemKind::Trait, "trait"))
        } else {
            None
        };

        let Some((kind, kw)) = kind else {
            doc_lines.clear();
            attrs.clear();
            skip_item_or_stmt(source, &mut pos);
            continue;
        };

        // Advance past visibility + keyword
        let kw_offset = rest.len() - kind_kw.len() + kw.len();
        pos += kw_offset;
        skip_ws(source, &mut pos);
        let name = read_ident(source, &mut pos);
        // Advance to opening '{' (skip generics/where clause)
        while pos < bytes.len() && bytes[pos] != b'{' && bytes[pos] != b';' {
            if bytes[pos] == b'"' {
                skip_string(source, &mut pos);
            } else {
                pos += 1;
            }
        }
        if pos < bytes.len() && bytes[pos] == b'{' {
            let body = read_balanced(source, &mut pos, '{', '}');
            if !name.is_empty() {
                items.push(RawItem {
                    kind,
                    name,
                    doc: parse_doc_lines(&doc_lines),
                    attrs: std::mem::take(&mut attrs),
                    body,
                });
            }
        } else {
            if pos < bytes.len() && bytes[pos] == b';' {
                pos += 1;
            }
            attrs.clear();
        }
        doc_lines.clear();
    }

    items
}

fn parse_struct_item(item: &RawItem, c_prefix: Option<&str>) -> Result<TypeDef> {
    let mut kind = TypeKind::Record;
    let mut deprecated = item.attrs.iter().any(|a| attr_name(a) == "deprecated");
    let mut opts = BTreeMap::new();

    for d in &item.doc.directives {
        match d.key.as_str() {
            "repr" => match d.args.trim() {
                "row" => kind = TypeKind::Row,
                "tuple" => {
                    opts.insert("repr".to_owned(), Value::String("tuple".to_owned()));
                }
                _ => {}
            },
            "c_name" if !d.args.is_empty() => {
                let name = unquote(&d.args);
                ensure_c_opt(&mut opts).insert("c".to_owned(), Value::String(name));
                ensure_c_opt(&mut opts).insert("struct".to_owned(), Value::Bool(true));
            }
            "rust_name" if !d.args.is_empty() => {
                ensure_c_opt(&mut opts).insert("rust".to_owned(), Value::String(unquote(&d.args)));
            }
            "c_size_field" => {
                ensure_c_opt(&mut opts).insert("size_field".to_owned(), Value::Bool(true));
                ensure_c_opt(&mut opts).insert("struct".to_owned(), Value::Bool(true));
            }
            "max_encoded_size" if !d.args.is_empty() => {
                opts.insert(
                    "max_encoded_size".to_owned(),
                    Value::String(unquote(&d.args)),
                );
            }
            "deprecated" => deprecated = true,
            _ => {}
        }
    }
    for attr in &item.attrs {
        if attr_name(attr) == "c_name"
            && let Some(val) = attr_single_arg(attr)
        {
            ensure_c_opt(&mut opts).insert("c".to_owned(), Value::String(val));
            ensure_c_opt(&mut opts).insert("struct".to_owned(), Value::Bool(true));
        } else if attr_name(attr) == "c_size_field" {
            ensure_c_opt(&mut opts).insert("size_field".to_owned(), Value::Bool(true));
        }
    }

    struct RawField {
        name: String,
        rust_ty: String,
        doc: DocBlock,
        attrs: Vec<String>,
    }

    let mut raw_fields = Vec::new();
    let bytes = item.body.as_bytes();
    let mut pos = 0usize;
    let mut doc_lines = Vec::new();
    let mut attrs = Vec::new();

    while pos < bytes.len() {
        skip_ws(&item.body, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if item.body[pos..].starts_with("///") {
            let line = advance_line(&item.body, &mut pos);
            let rest = line.trim_start().strip_prefix("///").unwrap_or("");
            doc_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
            continue;
        }
        if item.body[pos..].starts_with("//") {
            advance_line(&item.body, &mut pos);
            continue;
        }
        if item.body[pos..].starts_with("/*") {
            skip_block_comment(&item.body, &mut pos);
            continue;
        }
        if item.body[pos..].starts_with("#[") {
            pos += 1;
            attrs.push(read_balanced(&item.body, &mut pos, '[', ']'));
            continue;
        }
        let decl = read_until_top_comma(&item.body, &mut pos);
        let decl = decl.trim();
        if decl.is_empty() {
            doc_lines.clear();
            attrs.clear();
            continue;
        }
        let clean_decl = strip_vis_prefix(decl).unwrap_or(decl);
        if let Some((fname, fty)) = clean_decl.split_once(':') {
            raw_fields.push(RawField {
                name: fname.trim().to_owned(),
                rust_ty: fty.trim().to_owned(),
                doc: parse_doc_lines(&doc_lines),
                attrs: std::mem::take(&mut attrs),
            });
        }
        doc_lines.clear();
        attrs.clear();
    }

    // Detect leading `pub size: u32` header field for repr(C) structs.
    let has_c_repr = item.attrs.iter().any(|a| is_repr_c(a))
        || item.doc.directives.iter().any(|d| d.key == "c_struct" || d.key == "c_size_field");
    if has_c_repr
        && let Some(first) = raw_fields.first()
        && first.name == "size"
        && compact_ws(&first.rust_ty) == "u32"
        && first.doc.directives.iter().all(|d| d.key != "tag")
    {
        ensure_c_opt(&mut opts).insert("size_field".to_owned(), Value::Bool(true));
        raw_fields.remove(0);
    }

    // Detect `<field>_len: u8|u16|u32` pairs for fixed buffer fields `[u8; N]`.
    let mut paired_len_fields: BTreeMap<String, String> = BTreeMap::new();
    let mut omitted_len_fields: BTreeSet<String> = BTreeSet::new();

    for rf in &raw_fields {
        for d in &rf.doc.directives {
            if d.key == "c_len_field" && !d.args.is_empty() {
                let lf = unquote(&d.args);
                paired_len_fields.insert(rf.name.clone(), lf.clone());
                omitted_len_fields.insert(lf);
            }
        }
    }
    let len_candidates: BTreeMap<String, &RawField> = raw_fields
        .iter()
        .filter(|rf| matches!(compact_ws(&rf.rust_ty).as_str(), "u8" | "u16" | "u32"))
        .map(|rf| (rf.name.clone(), rf))
        .collect();
    for rf in &raw_fields {
        if parse_u8_array_len(&rf.rust_ty).is_some() && !paired_len_fields.contains_key(&rf.name) {
            let candidate_len_name = format!("{}_len", rf.name);
            if len_candidates.contains_key(&candidate_len_name) {
                paired_len_fields.insert(rf.name.clone(), candidate_len_name.clone());
                omitted_len_fields.insert(candidate_len_name);
            }
        }
    }

    let mut omitted_len_meta: BTreeMap<String, (String, Vec<Directive>, Vec<String>)> =
        BTreeMap::new();
    for rf in &raw_fields {
        if omitted_len_fields.contains(&rf.name) {
            omitted_len_meta.insert(
                rf.name.clone(),
                (
                    rf.doc.prose.clone(),
                    rf.doc.directives.clone(),
                    rf.attrs.clone(),
                ),
            );
        }
    }

    let mut fields = Vec::new();
    let mut used_tags = BTreeSet::new();
    let mut next_tag = 1u32;

    for mut rf in raw_fields {
        if omitted_len_fields.contains(&rf.name) {
            continue;
        }
        if let Some(lf) = paired_len_fields.get(&rf.name)
            && let Some((len_prose, len_dirs, len_attrs)) = omitted_len_meta.get(lf)
        {
            if rf.doc.prose.is_empty() && !len_prose.is_empty() {
                rf.doc.prose = len_prose.clone();
            }
            for d in len_dirs {
                if !rf.doc.directives.iter().any(|existing| existing.key == d.key) {
                    rf.doc.directives.push(d.clone());
                }
            }
            for a in len_attrs {
                let aname = attr_name(a);
                if !rf.attrs.iter().any(|existing| attr_name(existing) == aname) {
                    rf.attrs.push(a.clone());
                }
            }
        }
        let mut tag = None;
        let mut required = false;
        let mut max = None;
        let mut default = None;
        let mut oneof = None;
        let mut f_deprecated = rf.attrs.iter().any(|a| attr_name(a) == "deprecated");
        let mut type_override = None;
        let mut f_opts = BTreeMap::new();

        for attr in &rf.attrs {
            match attr_name(attr) {
                "tag" => tag = attr_single_arg(attr).and_then(|s| s.parse().ok()),
                "required" => required = true,
                "fixed_len" => {
                    if let Some(n) = attr_single_arg(attr).and_then(|s| s.parse::<u64>().ok()) {
                        ensure_c_opt(&mut f_opts).insert("fixed_len".to_owned(), Value::from(n));
                    }
                }
                "max_len" => {
                    if let Some(n) = attr_single_arg(attr).and_then(|s| s.parse::<u64>().ok()) {
                        ensure_c_opt(&mut f_opts).insert("max_len".to_owned(), Value::from(n));
                    }
                }
                "set" => {
                    f_opts.insert("set".to_owned(), Value::Bool(true));
                }
                _ => {}
            }
        }
        for d in &rf.doc.directives {
            match d.key.as_str() {
                "tag" => tag = d.args.trim().parse().ok(),
                "required" => required = true,
                "max" if !d.args.is_empty() => max = Some(unquote(&d.args)),
                "default" if !d.args.is_empty() => {
                    let s = unquote(&d.args);
                    default = Some(serde_json::from_str(&s).unwrap_or(Value::String(s)));
                }
                "oneof" if !d.args.is_empty() => oneof = Some(unquote(&d.args)),
                "type" if !d.args.is_empty() => type_override = Some(unquote(&d.args)),
                "fixed_len" => {
                    if let Ok(n) = d.args.trim().parse::<u64>() {
                        ensure_c_opt(&mut f_opts).insert("fixed_len".to_owned(), Value::from(n));
                    }
                }
                "max_len" => {
                    if let Ok(n) = d.args.trim().parse::<u64>() {
                        ensure_c_opt(&mut f_opts).insert("max_len".to_owned(), Value::from(n));
                    }
                }
                "c_len_field" if !d.args.is_empty() => {
                    ensure_c_opt(&mut f_opts)
                        .insert("len_field".to_owned(), Value::String(unquote(&d.args)));
                }
                "c_kind" if !d.args.is_empty() => {
                    ensure_c_opt(&mut f_opts)
                        .insert("kind".to_owned(), Value::String(unquote(&d.args)));
                }
                "set" => {
                    f_opts.insert("set".to_owned(), Value::Bool(true));
                }
                "deprecated" => f_deprecated = true,
                _ => {}
            }
        }

        let resolved_tag = match tag {
            Some(0) => bail!("struct {}.{}: field tag 0 is invalid", item.name, rf.name),
            Some(t) => {
                if !used_tags.insert(t) {
                    bail!("struct {}.{}: duplicate tag {t}", item.name, rf.name);
                }
                next_tag = next_tag.max(t + 1);
                t
            }
            None => {
                while !used_tags.insert(next_tag) {
                    next_tag += 1;
                }
                let t = next_tag;
                next_tag += 1;
                t
            }
        };

        let (mut field_type, repeated, map_key, array_len) = map_rust_type(&rf.rust_ty);
        if let Some(ov) = type_override {
            field_type = ov;
        }
        if let Some(arr_n) = array_len {
            if let Some(lf) = paired_len_fields.get(&rf.name) {
                let c_map = ensure_c_opt(&mut f_opts);
                c_map.entry("max_len").or_insert_with(|| Value::from(arr_n));
                if lf != &format!("{}_len", rf.name) {
                    c_map
                        .entry("len_field")
                        .or_insert_with(|| Value::String(lf.clone()));
                }
            } else {
                let c_map = ensure_c_opt(&mut f_opts);
                if !c_map.contains_key("max_len") {
                    c_map.entry("fixed_len").or_insert_with(|| Value::from(arr_n));
                }
            }
        }

        fields.push(FieldDef {
            tag: resolved_tag,
            name: rf.name,
            field_type,
            repeated,
            map_key,
            required,
            default,
            oneof,
            description: (!rf.doc.prose.is_empty()).then_some(rf.doc.prose),
            max,
            deprecated: f_deprecated,
            options: f_opts,
        });
    }

    let _ = c_prefix;
    Ok(TypeDef {
        kind,
        name: item.name.clone(),
        doc: (!item.doc.prose.is_empty()).then_some(item.doc.prose.clone()),
        fields,
        values: Vec::new(),
        reserved_tags: Vec::new(),
        reserved_names: Vec::new(),
        deprecated,
        allow_alias: false,
        options: opts,
    })
}

fn parse_enum_item(item: &RawItem) -> Result<TypeDef> {
    let deprecated = item.attrs.iter().any(|a| attr_name(a) == "deprecated")
        || item.doc.directives.iter().any(|d| d.key == "deprecated");

    let mut values = Vec::new();
    let mut next_val = 0i64;
    let bytes = item.body.as_bytes();
    let mut pos = 0usize;
    let mut doc_lines = Vec::new();
    let mut attrs = Vec::new();

    while pos < bytes.len() {
        skip_ws(&item.body, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if item.body[pos..].starts_with("///") {
            let line = advance_line(&item.body, &mut pos);
            let rest = line.trim_start().strip_prefix("///").unwrap_or("");
            doc_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
            continue;
        }
        if item.body[pos..].starts_with("//") {
            advance_line(&item.body, &mut pos);
            continue;
        }
        if item.body[pos..].starts_with("/*") {
            skip_block_comment(&item.body, &mut pos);
            continue;
        }
        if item.body[pos..].starts_with("#[") {
            pos += 1;
            attrs.push(read_balanced(&item.body, &mut pos, '[', ']'));
            continue;
        }
        let decl = read_until_top_comma(&item.body, &mut pos);
        let decl = decl.trim();
        if decl.is_empty() {
            doc_lines.clear();
            attrs.clear();
            continue;
        }
        let v_deprecated = attrs.iter().any(|a| attr_name(a) == "deprecated");
        let v_doc = parse_doc_lines(&doc_lines);
        let (vname, val) = if let Some((left, right)) = decl.split_once('=') {
            (left.trim(), parse_int_literal(right.trim())?)
        } else {
            (decl, next_val)
        };
        next_val = val + 1;
        values.push(EnumValueDef {
            value: val,
            name: vname.to_owned(),
            description: (!v_doc.prose.is_empty()).then_some(v_doc.prose),
            deprecated: v_deprecated,
            options: BTreeMap::new(),
        });
        doc_lines.clear();
        attrs.clear();
    }

    Ok(TypeDef {
        kind: TypeKind::Enum,
        name: item.name.clone(),
        doc: (!item.doc.prose.is_empty()).then_some(item.doc.prose.clone()),
        fields: Vec::new(),
        values,
        reserved_tags: Vec::new(),
        reserved_names: Vec::new(),
        deprecated,
        allow_alias: false,
        options: BTreeMap::new(),
    })
}

struct ParsedTrait {
    name: String,
    doc: DocBlock,
    deprecated: bool,
    methods: Vec<ParsedTraitMethod>,
}

struct ParsedTraitMethod {
    name: String,
    doc: DocBlock,
    deprecated: bool,
    params: Vec<(String, String)>,
    ret_type: Option<String>,
}

fn parse_trait_item(item: &RawItem) -> Result<ParsedTrait> {
    let mut methods = Vec::new();
    let bytes = item.body.as_bytes();
    let mut pos = 0usize;
    let mut doc_lines = Vec::new();
    let mut attrs = Vec::new();

    while pos < bytes.len() {
        skip_ws(&item.body, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if item.body[pos..].starts_with("///") {
            let line = advance_line(&item.body, &mut pos);
            let rest = line.trim_start().strip_prefix("///").unwrap_or("");
            doc_lines.push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
            continue;
        }
        if item.body[pos..].starts_with("//") {
            advance_line(&item.body, &mut pos);
            continue;
        }
        if item.body[pos..].starts_with("/*") {
            skip_block_comment(&item.body, &mut pos);
            continue;
        }
        if item.body[pos..].starts_with("#[") {
            pos += 1;
            attrs.push(read_balanced(&item.body, &mut pos, '[', ']'));
            continue;
        }

        let rest = &item.body[pos..];
        let rest_no_async = if starts_with_kw(rest, "async") {
            rest["async".len()..].trim_start()
        } else {
            rest
        };
        if !starts_with_kw(rest_no_async, "fn") {
            doc_lines.clear();
            attrs.clear();
            skip_item_or_stmt(&item.body, &mut pos);
            continue;
        }
        pos += (rest.len() - rest_no_async.len()) + 2;
        skip_ws(&item.body, &mut pos);
        let mname = read_ident(&item.body, &mut pos);
        skip_ws(&item.body, &mut pos);
        let params_raw = if pos < bytes.len() && bytes[pos] == b'(' {
            read_balanced(&item.body, &mut pos, '(', ')')
        } else {
            String::new()
        };
        skip_ws(&item.body, &mut pos);
        let mut ret_type = None;
        if item.body[pos..].starts_with("->") {
            pos += 2;
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b';' && bytes[pos] != b'{' {
                pos += 1;
            }
            let r = item.body[start..pos].trim();
            if !r.is_empty() {
                ret_type = Some(r.to_owned());
            }
        }
        if pos < bytes.len() && bytes[pos] == b'{' {
            let _ = read_balanced(&item.body, &mut pos, '{', '}');
        } else if pos < bytes.len() && bytes[pos] == b';' {
            pos += 1;
        }

        let mut params = Vec::new();
        for p in split_top_level(&params_raw, ',') {
            let p = p.trim();
            if p.is_empty() || p == "self" || p == "&self" || p == "&mut self" {
                continue;
            }
            if let Some((pn, pt)) = p.split_once(':') {
                params.push((pn.trim().to_owned(), pt.trim().to_owned()));
            }
        }
        let m_deprecated = attrs.iter().any(|a| attr_name(a) == "deprecated");
        if !mname.is_empty() {
            methods.push(ParsedTraitMethod {
                name: mname,
                doc: parse_doc_lines(&doc_lines),
                deprecated: m_deprecated,
                params,
                ret_type,
            });
        }
        doc_lines.clear();
        attrs.clear();
    }

    Ok(ParsedTrait {
        name: item.name.clone(),
        doc: DocBlock {
            prose: item.doc.prose.clone(),
            directives: item.doc.directives.clone(),
        },
        deprecated: item.attrs.iter().any(|a| attr_name(a) == "deprecated"),
        methods,
    })
}

fn params_to_shape(params: &[(String, String)], known_types: &BTreeSet<String>) -> ShapeDef {
    if params.is_empty() {
        return ShapeDef::default();
    }
    if params.len() == 1 {
        let base_ty = strip_ref_option(&params[0].1);
        if base_ty == "()" {
            return ShapeDef::default();
        }
        if known_types.contains(base_ty) {
            return ShapeDef {
                type_ref: Some(base_ty.to_owned()),
                fields: Vec::new(),
                max_encoded_size: None,
            };
        }
    }
    let fields = params
        .iter()
        .enumerate()
        .map(|(i, (name, raw_ty))| {
            let (field_type, repeated, map_key, _) = map_rust_type(raw_ty);
            FieldDef {
                tag: (i as u32) + 1,
                name: name.clone(),
                field_type,
                repeated,
                map_key,
                required: !compact_ws(raw_ty).starts_with("Option<"),
                ..Default::default()
            }
        })
        .collect();
    ShapeDef {
        type_ref: None,
        fields,
        max_encoded_size: None,
    }
}

fn return_to_shape(ret_type: &Option<String>, known_types: &BTreeSet<String>) -> ShapeDef {
    let Some(raw) = ret_type.as_deref() else {
        return ShapeDef::default();
    };
    let unwrapped = unwrap_result_ok(raw);
    let inner = strip_ref_option(&unwrapped);
    if inner.is_empty() || inner == "()" {
        return ShapeDef::default();
    }
    if known_types.contains(inner) {
        return ShapeDef {
            type_ref: Some(inner.to_owned()),
            fields: Vec::new(),
            max_encoded_size: None,
        };
    }
    let (field_type, repeated, map_key, _) = map_rust_type(&unwrapped);
    ShapeDef {
        type_ref: None,
        fields: vec![FieldDef {
            tag: 1,
            name: "value".to_owned(),
            field_type,
            repeated,
            map_key,
            required: !compact_ws(&unwrapped).starts_with("Option<"),
            ..Default::default()
        }],
        max_encoded_size: None,
    }
}

fn strip_ref_option(raw: &str) -> &str {
    let mut s = raw.trim();
    if let Some(after) = s.strip_prefix("&mut ") {
        s = after.trim();
    } else if let Some(after) = s.strip_prefix('&') {
        s = after.trim();
        if s.starts_with('\'')
            && let Some((_, rest)) = s.split_once(' ')
        {
            s = rest.trim();
        }
    }
    if let Some(inner) = strip_generic(s, "Option") {
        inner.trim()
    } else {
        s
    }
}

fn unwrap_result_ok(raw: &str) -> String {
    let s = raw.trim();
    for prefix in ["Result", "anyhow::Result", "core::result::Result", "std::result::Result"] {
        if let Some(inner) = strip_generic(s, prefix) {
            let parts = split_top_level(inner, ',');
            if let Some(first) = parts.first() {
                return first.trim().to_owned();
            }
        }
    }
    s.to_owned()
}

fn map_rust_type(raw: &str) -> (String, bool, Option<MapKeyKind>, Option<u64>) {
    let compact = compact_ws(raw);
    let s = compact.as_str();
    if let Some(inner) = strip_generic(s, "Option") {
        return map_rust_type(inner);
    }
    if let Some(n) = parse_u8_array_len(s) {
        return ("bytes".to_owned(), false, None, Some(n));
    }
    if let Some((elem, n)) = parse_generic_array(s) {
        let (ft, _, _, _) = map_rust_type(elem);
        return (ft, true, None, Some(n));
    }
    if let Some(inner) = strip_generic(s, "Vec")
        .or_else(|| strip_generic(s, "std::vec::Vec"))
        .or_else(|| strip_generic(s, "alloc::vec::Vec"))
    {
        if inner.trim() == "u8" {
            return ("bytes".to_owned(), false, None, None);
        }
        let (ft, _, _, _) = map_rust_type(inner);
        return (ft, true, None, None);
    }
    for map_name in ["BTreeMap", "HashMap", "std::collections::BTreeMap", "std::collections::HashMap"] {
        if let Some(inner) = strip_generic(s, map_name) {
            let parts = split_top_level(inner, ',');
            if parts.len() == 2 {
                let mk = match parts[0].trim() {
                    "String" | "&str" => MapKeyKind::String,
                    "bool" => MapKeyKind::Bool,
                    _ => MapKeyKind::Int,
                };
                let (vt, _, _, _) = map_rust_type(parts[1]);
                return (vt, false, Some(mk), None);
            }
        }
    }
    let clean = s.trim_start_matches('&');
    let schema_ty = match clean {
        "bool" => "bool",
        "u8" => "u8",
        "u16" => "u16",
        "u32" => "u32",
        "u64" => "u64",
        "i8" => "i8",
        "i16" => "i16",
        "i32" => "i32",
        "i64" => "i64",
        "f32" => "f32",
        "f64" => "f64",
        "String" | "str" | "&str" => "string",
        "[u8]" => "bytes",
        other => other.rsplit("::").next().unwrap_or(other),
    };
    (schema_ty.to_owned(), false, None, None)
}

fn parse_u8_array_len(raw: &str) -> Option<u64> {
    let (elem, len) = parse_generic_array(raw)?;
    (elem == "u8").then_some(len)
}

fn parse_generic_array(raw: &str) -> Option<(&str, u64)> {
    let s = raw.trim();
    let inner = s.strip_prefix('[')?.strip_suffix(']')?;
    let (elem, len_str) = inner.split_once(';')?;
    let len = len_str.trim().parse::<u64>().ok()?;
    Some((elem.trim(), len))
}

fn strip_generic<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let after = s.strip_prefix(name)?;
    let inner = after.trim_start().strip_prefix('<')?.strip_suffix('>')?;
    Some(inner)
}

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn parse_int_literal(s: &str) -> Result<i64> {
    let s = s.trim().replace('_', "");
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return Ok(i64::from_str_radix(hex, 16)?);
    }
    if let Some(hex) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        return Ok(-i64::from_str_radix(hex, 16)?);
    }
    Ok(s.parse()?)
}

fn strip_vis_prefix(rest: &str) -> Option<&str> {
    if !starts_with_kw(rest, "pub") {
        return None;
    }
    let mut after = rest["pub".len()..].trim_start();
    if after.starts_with('(') {
        if let Some(close) = after.find(')') {
            after = after[close + 1..].trim_start();
        }
    }
    Some(after)
}

fn starts_with_kw(s: &str, kw: &str) -> bool {
    s.starts_with(kw)
        && s.as_bytes()
            .get(kw.len())
            .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
}

fn attr_name(attr: &str) -> &str {
    attr.split(['(', '=']).next().unwrap_or("").trim()
}

fn attr_single_arg(attr: &str) -> Option<String> {
    let start = attr.find('(')?;
    let end = attr.rfind(')')?;
    if end <= start {
        return None;
    }
    Some(unquote(attr[start + 1..end].trim()))
}

fn is_repr_c(attr: &str) -> bool {
    attr_name(attr) == "repr" && attr.contains('C')
}

fn skip_ws(s: &str, pos: &mut usize) {
    let b = s.as_bytes();
    while *pos < b.len() && b[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn advance_line<'a>(s: &'a str, pos: &mut usize) -> &'a str {
    let start = *pos;
    if let Some(nl) = s[start..].find('\n') {
        *pos = start + nl + 1;
        &s[start..start + nl]
    } else {
        *pos = s.len();
        &s[start..]
    }
}

fn skip_block_comment(s: &str, pos: &mut usize) {
    *pos += 2;
    let b = s.as_bytes();
    let mut depth = 1usize;
    while *pos + 1 < b.len() && depth > 0 {
        if b[*pos] == b'/' && b[*pos + 1] == b'*' {
            depth += 1;
            *pos += 2;
        } else if b[*pos] == b'*' && b[*pos + 1] == b'/' {
            depth -= 1;
            *pos += 2;
        } else {
            *pos += 1;
        }
    }
}

fn skip_string(s: &str, pos: &mut usize) {
    *pos += 1;
    let b = s.as_bytes();
    while *pos < b.len() {
        if b[*pos] == b'\\' {
            *pos += 2;
        } else if b[*pos] == b'"' {
            *pos += 1;
            break;
        } else {
            *pos += 1;
        }
    }
}

fn read_ident(s: &str, pos: &mut usize) -> String {
    let start = *pos;
    let b = s.as_bytes();
    while *pos < b.len() && (b[*pos].is_ascii_alphanumeric() || b[*pos] == b'_') {
        *pos += 1;
    }
    s[start..*pos].to_owned()
}

fn read_balanced(s: &str, pos: &mut usize, open: char, close: char) -> String {
    let b = s.as_bytes();
    if *pos >= b.len() || b[*pos] != open as u8 {
        return String::new();
    }
    *pos += 1;
    let start = *pos;
    let mut depth = 1usize;
    while *pos < b.len() && depth > 0 {
        if b[*pos] == b'"' {
            skip_string(s, pos);
            continue;
        }
        if s[*pos..].starts_with("//") {
            advance_line(s, pos);
            continue;
        }
        if b[*pos] == open as u8 {
            depth += 1;
        } else if b[*pos] == close as u8 {
            depth -= 1;
            if depth == 0 {
                let out = s[start..*pos].to_owned();
                *pos += 1;
                return out;
            }
        }
        *pos += 1;
    }
    s[start..*pos].to_owned()
}

fn read_until_top_comma(s: &str, pos: &mut usize) -> String {
    let b = s.as_bytes();
    let start = *pos;
    let mut depth = 0usize;
    while *pos < b.len() {
        if b[*pos] == b'"' {
            skip_string(s, pos);
            continue;
        }
        match b[*pos] {
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let out = s[start..*pos].to_owned();
                *pos += 1;
                return out;
            }
            _ => {}
        }
        *pos += 1;
    }
    s[start..*pos].to_owned()
}

fn skip_item_or_stmt(s: &str, pos: &mut usize) {
    let b = s.as_bytes();
    while *pos < b.len() {
        if b[*pos] == b'"' {
            skip_string(s, pos);
            continue;
        }
        if s[*pos..].starts_with("//") {
            advance_line(s, pos);
            continue;
        }
        if s[*pos..].starts_with("/*") {
            skip_block_comment(s, pos);
            continue;
        }
        if b[*pos] == b'{' {
            let _ = read_balanced(s, pos, '{', '}');
            return;
        }
        if b[*pos] == b';' {
            *pos += 1;
            return;
        }
        *pos += 1;
    }
}

fn split_top_level(s: &str, delim: char) -> Vec<&str> {
    let b = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    for (i, &ch) in b.iter().enumerate() {
        match ch {
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => depth = depth.saturating_sub(1),
            c if c == delim as u8 && depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < s.len() {
        parts.push(&s[start..]);
    }
    parts
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').trim_matches('\'').to_owned()
}

fn to_snake(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}
