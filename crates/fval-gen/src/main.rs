use std::path::Path;

use anyhow::{Context, Result, bail};
use fval_schema::api_schema::SchemaDoc;
use fval_gen::{
    ApiMethod,
    apijson::{api_cbor, api_json},
    c_struct::{generate_c_header, generate_c_rust},
    document::{DocIndex, scan as scan_markdown},
    java::java_api,
    json_schema, manifest_cbor,
    markdown::schema_doc_to_markdown,
    merge_tools_json, parse_api_markdown, parse_required_path,
    proto::api_proto,
    rust_api, rust_api_tagged, rust_cbor_api, rust_component, rust_ids,
    rust_parse::schema_doc_from_rust,
    rust_specs,
    schema_bridge::schema_doc_to_api_methods,
    service_gen::{ServiceGenOptions, generate_service_c, generate_service_rust},
    tools_json,
};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut input_auto = None;
    let mut api = None;
    let mut proto_in = None;
    let mut proto_bin_in = None;
    let mut schema_in = None;
    let mut rust_in = None;
    let mut api_json_in = None;
    let mut tools = None;

    let mut out_api = None;
    let mut out_tools = None;
    let mut out_schema = None;
    let mut out_ids = None;
    let mut out_specs = None;
    let mut out_component = None;
    let mut out_rust = None;
    let mut out_rust_cbor = None;
    let mut out_manifest = None;
    let mut more_apis: Vec<String> = Vec::new();
    let mut out_console_catalog = None;
    let mut out_console_native = None;
    let mut out_console_native_rs = None;
    let mut out_api_json = None;
    let mut out_api_cbor = None;
    let mut out_proto = None;
    let mut out_proto_dir = None;
    let mut out_api_cbor_dir = None;
    let mut out_schema_fval_dir = None;
    let mut out_minimal_schema_dir = None;
    let mut out_schema_dir = None;
    let mut out_schema_fval = None;
    let mut out_rfc_cbor = None;
    let mut out_proto_bin = None;
    let mut out_fval_schema = None;
    let mut out_fval_options_proto = None;
    let mut minimal = false;
    let mut out_c_rust = None;
    let mut out_c_header = None;
    let mut c_struct_all = false;
    let mut root_type_name = None;
    let mut out_service_rust = None;
    let mut out_service_c = None;
    let mut no_vtable = false;
    let mut no_async = false;
    let mut selected_methods: Option<Vec<String>> = None;

    let mut schema_version = None;
    let mut schema_service = None;
    let mut rustdoc_json = None;
    let mut pointer_width = 4u32;
    let mut autostart = None;
    let mut selected_method = None;
    let mut out_java = None;
    let mut java_package = None;
    let mut base_tools = None;
    let mut component = None;
    let mut check = false;
    let mut rust_tags = false;
    let mut vtable_conf = None;
    let mut out_vtable_schema = None;
    let mut out_vtable_shims = None;
    let mut out_tables_json = None;
    let mut tables_json = None;
    let mut xip_types = None;
    let mut out_xip_vtable = None;
    let mut out_xip_module = None;
    let mut xip_local_only = false;
    let mut xip_dispatch_only = false;
    let mut xip_methods: Option<String> = None;
    let mut xip_table_methods: Option<String> = None;

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--in" => input_auto = Some(args.next().context("--in requires a path")?),
            "--api" => {
                let path = args.next().context("--api requires a path")?;
                if api.is_none() {
                    api = Some(path);
                } else {
                    more_apis.push(path);
                }
            }
            "--proto" => proto_in = Some(args.next().context("--proto requires a path")?),
            "--proto-bin" => proto_bin_in = Some(args.next().context("--proto-bin requires a path")?),
            "--schema" => schema_in = Some(args.next().context("--schema requires a path")?),
            "--rust" => rust_in = Some(args.next().context("--rust requires a path")?),
            "--api-json" => api_json_in = Some(args.next().context("--api-json requires a path")?),
            "--out-console-native" => out_console_native = Some(args.next().context("--out-console-native requires a path")?),
            "--out-console-native-rs" => out_console_native_rs = Some(args.next().context("--out-console-native-rs requires a path")?),
            "--out-console-catalog" => out_console_catalog = Some(args.next().context("--out-console-catalog requires a path")?),
            "--tools" => tools = Some(args.next().context("--tools requires a path")?),
            "--out-api" => out_api = Some(args.next().context("--out-api requires a path")?),
            "--out-tools" => out_tools = Some(args.next().context("--out-tools requires a path")?),
            "--out-schema" => out_schema = Some(args.next().context("--out-schema requires a path")?),
            "--out-ids" => out_ids = Some(args.next().context("--out-ids requires a path")?),
            "--out-specs" => out_specs = Some(args.next().context("--out-specs requires a path")?),
            "--out-component" => out_component = Some(args.next().context("--out-component requires a path")?),
            "--out-rust" => out_rust = Some(args.next().context("--out-rust requires a path")?),
            "--out-rust-cbor" => out_rust_cbor = Some(args.next().context("--out-rust-cbor requires a path")?),
            "--out-manifest" => out_manifest = Some(args.next().context("--out-manifest requires a path")?),
            "--out-api-json" => out_api_json = Some(args.next().context("--out-api-json requires a path")?),
            "--out-api-cbor" => out_api_cbor = Some(args.next().context("--out-api-cbor requires a path")?),
            "--out-proto" => out_proto = Some(args.next().context("--out-proto requires a path")?),
            "--out-proto-dir" => out_proto_dir = Some(args.next().context("--out-proto-dir requires a directory path")?),
            "--out-api-cbor-dir" => out_api_cbor_dir = Some(args.next().context("--out-api-cbor-dir requires a directory path")?),
            "--out-schema-fval-dir" => out_schema_fval_dir = Some(args.next().context("--out-schema-fval-dir requires a directory path")?),
            "--out-minimal-schema-dir" => out_minimal_schema_dir = Some(args.next().context("--out-minimal-schema-dir requires a directory path")?),
            "--out-schema-dir" => out_schema_dir = Some(args.next().context("--out-schema-dir requires a directory path")?),
            "--out-schema-fval" | "--out-full-schema" => out_schema_fval = Some(args.next().context("--out-schema-fval requires a path")?),
            "--out-rfc-cbor" => out_rfc_cbor = Some(args.next().context("--out-rfc-cbor requires a path")?),
            "--out-proto-bin" => out_proto_bin = Some(args.next().context("--out-proto-bin requires a path")?),
            "--out-fval-schema" | "--out-minimal-schema" => out_fval_schema = Some(args.next().context("--out-minimal-schema requires a path")?),
            "--out-fval-options-proto" => out_fval_options_proto = Some(args.next().context("--out-fval-options-proto requires a path")?),
            "--minimal" => minimal = true,
            "--out-c-rust" => out_c_rust = Some(args.next().context("--out-c-rust requires a path")?),
            "--out-c-header" => out_c_header = Some(args.next().context("--out-c-header requires a path")?),
            "--c-struct-all" => c_struct_all = true,
            "--root-type" => root_type_name = Some(args.next().context("--root-type requires a name")?),
            "--out-service-rust" | "--out-vtable-rust" => {
                out_service_rust = Some(args.next().context("--out-service-rust requires a path")?)
            }
            "--out-service-c" | "--out-vtable-c" => {
                out_service_c = Some(args.next().context("--out-service-c requires a path")?)
            }
            "--no-vtable" => no_vtable = true,
            "--no-async" => no_async = true,
            "--methods" => {
                let raw = args.next().context("--methods requires a comma-separated list")?;
                selected_methods = Some(
                    raw.split(',')
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect(),
                );
            }
            "--version" => schema_version = Some(args.next().context("--version requires a version string")?),
            "--service" => schema_service = Some(args.next().context("--service requires a service name")?),
            "--rustdoc" => rustdoc_json = Some(args.next().context("--rustdoc requires the path of a rustdoc JSON file")?),
            "--pointer-width" => pointer_width = args.next().context("--pointer-width requires bytes")?.parse().context("--pointer-width")?,
            "--autostart" => autostart = Some(args.next().context("--autostart requires a start request (may be empty)")?),
            "--method" => selected_method = Some(args.next().context("--method requires a name")?),
            "--out-java" => out_java = Some(args.next().context("--out-java requires a path")?),
            "--java-package" => java_package = Some(args.next().context("--java-package requires a name")?),
            "--base-tools" => base_tools = Some(args.next().context("--base-tools requires a path")?),
            "--component" => component = Some(args.next().context("--component requires a name")?),
            "--vtable-conf" => vtable_conf = Some(args.next().context("--vtable-conf requires a path")?),
            "--out-vtable-schema" => out_vtable_schema = Some(args.next().context("--out-vtable-schema requires a path")?),
            "--out-vtable-shims" => out_vtable_shims = Some(args.next().context("--out-vtable-shims requires a path")?),
            "--out-tables-json" => out_tables_json = Some(args.next().context("--out-tables-json requires a path")?),
            "--tables-json" => tables_json = Some(args.next().context("--tables-json requires a path")?),
            "--xip-types" => xip_types = Some(args.next().context("--xip-types requires a path")?),
            "--out-xip-vtable" => out_xip_vtable = Some(args.next().context("--out-xip-vtable requires a path")?),
            "--out-xip-module" => out_xip_module = Some(args.next().context("--out-xip-module requires a path")?),
            "--xip-local-only" => xip_local_only = true,
            "--xip-dispatch-only" => xip_dispatch_only = true,
            "--xip-methods" => xip_methods = Some(args.next().context("--xip-methods requires a list")?),
            "--xip-table-methods" => xip_table_methods = Some(args.next().context("--xip-table-methods requires a list")?),
            "--check" => check = true,
            "--rust-tags" => rust_tags = true,
            "--help" | "-h" => {
                println!(
                    "fval-gen [--in INPUT | --proto FILE.proto | --proto-bin FILE.pb | --schema schema.fval | --rust mod.rs | --api-json api.json | --api API.md | --tools tools.json] [OUTPUTS...] [--check]\n\
                     Hub outputs: --out-schema-fval FILE.fval [--minimal] --out-minimal-schema FILE.fval [--root-type NAME] --out-proto FILE.proto --out-proto-bin FILE.pb --out-rfc-cbor FILE.cbor --out-fval-options-proto fval.proto --out-c-rust FILE.rs --out-c-header FILE.h [--c-struct-all] --out-service-rust FILE.rs --out-service-c FILE.h [--no-vtable] [--no-async] [--methods a,b] --out-api API.md --out-schema-fval-dir DIR --out-minimal-schema-dir DIR\n\
                     Legacy/build outputs: --out-tools tools.json --out-schema schema.json --out-ids ids.rs --out-specs specs.rs --out-component comp.rs --out-rust api.rs [--rust-tags] --out-rust-cbor codec.rs --out-manifest API.manifest [--autostart REQ] --out-api-json api.json --out-api-cbor api.cbor --out-proto-dir DIR --out-api-cbor-dir DIR --out-schema-dir DIR [--java-package p] --out-java MeshApi.java\n\
                     Special modes: --vtable-conf ... --tables-json ... --xip-types ... --out-xip-vtable ... --out-xip-module ..."
                );
                return Ok(());
            }
            _ => bail!("unknown argument {argument}"),
        }
    }

    if let Some(path) = &out_fval_options_proto {
        write_or_check(path, fval_gen::FVAL_OPTIONS_PROTO, check)?;
        if input_auto.is_none()
            && api.is_none()
            && proto_in.is_none()
            && proto_bin_in.is_none()
            && schema_in.is_none()
            && rust_in.is_none()
            && api_json_in.is_none()
            && tools.is_none()
            && vtable_conf.is_none()
            && tables_json.is_none()
        {
            return Ok(());
        }
    }

    if let Some(conf) = vtable_conf {
        let catalog = fval_gen::rustdoc::RustCatalog::from_rustdoc(
            &serde_json::from_str(&std::fs::read_to_string(
                rustdoc_json.context("--vtable-conf requires --rustdoc")?,
            )?)?,
            pointer_width,
        )?;
        let config = fval_gen::vtable::Config::parse(&std::fs::read_to_string(conf)?)?;
        let tables = fval_gen::vtable::tables_json(&config, &catalog)?;
        let path = out_tables_json.context("--vtable-conf requires --out-tables-json")?;
        write_or_check(
            &path,
            &format!("{}\n", serde_json::to_string_pretty(&tables)?),
            check,
        )?;
        return Ok(());
    }
    if let Some(file) = tables_json {
        let tables: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file)?)?;
        let (schema, shims) = fval_gen::vtable::generate(&tables, "fval-gen")?;
        if let Some(path) = out_vtable_schema {
            write_or_check(&path, &schema, check)?;
        }
        if let Some(path) = out_vtable_shims {
            write_or_check(&path, &shims, check)?;
        }
        return Ok(());
    }

    // Legacy direct tools -> API.md migration mode (when only tools -> out-api is requested).
    let only_tools_to_api = tools.is_some()
        && out_api.is_some()
        && out_schema_fval.is_none()
        && out_proto.is_none()
        && out_proto_bin.is_none()
        && out_rfc_cbor.is_none()
        && out_fval_schema.is_none()
        && out_c_rust.is_none()
        && out_c_header.is_none()
        && out_service_rust.is_none()
        && out_service_c.is_none()
        && out_api_json.is_none()
        && out_api_cbor.is_none()
        && out_tools.is_none()
        && out_rust.is_none();
    if only_tools_to_api {
        let generated = fval_gen::api_markdown_from_tools_json_for_component(
            &serde_json::from_str(&std::fs::read_to_string(tools.as_ref().unwrap())?)?,
            component.as_deref(),
        )?;
        write_or_check(
            &parse_required_path(out_api, "--out-api")?,
            &generated,
            check,
        )?;
        return Ok(());
    }

    // Determine primary input mode.
    if let Some(auto_path) = input_auto {
        let lower = auto_path.to_ascii_lowercase();
        if lower.ends_with(".proto") {
            proto_in = Some(auto_path);
        } else if lower.ends_with(".pb") || lower.ends_with(".desc") || lower.ends_with(".pb.bin") {
            proto_bin_in = Some(auto_path);
        } else if lower.ends_with(".fval") || lower.ends_with(".cbor") {
            schema_in = Some(auto_path);
        } else if lower.ends_with(".rs") {
            rust_in = Some(auto_path);
        } else if lower.ends_with(".md") {
            api = Some(auto_path);
        } else if lower.ends_with(".json") {
            let val: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&auto_path)?)?;
            if val.get("format").is_some() && val.get("methods").is_some() {
                api_json_in = Some(auto_path);
            } else {
                tools = Some(auto_path);
            }
        } else {
            bail!("cannot detect input format from extension of {auto_path}; use --proto / --proto-bin / --schema / --rust / --api-json / --api / --tools");
        }
    }

    let catalog = match &rustdoc_json {
        Some(file) => Some(fval_gen::rustdoc::RustCatalog::from_rustdoc(
            &serde_json::from_str(&std::fs::read_to_string(file)?)?,
            pointer_width,
        )?),
        None => None,
    };

    let markdown_input = if proto_in.is_none()
        && proto_bin_in.is_none()
        && schema_in.is_none()
        && rust_in.is_none()
        && api_json_in.is_none()
        && tools.is_none()
    {
        Some(parse_required_path(api.clone(), "--api")?)
    } else {
        api.clone()
    };

    if let Some(api_path) = &markdown_input {
        let markdown = std::fs::read_to_string(api_path)?;
        let mut methods = parse_api_markdown(&markdown)?;
        if let Some(selected) = &selected_method {
            methods.retain(|m| m.id == *selected);
            if methods.is_empty() {
                bail!("API method not found: {selected}");
            }
        }
        let docs = scan_markdown(&markdown)?;

        if out_xip_vtable.is_some() || out_xip_module.is_some() {
            let types_path = xip_types
                .as_deref()
                .context("--out-xip-vtable / --out-xip-module requires --xip-types")?;
            let sel = xip_table_methods.or(xip_methods).map(|list| {
                list.split(',')
                    .map(|item| item.trim().to_owned())
                    .filter(|item| !item.is_empty())
                    .collect::<Vec<_>>()
            });
            let generated = fval_gen::xip_vtable::generate_xip_vtable(
                Path::new(api_path),
                Path::new(types_path),
                &fval_gen::xip_vtable::XipVtableOptions {
                    dispatch_only: xip_dispatch_only,
                    local_only: xip_local_only,
                    selected_methods: sel,
                },
            )?;
            if let Some(path) = &out_xip_vtable {
                let abi = generated
                    .abi_rs
                    .as_deref()
                    .context("--out-xip-vtable cannot be used with --xip-dispatch-only")?;
                write_or_check(path, abi, check)?;
            }
            if let Some(path) = &out_xip_module {
                write_or_check(path, &generated.module_rs, check)?;
            }
        }

        if let Some(path) = &out_console_catalog {
            let mut sources = vec![api_path.clone()];
            sources.extend(more_apis.iter().cloned());
            let mut parsed = vec![methods.clone()];
            for extra in &more_apis {
                parsed.push(parse_api_markdown(&std::fs::read_to_string(extra)?)?);
            }
            let names: Vec<String> = sources
                .iter()
                .map(|s| s.rsplit('/').next().unwrap_or(s).to_owned())
                .collect();
            write_or_check(path, &fval_gen::console::console_catalog(&names, &parsed), check)?;
        }

        if out_console_native.is_some() || out_console_native_rs.is_some() {
            let rust_cat = catalog
                .as_ref()
                .context("--out-console-native / --out-console-native-rs requires --rustdoc")?;
            let mut sources = vec![api_path.clone()];
            sources.extend(more_apis.iter().cloned());
            let mut documents = Vec::new();
            for source in &sources {
                let md = std::fs::read_to_string(source)?;
                documents.push(api_json(
                    &parse_api_markdown(&md)?,
                    &scan_markdown(&md)?,
                    Some(rust_cat),
                )?);
            }
            let names: Vec<String> = sources
                .iter()
                .map(|s| s.rsplit('/').next().unwrap_or(s).to_owned())
                .collect();
            if let Some(path) = &out_console_native {
                write_or_check(
                    path,
                    &fval_gen::console::console_native(&documents, &names, u64::from(pointer_width))?,
                    check,
                )?;
            }
            if let Some(path) = &out_console_native_rs {
                write_or_check(
                    path,
                    &fval_gen::console::console_native_rs(
                        &documents,
                        &names,
                        u64::from(pointer_width),
                    )?,
                    check,
                )?;
            }
        }

        let need_api_doc = out_api_json.is_some()
            || out_api_cbor.is_some()
            || out_proto.is_some()
            || out_schema_fval.is_some()
            || out_rfc_cbor.is_some()
            || out_proto_bin.is_some()
            || out_fval_schema.is_some()
            || out_c_rust.is_some()
            || out_c_header.is_some()
            || out_service_rust.is_some()
            || out_service_c.is_some()
            || out_schema_dir.is_some();

        let api_val = if need_api_doc {
            Some(api_json(&methods, &docs, catalog.as_ref())?)
        } else {
            None
        };
        let hub_doc = if let Some(val) = &api_val {
            Some(SchemaDoc::from_json_value(val)?)
        } else {
            None
        };

        emit_method_outputs(
            &methods,
            api_val.as_ref(),
            hub_doc.as_ref(),
            Some(&markdown),
            &docs,
            catalog.as_ref(),
            OutOpts {
                out_api: out_api.as_deref(),
                out_tools: out_tools.as_deref(),
                base_tools: base_tools.as_deref(),
                out_schema: out_schema.as_deref(),
                out_ids: out_ids.as_deref(),
                out_specs: out_specs.as_deref(),
                out_component: out_component.as_deref(),
                out_rust: out_rust.as_deref(),
                rust_tags,
                out_rust_cbor: out_rust_cbor.as_deref(),
                out_manifest: out_manifest.as_deref(),
                autostart: autostart.as_deref(),
                out_java: out_java.as_deref(),
                java_package: java_package.as_deref(),
                out_api_json: out_api_json.as_deref(),
                out_api_cbor: out_api_cbor.as_deref(),
                out_proto: out_proto.as_deref(),
                out_proto_dir: out_proto_dir.as_deref(),
                out_api_cbor_dir: out_api_cbor_dir.as_deref(),
                out_schema_fval_dir: out_schema_fval_dir.as_deref(),
                out_minimal_schema_dir: out_minimal_schema_dir.as_deref(),
                out_schema_dir: out_schema_dir.as_deref(),
                schema_service: schema_service.as_deref(),
                schema_version: schema_version.as_deref(),
                component: component.as_deref(),
                out_schema_fval: out_schema_fval.as_deref(),
                out_rfc_cbor: out_rfc_cbor.as_deref(),
                out_proto_bin: out_proto_bin.as_deref(),
                out_fval_schema: out_fval_schema.as_deref(),
                minimal,
                out_c_rust: out_c_rust.as_deref(),
                out_c_header: out_c_header.as_deref(),
                c_struct_all,
                root_type_name: root_type_name.as_deref(),
                out_service_rust: out_service_rust.as_deref(),
                out_service_c: out_service_c.as_deref(),
                no_vtable,
                no_async,
                selected_methods: selected_methods.as_deref(),
                check,
            },
        )?;
        return Ok(());
    }

    // Hub mode: non-Markdown input -> canonical SchemaDoc -> bridged ApiMethods + all outputs.
    let mut doc = if let Some(path) = proto_in {
        let src = std::fs::read_to_string(&path)?;
        fval_gen::proto_import::schema_doc_from_proto(&path, &src, component.as_deref())?
    } else if let Some(path) = proto_bin_in {
        let bytes = std::fs::read(&path)?;
        fval_gen::proto_import::schema_doc_from_descriptor_set(&bytes, component.as_deref())?
    } else if let Some(path) = schema_in {
        let bytes = std::fs::read(&path)?;
        if let Ok(d) = SchemaDoc::decode_fval(&bytes) {
            d
        } else if let Ok(d) = fval_gen::decode_schema_rfc_cbor(&bytes) {
            d
        } else {
            let v: serde_json::Value = serde_json::from_slice(&bytes)
                .with_context(|| format!("decode schema {path} as FVal, RFC CBOR, or JSON"))?;
            SchemaDoc::from_json_value(&v)?
        }
    } else if let Some(path) = rust_in {
        let src = std::fs::read_to_string(&path)?;
        schema_doc_from_rust(&src, component.as_deref())?
    } else if let Some(path) = api_json_in {
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        SchemaDoc::from_json_value(&v)?
    } else if let Some(path) = tools {
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        let arr = v
            .as_array()
            .cloned()
            .or_else(|| v.get("tools").and_then(|t| t.as_array()).cloned())
            .context("expected tools JSON array or {\"tools\": [...]}")?;
        let comp = component.as_deref().unwrap_or("api");
        SchemaDoc::from_tools_json(comp, &arr)
    } else {
        bail!("no input schema specified")
    };

    if let Some(selected) = &selected_method {
        doc.methods.retain(|m| m.name == *selected);
        if doc.methods.is_empty() {
            bail!("API method not found: {selected}");
        }
    }

    let (methods, docs) = schema_doc_to_api_methods(&doc)?;
    let api_val = if out_api_json.is_some() || out_api_cbor.is_some() {
        Some(doc.to_json_value())
    } else {
        None
    };
    let md_rendered = schema_doc_to_markdown(&doc);

    emit_method_outputs(
        &methods,
        api_val.as_ref(),
        Some(&doc),
        Some(&md_rendered),
        &docs,
        catalog.as_ref(),
        OutOpts {
            out_api: out_api.as_deref(),
            out_tools: out_tools.as_deref(),
            base_tools: base_tools.as_deref(),
            out_schema: out_schema.as_deref(),
            out_ids: out_ids.as_deref(),
            out_specs: out_specs.as_deref(),
            out_component: out_component.as_deref(),
            out_rust: out_rust.as_deref(),
            rust_tags,
            out_rust_cbor: out_rust_cbor.as_deref(),
            out_manifest: out_manifest.as_deref(),
            autostart: autostart.as_deref(),
            out_java: out_java.as_deref(),
            java_package: java_package.as_deref(),
            out_api_json: out_api_json.as_deref(),
            out_api_cbor: out_api_cbor.as_deref(),
            out_proto: out_proto.as_deref(),
            out_proto_dir: out_proto_dir.as_deref(),
            out_api_cbor_dir: out_api_cbor_dir.as_deref(),
            out_schema_fval_dir: out_schema_fval_dir.as_deref(),
            out_minimal_schema_dir: out_minimal_schema_dir.as_deref(),
            out_schema_dir: out_schema_dir.as_deref(),
            schema_service: schema_service.as_deref(),
            schema_version: schema_version.as_deref(),
            component: component.as_deref(),
            out_schema_fval: out_schema_fval.as_deref(),
            out_rfc_cbor: out_rfc_cbor.as_deref(),
            out_proto_bin: out_proto_bin.as_deref(),
            out_fval_schema: out_fval_schema.as_deref(),
            minimal,
            out_c_rust: out_c_rust.as_deref(),
            out_c_header: out_c_header.as_deref(),
            c_struct_all,
            root_type_name: root_type_name.as_deref(),
            out_service_rust: out_service_rust.as_deref(),
            out_service_c: out_service_c.as_deref(),
            no_vtable,
            no_async,
            selected_methods: selected_methods.as_deref(),
            check,
        },
    )
}

struct OutOpts<'a> {
    out_api: Option<&'a str>,
    out_tools: Option<&'a str>,
    base_tools: Option<&'a str>,
    out_schema: Option<&'a str>,
    out_ids: Option<&'a str>,
    out_specs: Option<&'a str>,
    out_component: Option<&'a str>,
    out_rust: Option<&'a str>,
    rust_tags: bool,
    out_rust_cbor: Option<&'a str>,
    out_manifest: Option<&'a str>,
    autostart: Option<&'a str>,
    out_java: Option<&'a str>,
    java_package: Option<&'a str>,
    out_api_json: Option<&'a str>,
    out_api_cbor: Option<&'a str>,
    out_proto: Option<&'a str>,
    out_proto_dir: Option<&'a str>,
    out_api_cbor_dir: Option<&'a str>,
    out_schema_fval_dir: Option<&'a str>,
    out_minimal_schema_dir: Option<&'a str>,
    out_schema_dir: Option<&'a str>,
    schema_service: Option<&'a str>,
    schema_version: Option<&'a str>,
    component: Option<&'a str>,
    out_schema_fval: Option<&'a str>,
    out_rfc_cbor: Option<&'a str>,
    out_proto_bin: Option<&'a str>,
    out_fval_schema: Option<&'a str>,
    minimal: bool,
    out_c_rust: Option<&'a str>,
    out_c_header: Option<&'a str>,
    c_struct_all: bool,
    root_type_name: Option<&'a str>,
    out_service_rust: Option<&'a str>,
    out_service_c: Option<&'a str>,
    no_vtable: bool,
    no_async: bool,
    selected_methods: Option<&'a [String]>,
    check: bool,
}

fn emit_method_outputs(
    methods: &[ApiMethod],
    api_val: Option<&serde_json::Value>,
    hub_doc: Option<&SchemaDoc>,
    markdown: Option<&str>,
    docs: &DocIndex,
    catalog: Option<&fval_gen::rustdoc::RustCatalog>,
    o: OutOpts<'_>,
) -> Result<()> {
    if let Some(path) = o.out_api {
        let md = if let Some(d) = hub_doc {
            schema_doc_to_markdown(d)
        } else {
            markdown.unwrap_or_default().to_owned()
        };
        write_or_check(path, &md, o.check)?;
    }
    if let Some(path) = o.out_tools {
        let generated = if let Some(base_tools) = o.base_tools {
            merge_tools_json(
                &serde_json::from_str(&std::fs::read_to_string(base_tools)?)?,
                methods,
            )?
        } else {
            tools_json(methods)
        };
        write_or_check(
            path,
            &format!("{}\n", serde_json::to_string_pretty(&generated)?),
            o.check,
        )?;
    }
    if let Some(path) = o.out_schema {
        write_or_check(
            path,
            &format!("{}\n", serde_json::to_string_pretty(&json_schema(methods))?),
            o.check,
        )?;
    }
    if let Some(path) = o.out_ids {
        write_or_check(path, &rust_ids(methods), o.check)?;
    }
    if let Some(path) = o.out_specs {
        write_or_check(path, &rust_specs(methods), o.check)?;
    }
    if let Some(path) = o.out_component {
        write_or_check(path, &rust_component(methods), o.check)?;
    }
    if let Some(path) = o.out_rust {
        let generated = if o.rust_tags {
            rust_api_tagged(methods)
        } else {
            rust_api(methods)
        };
        write_or_check(path, &generated, o.check)?;
    }
    if let Some(path) = o.out_rust_cbor {
        write_or_check(path, &rust_cbor_api(methods), o.check)?;
    }
    if let Some(path) = o.out_manifest {
        let bytes = manifest_cbor(methods, o.autostart)?;
        write_or_check_bytes(path, &bytes, o.check)?;
    }
    if let Some(path) = o.out_api_json {
        let val = api_val
            .cloned()
            .or_else(|| hub_doc.map(SchemaDoc::to_json_value))
            .context("missing API JSON value")?;
        write_or_check(
            path,
            &format!("{}\n", serde_json::to_string_pretty(&val)?),
            o.check,
        )?;
    }
    if let Some(path) = o.out_api_cbor {
        if let Some(val) = api_val {
            write_or_check_bytes(path, &api_cbor(val), o.check)?;
        } else if let Some(d) = hub_doc {
            write_or_check_bytes(path, &d.encode_fval()?, o.check)?;
        }
    }
    if let Some(path) = o.out_proto {
        if let Some(val) = api_val {
            write_or_check(path, &api_proto(val), o.check)?;
        } else if let Some(d) = hub_doc {
            write_or_check(path, &fval_gen::proto_export::schema_doc_to_proto(d), o.check)?;
        }
    }
    if let Some(path) = o.out_schema_fval
        && let Some(d) = hub_doc
    {
        let doc = if o.minimal {
            std::borrow::Cow::Owned(d.strip_docs())
        } else {
            std::borrow::Cow::Borrowed(d)
        };
        write_or_check_bytes(path, &doc.encode_fval()?, o.check)?;
    }
    if let Some(path) = o.out_rfc_cbor
        && let Some(d) = hub_doc
    {
        write_or_check_bytes(path, &fval_gen::encode_schema_rfc_cbor(d)?, o.check)?;
    }
    if let Some(path) = o.out_proto_bin
        && let Some(d) = hub_doc
    {
        let mut exported = d.clone();
        if exported.package.as_deref().is_none_or(|p| p.is_empty())
            && let Some(first_comp) = exported.components.first()
            && !first_comp.name.is_empty()
        {
            exported.package = Some(format!("mesh.{}", first_comp.name));
        }
        let stem = Path::new(path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("schema.proto");
        write_or_check_bytes(
            path,
            &fval_gen::proto_binary::schema_doc_to_descriptor_set(&exported, stem)?,
            o.check,
        )?;
    }
    if let Some(path) = o.out_fval_schema
        && let Some(d) = hub_doc
    {
        let fv_schema = d.to_minimal_fval_schema(o.root_type_name)?;
        let flat = fv_schema
            .encode_flat()
            .map_err(|e| anyhow::anyhow!("encode minimal fval::schema: {e:?}"))?;
        write_or_check_bytes(path, &flat, o.check)?;
    }
    if let Some(path) = o.out_c_rust
        && let Some(d) = hub_doc
    {
        write_or_check(path, &generate_c_rust(d, o.c_struct_all)?, o.check)?;
    }
    if let Some(path) = o.out_c_header
        && let Some(d) = hub_doc
    {
        let stem = Path::new(path)
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| format!("{s}_H"));
        write_or_check(
            path,
            &generate_c_header(d, o.c_struct_all, stem.as_deref())?,
            o.check,
        )?;
    }
    if (o.out_service_rust.is_some() || o.out_service_c.is_some())
        && let Some(d) = hub_doc
    {
        let mut svc_opts = ServiceGenOptions {
            include_vtable: !o.no_vtable,
            include_async: !o.no_async,
            selected_methods: o.selected_methods.map(|s| s.to_vec()),
            guard_name: None,
        };
        if let Some(path) = o.out_service_rust {
            write_or_check(path, &generate_service_rust(d, &svc_opts)?, o.check)?;
        }
        if let Some(path) = o.out_service_c {
            svc_opts.guard_name = Path::new(path)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| format!("{s}_H"));
            write_or_check(path, &generate_service_c(d, &svc_opts)?, o.check)?;
        }
    }
    for (dir_opt, file_name) in [
        (o.out_api_cbor_dir, "api.cbor"),
        (o.out_schema_fval_dir, "schema.fval"),
    ] {
        let Some(dir) = dir_opt else {
            continue;
        };
        let mut by_component: std::collections::BTreeMap<String, Vec<_>> =
            std::collections::BTreeMap::new();
        for method in methods {
            by_component
                .entry(method.component.clone())
                .or_default()
                .push(method.clone());
        }
        for (comp, comp_methods) in by_component {
            let out_path = Path::new(dir).join(&comp).join(file_name);
            let bytes = if api_val.is_none()
                && let Some(d) = hub_doc
            {
                let mut sub = d.clone();
                sub.components.retain(|c| c.name == comp);
                sub.methods.retain(|m| m.component == comp);
                let sub = if o.minimal { sub.strip_docs() } else { sub };
                sub.encode_fval()?
            } else {
                let generated = api_json(&comp_methods, docs, catalog)?;
                api_cbor(&generated)
            };
            write_or_check_bytes(&out_path.to_string_lossy(), &bytes, o.check)?;
        }
    }
    if let Some(dir) = o.out_minimal_schema_dir
        && let Some(d) = hub_doc
    {
        let mut by_component: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for method in methods {
            by_component.insert(method.component.clone());
        }
        for c in &d.components {
            if !c.name.is_empty() {
                by_component.insert(c.name.clone());
            }
        }
        if by_component.is_empty() {
            let flat = d
                .to_minimal_fval_schema(o.root_type_name)?
                .encode_flat()
                .map_err(|e| anyhow::anyhow!("encode minimal fval::schema: {e:?}"))?;
            let out_path = Path::new(dir).join("schema.min.fval");
            write_or_check_bytes(&out_path.to_string_lossy(), &flat, o.check)?;
        } else {
            for comp in by_component {
                let mut sub = d.clone();
                sub.components.retain(|c| c.name == comp);
                sub.methods.retain(|m| m.component == comp);
                let flat = sub
                    .to_minimal_fval_schema(o.root_type_name)?
                    .encode_flat()
                    .map_err(|e| anyhow::anyhow!("encode minimal fval::schema: {e:?}"))?;
                let out_path = Path::new(dir).join(&comp).join("schema.min.fval");
                write_or_check_bytes(&out_path.to_string_lossy(), &flat, o.check)?;
            }
        }
    }
    if let Some(dir) = o.out_proto_dir {
        let mut by_component: std::collections::BTreeMap<String, Vec<_>> =
            std::collections::BTreeMap::new();
        for method in methods {
            by_component
                .entry(method.component.clone())
                .or_default()
                .push(method.clone());
        }
        for (comp, comp_methods) in by_component {
            let out_path = Path::new(&dir).join(format!("{comp}.proto"));
            let proto_text = if api_val.is_none()
                && let Some(d) = hub_doc
            {
                let mut sub = d.clone();
                sub.components.retain(|c| c.name == comp);
                sub.methods.retain(|m| m.component == comp);
                fval_gen::proto_export::schema_doc_to_proto(&sub)
            } else {
                let generated = api_json(&comp_methods, docs, catalog)?;
                api_proto(&generated)
            };
            write_or_check(&out_path.to_string_lossy(), &proto_text, o.check)?;
        }
    }
    if let Some(cache_dir) = o.out_schema_dir {
        let service = o
            .schema_service
            .map(str::to_owned)
            .or_else(|| o.component.map(str::to_owned))
            .or_else(|| methods.first().map(|m| m.component.clone()))
            .context("--out-schema-dir requires --service, --component, or at least one API method")?;
        let version = o.schema_version.unwrap_or("1");
        let dest = Path::new(&cache_dir).join(&service).join(version);
        let generated_tools = tools_json(methods);
        write_or_check(
            &dest.join("tools.json").to_string_lossy(),
            &format!("{}\n", serde_json::to_string_pretty(&generated_tools)?),
            o.check,
        )?;
        write_or_check(
            &dest.join("schema.json").to_string_lossy(),
            &format!("{}\n", serde_json::to_string_pretty(&json_schema(methods))?),
            o.check,
        )?;
        if let Some(md) = markdown {
            write_or_check(&dest.join("API.md").to_string_lossy(), md, o.check)?;
        }
        if let Some(val) = api_val {
            write_or_check_bytes(&dest.join("api.cbor").to_string_lossy(), &api_cbor(val), o.check)?;
        } else if let Some(d) = hub_doc {
            write_or_check_bytes(&dest.join("api.cbor").to_string_lossy(), &d.encode_fval()?, o.check)?;
        }
    }
    if let Some(path) = o.out_java {
        let class_name = java_class_name(path)?;
        write_or_check(path, &java_api(methods, o.java_package, &class_name), o.check)?;
    }
    Ok(())
}

fn java_class_name(path: &str) -> Result<String> {
    let stem = Path::new(path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .context("--out-java requires a file name")?;
    let class: String = stem
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut characters = part.chars();
            match characters.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), characters.as_str()),
                None => String::new(),
            }
        })
        .collect();
    if class.is_empty() {
        bail!("--out-java file stem {stem:?} has no usable class name");
    }
    Ok(class)
}

fn write_or_check(path: &str, contents: &str, check: bool) -> Result<()> {
    write_or_check_bytes(path, contents.as_bytes(), check)
}

fn write_or_check_bytes(path: &str, bytes: &[u8], check: bool) -> Result<()> {
    if check {
        let current =
            std::fs::read(path).with_context(|| format!("read generated artifact {path}"))?;
        if current != bytes {
            bail!("generated artifact is stale: {path}");
        }
        return Ok(());
    }
    if let Some(parent) = Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes).with_context(|| format!("write generated artifact {path}"))
}
