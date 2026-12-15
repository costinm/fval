use std::process::Command;

use fval::wire::{Decoder, Encoder};
use fval_schema::api_schema::SchemaDoc;
use fval_gen::c_struct::{generate_c_header, generate_c_rust};
use fval_gen::document::scan as scan_markdown;
use fval_gen::markdown::schema_doc_to_markdown;
use fval_gen::parse_api_markdown;
use fval_gen::rust_parse::schema_doc_from_rust;
use fval_gen::schema_bridge::schema_doc_to_api_methods;

const SAMPLE_RUST_API: &str = r#"
//! Demo BLE peripheral configuration API.
//!
//! @package(esp.ble.demo)
//! @version(2)
//! @c_prefix(xip_ble_)

/// Radio operating mode.
#[repr(i32)]
pub enum AdvMode {
    /// Disabled.
    Off = 0,
    /// Connectable advertising.
    Connectable = 1,
    /// Temporary error state.
    Error = -5,
}

/// Inner nested POD metadata.
#[repr(C)]
pub struct InnerMeta {
    /// @tag(1) @required
    pub channel: u8,
    /// @tag(2)
    pub tx_power: i8,
}

/// Advertising configuration payload.
#[repr(C)]
pub struct AdvConfig {
    pub size: u32,
    /// Static 6-byte MAC address.
    /// @tag(1) @required
    pub addr: [u8; 6],
    /// Local device name.
    /// @tag(2) @type(string)
    pub name_len: u8,
    pub name: [u8; 32],
    /// Advertising active flag.
    /// @tag(3)
    pub enabled: bool,
    /// Current advertising mode.
    /// @tag(4)
    pub mode: AdvMode,
    /// Nested metadata.
    /// @tag(5)
    pub meta: InnerMeta,
}

/// BLE service component.
/// @component(ble, 12)
pub trait BleApi {
    /// Apply advertising config
    ///
    /// Replaces active advertising parameters immediately.
    /// @method(1)
    /// @access(authenticated)
    /// @tier(core)
    /// @timeout(5s)
    /// @error(busy: radio busy)
    fn configure(&self, req: AdvConfig) -> Result<(), String>;

    /// Query current mode
    /// @method(2)
    /// @tier(core)
    fn get_config(&self) -> Result<AdvConfig, String>;
}
"#;

#[test]
fn rust_to_schema_fval_proto_pb_rfc_cbor_markdown_round_trip() {
    let doc = schema_doc_from_rust(SAMPLE_RUST_API, None).unwrap();
    assert_eq!(doc.package.as_deref(), Some("esp.ble.demo"));
    assert_eq!(doc.version.as_deref(), Some("2"));
    assert_eq!(doc.options["c"]["prefix"], "xip_ble_");
    assert_eq!(doc.components[0].name, "ble");
    assert_eq!(doc.components[0].index, Some(12));
    assert_eq!(doc.methods.len(), 2);
    assert_eq!(doc.methods[0].index, Some(1));
    assert_eq!(doc.methods[0].options["access"], "authenticated");
    assert_eq!(doc.methods[0].options["tier"], "core");
    assert_eq!(doc.methods[0].options["timeout"], "5s");
    assert_eq!(doc.methods[0].errors[0].name, "busy");

    let cfg = doc.types.iter().find(|t| t.name == "AdvConfig").unwrap();
    assert_eq!(cfg.options["c"]["struct"], true);
    assert_eq!(cfg.options["c"]["c"], "xip_ble_adv_config");
    assert_eq!(cfg.options["c"]["size_field"], true);
    assert_eq!(cfg.fields[0].name, "addr");
    assert_eq!(cfg.fields[0].options["c"]["fixed_len"], 6);
    assert!(cfg.fields[0].required);
    assert_eq!(cfg.fields[1].name, "name");
    assert_eq!(cfg.fields[1].field_type, "string");
    assert_eq!(cfg.fields[1].options["c"]["max_len"], 32);

    // .proto export -> protox-parse import
    let proto = fval_gen::proto_export::schema_doc_to_proto(&doc);
    assert!(proto.contains("option (fval.c_prefix) = \"xip_ble_\";"));
    assert!(proto.contains("option (fval.c_struct) = true;"));
    assert!(proto.contains("option (fval.c_size_field) = true;"));
    assert!(proto.contains("(fval.fixed_len) = 6"));
    assert!(proto.contains("(fval.max_len) = 32"));
    assert!(proto.contains("option (fval.timeout) = \"5s\";"));

    let from_proto = fval_gen::proto_import::schema_doc_from_proto("ble.proto", &proto, None).unwrap();
    // FileDescriptorSet binary round-trip
    let pb = fval_gen::proto_binary::schema_doc_to_descriptor_set(&from_proto, "ble.proto").unwrap();
    let from_pb = fval_gen::proto_import::schema_doc_from_descriptor_set(&pb, None).unwrap();
    // schema.fval binary round-trip
    let fval_bytes = from_pb.encode_fval().unwrap();
    let from_fval = SchemaDoc::decode_fval(&fval_bytes).unwrap();
    // RFC 8949 CBOR round-trip
    let rfc_cbor = fval_gen::encode_schema_rfc_cbor(&from_fval).unwrap();
    let from_cbor = fval_gen::decode_schema_rfc_cbor(&rfc_cbor).unwrap();

    // API.md projection round-trips through legacy parse_api_markdown & document::scan!
    let md = schema_doc_to_markdown(&from_cbor);
    let parsed_methods = parse_api_markdown(&md).unwrap();
    let parsed_docs = scan_markdown(&md).unwrap();
    assert_eq!(parsed_methods.len(), 2);
    assert_eq!(parsed_methods[0].id, "ble.configure");
    assert_eq!(parsed_methods[0].tier.as_deref(), Some("core"));
    assert_eq!(parsed_methods[0].recommended_timeout.as_deref(), Some("5s"));
    assert_eq!(parsed_docs.enums.len(), 1);
    assert_eq!(parsed_docs.enums[0].values[2].value, -5);

    // Bridge back into ApiMethod/DocIndex directly
    let (bridged, _) = schema_doc_to_api_methods(&from_fval).unwrap();
    assert_eq!(bridged.len(), 2);
    assert_eq!(bridged[0].errors[0].name, "busy");
}

#[test]
fn c99_and_rust_pod_structs_interchange_binary_fval_wire_and_evolve() {
    let doc = schema_doc_from_rust(SAMPLE_RUST_API, None).unwrap();
    let rust_code = generate_c_rust(&doc, false).unwrap();
    let c_header = generate_c_header(&doc, false, Some("TEST_BLE_H")).unwrap();

    assert!(rust_code.contains("#[repr(C)]"));
    assert!(rust_code.contains("pub struct AdvConfig {"));
    assert!(rust_code.contains("pub fn encode_fval(&self, out: &mut [u8])"));
    assert!(rust_code.contains("pub fn decode_fval(input: &[u8])"));

    assert!(c_header.contains("typedef struct xip_ble_adv_config {"));
    assert!(c_header.contains("xip_ble_adv_config_encode_fval"));
    assert!(c_header.contains("xip_ble_adv_config_decode_fval"));

    // Verify wire compatibility by compiling a C99 test program with gcc/cc and running real
    // binary frames in both directions (C -> Rust and Rust -> C, including unknown higher tags).
    let cc = ["cc", "gcc", "clang"]
        .into_iter()
        .find(|bin| Command::new(bin).arg("--version").output().is_ok())
        .expect("a C compiler (cc/gcc/clang) must be available on PATH");

    let temp = tempfile::tempdir().unwrap();
    let h_path = temp.path().join("ble_gen.h");
    let c_path = temp.path().join("harness.c");
    let bin_path = temp.path().join("harness");
    let c_out_wire = temp.path().join("c_to_rust.bin");
    let rust_v1_wire = temp.path().join("rust_v1.bin");
    let rust_v2_wire = temp.path().join("rust_v2.bin");

    std::fs::write(&h_path, &c_header).unwrap();

    // Build Rust v1 frame with fval::wire::Encoder
    let mut enc = Encoder::to_vec();
    enc.begin_tagged().unwrap();
    enc.u64(1).unwrap();
    enc.bytes(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]).unwrap();
    enc.u64(2).unwrap();
    enc.bytes(b"esp32c6").unwrap();
    enc.u64(3).unwrap();
    enc.bool(true).unwrap();
    enc.u64(4).unwrap();
    enc.i64(-5).unwrap();
    enc.u64(5).unwrap();
    enc.begin_tagged().unwrap();
    enc.u64(1).unwrap();
    enc.u64(6).unwrap();
    enc.u64(2).unwrap();
    enc.i64(-12).unwrap();
    enc.end().unwrap();
    enc.end().unwrap();
    std::fs::write(&rust_v1_wire, enc.finish_vec()).unwrap();

    // Build Rust v2 frame with unknown tag 99 carrying complex nested structures (skipped by C)
    let mut enc2 = Encoder::to_vec();
    enc2.begin_tagged().unwrap();
    enc2.u64(1).unwrap();
    enc2.bytes(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]).unwrap();
    enc2.u64(2).unwrap();
    enc2.bytes(b"node-v2").unwrap();
    enc2.u64(3).unwrap();
    enc2.bool(false).unwrap();
    enc2.u64(4).unwrap();
    enc2.i64(1).unwrap();
    enc2.u64(5).unwrap();
    enc2.begin_tagged().unwrap();
    enc2.u64(1).unwrap();
    enc2.u64(11).unwrap();
    enc2.u64(2).unwrap();
    enc2.i64(20).unwrap();
    enc2.end().unwrap();
    // Unknown future field tag 99 with nested list & map!
    enc2.u64(99).unwrap();
    enc2.begin_list().unwrap();
    enc2.u64(1000).unwrap();
    enc2.i64(-999).unwrap();
    enc2.begin_map().unwrap();
    enc2.bytes(b"future").unwrap();
    enc2.bool(true).unwrap();
    enc2.end().unwrap();
    enc2.end().unwrap();
    enc2.end().unwrap();
    std::fs::write(&rust_v2_wire, enc2.finish_vec()).unwrap();

    let c_prog = format!(
        r#"
#include <stdio.h>
#include <assert.h>
#include "{h_file}"

static size_t read_file(const char *path, uint8_t *buf, size_t cap) {{
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    size_t n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}}

static void write_file(const char *path, const uint8_t *buf, size_t len) {{
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    assert(fwrite(buf, 1, len, f) == len);
    fclose(f);
}}

int main(void) {{
    uint8_t buf[512];
    size_t len = 0;

    /* 1. Encode from C */
    xip_ble_adv_config_t cfg;
    xip_ble_adv_config_init(&cfg);
    assert(cfg.size == (uint32_t)sizeof(cfg));
    uint8_t mac[6] = {{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 }};
    memcpy(cfg.addr, mac, 6);
    cfg.name_len = 5;
    memcpy(cfg.name, "hello", 5);
    cfg.enabled = 1;
    cfg.mode = XIP_BLE_ADV_MODE_ERROR;
    cfg.meta.channel = 3;
    cfg.meta.tx_power = -4;
    assert(xip_ble_adv_config_encode_fval(&cfg, buf, sizeof(buf), &len) == 0);
    write_file("{c_out}", buf, len);

    /* 2. Decode Rust v1 wire */
    xip_ble_adv_config_t d1;
    len = read_file("{r1_in}", buf, sizeof(buf));
    assert(xip_ble_adv_config_decode_fval(&d1, buf, len) == 0);
    assert(d1.size == (uint32_t)sizeof(d1));
    assert(d1.addr[0] == 0x11 && d1.addr[5] == 0x66);
    assert(d1.name_len == 7 && memcmp(d1.name, "esp32c6", 7) == 0);
    assert(d1.enabled == 1);
    assert(d1.mode == -5);
    assert(d1.meta.channel == 6 && d1.meta.tx_power == -12);

    /* 3. Decode Rust v2 wire (unknown tag 99 skipped safely!) */
    xip_ble_adv_config_t d2;
    len = read_file("{r2_in}", buf, sizeof(buf));
    assert(xip_ble_adv_config_decode_fval(&d2, buf, len) == 0);
    assert(d2.addr[0] == 0xaa && d2.addr[5] == 0xff);
    assert(d2.name_len == 7 && memcmp(d2.name, "node-v2", 7) == 0);
    assert(d2.enabled == 0);
    assert(d2.mode == 1);
    assert(d2.meta.channel == 11 && d2.meta.tx_power == 20);

    /* 4. Duplicate tag uses last-wins */
    uint8_t dup_frame[] = {{
        0xF4,
        0x01, 0x86, 1,2,3,4,5,6,
        0x01, 0x86, 9,8,7,6,5,4,
        0xFF
    }};
    assert(xip_ble_adv_config_decode_fval(&d2, dup_frame, sizeof(dup_frame)) == 0);
    assert(d2.addr[0] == 9 && d2.addr[1] == 8 && d2.addr[2] == 7 &&
           d2.addr[3] == 6 && d2.addr[4] == 5 && d2.addr[5] == 4);

    /* 5. Reject missing required field (tag 1 absent) */
    uint8_t missing_req[] = {{
        0xF4,
        0x03, 0xFA,
        0xFF
    }};
    assert(xip_ble_adv_config_decode_fval(&d2, missing_req, sizeof(missing_req)) != 0);

    return 0;
}}
"#,
        h_file = h_path.display(),
        c_out = c_out_wire.display(),
        r1_in = rust_v1_wire.display(),
        r2_in = rust_v2_wire.display(),
    );
    std::fs::write(&c_path, c_prog).unwrap();

    let compile = Command::new(cc)
        .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic"])
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "C99 compilation failed:\nstderr: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&bin_path).output().unwrap();
    assert!(
        run.status.success(),
        "C99 harness failed:\nstderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    // Verify Rust fval::wire::Decoder decodes the exact frame emitted by C!
    let c_bytes = std::fs::read(&c_out_wire).unwrap();
    let mut dec = Decoder::new(&c_bytes);
    dec.begin_tagged_or_map().unwrap();
    assert_eq!(dec.u64().unwrap(), 1);
    assert_eq!(dec.bytes().unwrap(), &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
    assert_eq!(dec.u64().unwrap(), 2);
    assert_eq!(dec.bytes().unwrap(), b"hello");
    assert_eq!(dec.u64().unwrap(), 3);
    assert!(dec.bool().unwrap());
    assert_eq!(dec.u64().unwrap(), 4);
    assert_eq!(dec.i64().unwrap(), -5);
    assert_eq!(dec.u64().unwrap(), 5);
    dec.begin_tagged_or_map().unwrap();
    assert_eq!(dec.u64().unwrap(), 1);
    assert_eq!(dec.u64().unwrap(), 3);
    assert_eq!(dec.u64().unwrap(), 2);
    assert_eq!(dec.i64().unwrap(), -4);
    dec.consume_break();
    dec.consume_break();
    assert!(dec.is_finished());
}

#[test]
fn cli_hub_round_trips_rust_schema_fval_proto_pb_rfc_cbor_c_and_markdown() {
    let bin = env!("CARGO_BIN_EXE_fval-gen");
    let temp = tempfile::tempdir().unwrap();
    let rs_path = temp.path().join("ble.rs");
    let fval_path = temp.path().join("schema.fval");
    let proto_path = temp.path().join("ble.proto");
    let pb_path = temp.path().join("ble.pb");
    let rfc_cbor_path = temp.path().join("ble.rfc.cbor");
    let fval_schema_path = temp.path().join("AdvConfig.fval_schema");
    let fval_opts_path = temp.path().join("fval.proto");
    let c_rust_path = temp.path().join("ble_c.rs");
    let c_hdr_path = temp.path().join("ble_c.h");
    let md_path = temp.path().join("API.md");
    let schema_fval_dir = temp.path().join("schemas_out");

    std::fs::write(&rs_path, SAMPLE_RUST_API).unwrap();

    // 1. .rs -> schema.fval + fval.proto
    let step1 = Command::new(bin)
        .args([
            "--rust",
            rs_path.to_str().unwrap(),
            "--out-schema-fval",
            fval_path.to_str().unwrap(),
            "--out-fval-options-proto",
            fval_opts_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        step1.status.success(),
        "cli step1 failed: {}",
        String::from_utf8_lossy(&step1.stderr)
    );
    assert!(fval_opts_path.is_file());
    let fval_bytes = std::fs::read(&fval_path).unwrap();
    let decoded = SchemaDoc::decode_fval(&fval_bytes).unwrap();
    assert_eq!(decoded.methods.len(), 2);

    // 2. --in schema.fval -> .proto / .pb / RFC CBOR / fval::schema / C+Rust / API.md / schema.fval dir
    let step2 = Command::new(bin)
        .args([
            "--in",
            fval_path.to_str().unwrap(),
            "--root-type",
            "AdvConfig",
            "--out-proto",
            proto_path.to_str().unwrap(),
            "--out-proto-bin",
            pb_path.to_str().unwrap(),
            "--out-rfc-cbor",
            rfc_cbor_path.to_str().unwrap(),
            "--out-fval-schema",
            fval_schema_path.to_str().unwrap(),
            "--out-c-rust",
            c_rust_path.to_str().unwrap(),
            "--out-c-header",
            c_hdr_path.to_str().unwrap(),
            "--out-api",
            md_path.to_str().unwrap(),
            "--out-schema-fval-dir",
            schema_fval_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        step2.status.success(),
        "cli step2 failed: {}",
        String::from_utf8_lossy(&step2.stderr)
    );

    let proto_src = std::fs::read_to_string(&proto_path).unwrap();
    let from_proto =
        fval_gen::proto_import::schema_doc_from_proto("ble.proto", &proto_src, None).unwrap();
    let from_pb = fval_gen::proto_import::schema_doc_from_descriptor_set(
        &std::fs::read(&pb_path).unwrap(),
        None,
    )
    .unwrap();
    let from_rfc = fval_gen::decode_schema_rfc_cbor(&std::fs::read(&rfc_cbor_path).unwrap()).unwrap();
    let rt_methods = parse_api_markdown(&std::fs::read_to_string(&md_path).unwrap()).unwrap();
    let fv_schema_bytes = std::fs::read(&fval_schema_path).unwrap();
    let fv_flat = fval::flat::Flat::from_bytes(&fv_schema_bytes).unwrap();
    let fv_decoded = fval::schema::Schema::decode_flat(fv_flat.root()).unwrap();
    assert!(fv_decoded.root_type.is_some());

    // Verify --minimal strips docs from full schema and --out-minimal-schema-dir writes compact schemas.
    let stripped_path = temp.path().join("stripped.schema.fval");
    let min_dir = temp.path().join("minimal_dir");
    let min_step = Command::new(bin)
        .args([
            "--in",
            fval_path.to_str().unwrap(),
            "--minimal",
            "--out-full-schema",
            stripped_path.to_str().unwrap(),
            "--out-minimal-schema-dir",
            min_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(min_step.status.success());
    let stripped_doc = SchemaDoc::decode_fval(&std::fs::read(&stripped_path).unwrap()).unwrap();
    assert!(stripped_doc.methods[0].summary.is_empty());
    assert!(stripped_doc.types[1].doc.is_none());
    let min_comp_bytes = std::fs::read(min_dir.join("ble/schema.min.fval")).unwrap();
    let min_comp = fval::schema::Schema::decode_flat(
        fval::flat::Flat::from_bytes(&min_comp_bytes).unwrap().root(),
    )
    .unwrap();
    assert!(!min_comp.types.is_empty());

    let per_comp_fval = schema_fval_dir.join("ble/schema.fval");
    assert!(per_comp_fval.is_file());
    let per_comp_doc = SchemaDoc::decode_fval(&std::fs::read(&per_comp_fval).unwrap()).unwrap();
    assert_eq!(per_comp_doc.format, fval_schema::SCHEMA_FORMAT);
    assert_eq!(per_comp_doc.methods.len(), 2);

    // 3. --api API.md --out-schema-fval-dir (Markdown path used by downstream asset generators)
    let simple_md = temp.path().join("simple_API.md");
    std::fs::write(
        &simple_md,
        "# `ble` API (12)\n\n## 1. `ping` — Ping\n\n### Response\n\n| Tag | Field | Type | Description |\n|---:|---|---|---|\n| 1 | `ok` | `bool` | Ok. |\n",
    )
    .unwrap();
    let md_fval_dir = temp.path().join("md_schemas_out");
    for check_flag in [false, true] {
        let mut cmd = Command::new(bin);
        if check_flag {
            cmd.arg("--check");
        }
        let md_step = cmd
            .args([
                "--api",
                simple_md.to_str().unwrap(),
                "--out-schema-fval-dir",
                md_fval_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            md_step.status.success(),
            "cli --api --out-schema-fval-dir (check={check_flag}) failed: {}",
            String::from_utf8_lossy(&md_step.stderr)
        );
    }
    let md_per_comp_doc =
        SchemaDoc::decode_fval(&std::fs::read(md_fval_dir.join("ble/schema.fval")).unwrap())
            .unwrap();
    assert_eq!(md_per_comp_doc.format, fval_schema::SCHEMA_FORMAT);
    assert_eq!(md_per_comp_doc.methods.len(), 1);

    assert_eq!(from_proto.methods.len(), 2);
    assert_eq!(from_pb.methods.len(), 2);
    assert_eq!(from_rfc.methods.len(), 2);
    assert_eq!(rt_methods.len(), 2);
    assert!(std::fs::read_to_string(&c_rust_path).unwrap().contains("pub struct AdvConfig"));
    assert!(std::fs::read_to_string(&c_hdr_path).unwrap().contains("typedef struct xip_ble_adv_config"));
}

#[test]
fn generated_c_and_rust_codecs_hardening_and_ident_sanitizing() {
    use fval_gen::{ApiField, ApiMethod, ApiShape, java::java_api};
    use std::path::{Path, PathBuf};

    let doc = SchemaDoc::from_json_value(&serde_json::json!({
        "format": fval_schema::SCHEMA_FORMAT,
        "package": "demo.harden",
        "methods": [],
        "types": [
            {
                "kind": "enum",
                "name": "Mode",
                "values": [{"name": "OFF", "value": 0}, {"name": "ERR", "value": -5}]
            },
            {
                "kind": "record",
                "name": "Inner",
                "options": {"c": {"struct": true}},
                "fields": [
                    {"tag": 1, "name": "a", "type": "u8", "required": true}
                ]
            },
            {
                "kind": "record",
                "name": "Outer",
                "options": {"c": {"struct": true}},
                "fields": [
                    {"tag": 1, "name": "self", "type": "u8", "required": true},
                    {"tag": 2, "name": "struct", "type": "i8"},
                    {"tag": 3, "name": "class", "type": "bool"},
                    {"tag": 4, "name": "mode", "type": "Mode"},
                    {"tag": 5, "name": "tail", "type": "Inner"}
                ]
            }
        ]
    }))
    .unwrap();

    let rust_code = generate_c_rust(&doc, false).unwrap();
    let c_header = generate_c_header(&doc, false, Some("TEST_HARDEN_H")).unwrap();
    assert!(rust_code.contains("pub self_: u8"));
    assert!(!rust_code.contains("r#self"));
    assert!(rust_code.contains("pub r#struct: i8"));
    assert!(rust_code.contains("pub class: bool"));
    assert!(c_header.contains("uint8_t self;"));
    assert!(c_header.contains("int8_t struct_;"));
    assert!(c_header.contains("uint8_t class_;"));

    // Colliding member + `<field>_len` fails explicitly.
    let colliding = SchemaDoc::from_json_value(&serde_json::json!({
        "format": fval_schema::SCHEMA_FORMAT,
        "package": "demo.collide",
        "methods": [],
        "types": [{
            "kind": "record",
            "name": "Bad",
            "options": {"c": {"struct": true}},
            "fields": [
                {"tag": 1, "name": "x", "type": "bytes", "options": {"c": {"max_len": 8}}},
                {"tag": 2, "name": "x_len", "type": "u8"}
            ]
        }]
    }))
    .unwrap();
    assert!(generate_c_header(&colliding, false, None).is_err());
    assert!(generate_c_rust(&colliding, false).is_err());

    // Java generator boxes primitive repeated items cleanly (`List<Integer>`, not `List<int>`).
    let java = java_api(
        &[ApiMethod {
            id: "demo.ports".into(),
            component: "demo".into(),
            method: "ports".into(),
            summary: String::new(),
            visibility: "public".into(),
            component_index: None,
            method_index: None,
            ui_visibility: None,
            execution: None,
            recommended_timeout: None,
            access: None,
            tier: None,
            rust_cbor: false,
            errors: vec![],
            request: ApiShape {
                fields: vec![ApiField {
                    name: "ports".into(),
                    index: 1,
                    value_type: "u32[]".into(),
                    required: false,
                    default: None,
                    max: None,
                }],
                max_encoded_size: None,
            },
            response: ApiShape::default(),
            row_types: vec![],
        }],
        Some("com.example"),
        "DemoClient",
    );
    assert!(java.contains("List<Integer>"), "java={java}");
    assert!(!java.contains("List<int>"), "java={java}");

    // Compile & run C harness including BOTH generated header and `include/framed.h`.
    std::fs::create_dir_all("/tmp/opencode").unwrap();
    let temp = tempfile::Builder::new()
        .prefix("c_review_")
        .tempdir_in("/tmp/opencode")
        .unwrap();
    let h_path = temp.path().join("harden.h");
    let c_path = temp.path().join("harness.c");
    let c_bin = temp.path().join("harness");
    std::fs::write(&h_path, &c_header).unwrap();
    let include_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../include");

    let c_src = format!(
        r#"
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "framed.h"
#include "{h_file}"

int main(void) {{
    outer_t out;
    /* 1. Truncated input rejected */
    const uint8_t trunc[] = {{ 0xF4, 0x01 }};
    assert(outer_decode_fval(&out, trunc, sizeof(trunc)) != 0);

    /* 2. Non-minimal integer (UINT_1 for value 5) rejected */
    const uint8_t nonmin[] = {{ 0xF4, 0x01, 0xE0, 0x05, 0xFF }};
    assert(outer_decode_fval(&out, nonmin, sizeof(nonmin)) != 0);

    /* 3. Tag 0 rejected */
    const uint8_t tag0[] = {{ 0xF4, 0x00, 0x01, 0xFF }};
    assert(outer_decode_fval(&out, tag0, sizeof(tag0)) != 0);

    /* 4. Unknown VEC (tag 99) with stride == 0 rejected by skip */
    const uint8_t vec0[] = {{ 0xF4, 0x01, 0x01, 0x63, 0xF5, 0x00, 0x00, 0xFF }};
    assert(outer_decode_fval(&out, vec0, sizeof(vec0)) != 0);

    /* 5. Narrowing integer overflow rejected (u8 = 256, i8 = 128) */
    const uint8_t u8_oob[] = {{ 0xF4, 0x01, 0xE1, 0x00, 0x01, 0xFF }};
    assert(outer_decode_fval(&out, u8_oob, sizeof(u8_oob)) != 0);
    const uint8_t i8_oob[] = {{ 0xF4, 0x01, 0x01, 0x02, 0xE0, 0x80, 0xFF }};
    assert(outer_decode_fval(&out, i8_oob, sizeof(i8_oob)) != 0);

    /* 6. Nested struct as LAST field followed by BREAK succeeds */
    const uint8_t valid_nested_last[] = {{
        0xF4,
        0x01, 0x09,
        0x02, 0xD2,
        0x03, 0xFA,
        0x04, 0xD4,
        0x05, 0xF4, 0x01, 0x4D, 0xFF,
        0xFF
    }};
    assert(outer_decode_fval(&out, valid_nested_last, sizeof(valid_nested_last)) == 0);
    assert(out.self == 9);
    assert(out.struct_ == -3);
    assert(out.class_ == 1);
    assert(out.mode == -5);
    assert(out.tail.a == 77);

    /* Verify framed.h compiles cleanly alongside generated header */
    fval_item item;
    fval_r r = {{ valid_nested_last, sizeof(valid_nested_last) }};
    assert(fval_next(&r, &item) == FVAL_OK);
    assert(item.type == FVAL_TAGGED);
    return 0;
}}
"#,
        h_file = h_path.display(),
    );
    std::fs::write(&c_path, c_src).unwrap();

    let cc = ["cc", "gcc", "clang"]
        .into_iter()
        .find(|b| Command::new(b).arg("--version").output().is_ok())
        .expect("C compiler required");
    let cc_out = Command::new(cc)
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-I"])
        .arg(&include_dir)
        .arg(&c_path)
        .arg("-o")
        .arg(&c_bin)
        .output()
        .unwrap();
    assert!(
        cc_out.status.success(),
        "C11 compile failed:\n{}",
        String::from_utf8_lossy(&cc_out.stderr)
    );
    let c_run = Command::new(&c_bin).output().unwrap();
    assert!(c_run.status.success(), "C11 harness failed");

    // Compile & run generated Rust codec against the built libfval rlib.
    let exe = std::env::current_exe().unwrap();
    let deps_dir = exe.parent().unwrap().to_path_buf();
    let profile_parent = deps_dir.parent().and_then(|p| p.parent());
    let triple = profile_parent
        .filter(|p| !p.join("CACHEDIR.TAG").exists())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|n| n.matches('-').count() >= 2)
        .map(str::to_owned);
    let mut rlibs: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(&deps_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("rlib")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "libfval.rlib" || n.starts_with("libfval-"))
        })
        .filter_map(|p| Some((std::fs::metadata(&p).ok()?.modified().ok()?, p)))
        .collect();
    rlibs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let fval_rlib = rlibs.pop().expect("libfval rlib").1;

    let rs_path = temp.path().join("harden_rs.rs");
    let rs_bin = temp.path().join("harden_rs_bin");
    let driver = format!(
        "{rust_code}\n\
fn main() {{\n\
    assert!(Outer::decode_fval(&[0xF4, 0x01]).is_err());\n\
    assert!(Outer::decode_fval(&[0xF4, 0x01, 0xE0, 0x05, 0xFF]).is_err());\n\
    assert!(Outer::decode_fval(&[0xF4, 0x00, 0x01, 0xFF]).is_err());\n\
    assert!(Outer::decode_fval(&[0xF4, 0x01, 0x01, 0x63, 0xF5, 0x00, 0x00, 0xFF]).is_err());\n\
    assert!(Outer::decode_fval(&[0xF4, 0x01, 0xE1, 0x00, 0x01, 0xFF]).is_err());\n\
    assert!(Outer::decode_fval(&[0xF4, 0x01, 0x01, 0x02, 0xE0, 0x80, 0xFF]).is_err());\n\
    let valid = [0xF4, 0x01, 0x09, 0x02, 0xD2, 0x03, 0xFA, 0x04, 0xD4, 0x05, 0xF4, 0x01, 0x4D, 0xFF, 0xFF];\n\
    let dec = Outer::decode_fval(&valid).unwrap();\n\
    assert_eq!(dec.self_, 9);\n\
    assert_eq!(dec.r#struct, -3);\n\
    assert!(dec.class);\n\
    assert_eq!(dec.mode, -5);\n\
    assert_eq!(dec.tail.a, 77);\n\
    let mut enc = [0u8; 128];\n\
    let n = dec.encode_fval(&mut enc).unwrap();\n\
    let rt = Outer::decode_fval(&enc[..n]).unwrap();\n\
    assert_eq!(rt.tail.a, 77);\n\
    let dup = [0xF4, 0x01, 0x05, 0x01, 0x09, 0x02, 0xD2, 0xFF];\n\
    let dec_dup = Outer::decode_fval(&dup).unwrap();\n\
    assert_eq!(dec_dup.self_, 9);\n\
    assert_eq!(dec_dup.r#struct, -3);\n\
}}\n"
    );
    std::fs::write(&rs_path, driver).unwrap();
    let mut rc = Command::new("rustc");
    rc.args(["--edition", "2024", "--crate-type", "bin"]);
    if let Some(t) = &triple {
        rc.args(["--target", t]);
    }
    let rc_out = rc
        .args([
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("fval={}", fval_rlib.display()),
        ])
        .arg(&rs_path)
        .arg("-o")
        .arg(&rs_bin)
        .output()
        .unwrap();
    assert!(
        rc_out.status.success(),
        "rustc failed:\n{}",
        String::from_utf8_lossy(&rc_out.stderr)
    );
    let r_run = Command::new(&rs_bin).output().unwrap();
    assert!(r_run.status.success(), "Rust codec harness failed");
}

#[test]
fn c_skipper_strictness_and_keyword_collision_regression() {
    let rust_schema = SchemaDoc::from_json_value(&serde_json::json!({
        "format": fval_schema::SCHEMA_FORMAT,
        "package": "demo.kw.rs",
        "methods": [],
        "types": [{
            "name": "Result",
            "kind": "record",
            "options": {"c": {"struct": true}},
            "fields": [
                {"tag": 1, "name": "gen", "type": "u32"}
            ]
        }]
    }))
    .unwrap();
    let rust_code = generate_c_rust(&rust_schema, true).unwrap();

    let exe = std::env::current_exe().unwrap();
    let deps_dir = exe.parent().unwrap().to_path_buf();
    let profile_parent = deps_dir.parent().and_then(|p| p.parent());
    let triple = profile_parent
        .filter(|p| !p.join("CACHEDIR.TAG").exists())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|n| n.matches('-').count() >= 2)
        .map(str::to_owned);
    let mut rlibs: Vec<(std::time::SystemTime, std::path::PathBuf)> = std::fs::read_dir(&deps_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("rlib")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "libfval.rlib" || n.starts_with("libfval-"))
        })
        .filter_map(|p| Some((std::fs::metadata(&p).ok()?.modified().ok()?, p)))
        .collect();
    rlibs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let fval_rlib = rlibs.pop().expect("libfval rlib").1;

    std::fs::create_dir_all("/tmp/opencode").unwrap();
    let temp = tempfile::Builder::new()
        .prefix("c_kw_")
        .tempdir_in("/tmp/opencode")
        .unwrap();

    let rs_path = temp.path().join("kw_rs.rs");
    let rs_bin = temp.path().join("kw_rs_bin");
    let rs_driver = format!(
        "{rust_code}\n\
fn main() {{\n\
    let msg = Result {{ r#gen: 42 }};\n\
    let mut buf = [0u8; 32];\n\
    let n = msg.encode_fval(&mut buf).unwrap();\n\
    let dec = Result::decode_fval(&buf[..n]).unwrap();\n\
    assert_eq!(dec.r#gen, 42);\n\
}}\n"
    );
    std::fs::write(&rs_path, rs_driver).unwrap();
    let mut rc = Command::new("rustc");
    rc.args(["--edition", "2024", "--crate-type", "bin"]);
    if let Some(t) = &triple {
        rc.args(["--target", t]);
    }
    let rc_out = rc
        .args([
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("fval={}", fval_rlib.display()),
        ])
        .arg(&rs_path)
        .arg("-o")
        .arg(&rs_bin)
        .output()
        .unwrap();
    assert!(
        rc_out.status.success(),
        "rustc failed:\n{}",
        String::from_utf8_lossy(&rc_out.stderr)
    );
    assert!(Command::new(&rs_bin).output().unwrap().status.success());

    let c_schema = SchemaDoc::from_json_value(&serde_json::json!({
        "format": fval_schema::SCHEMA_FORMAT,
        "package": "demo.kw.c",
        "methods": [],
        "types": [{
            "name": "Class",
            "kind": "record",
            "options": {"c": {"struct": true}},
            "fields": [
                {"tag": 1, "name": "NULL", "type": "u32"},
                {"tag": 2, "name": "consteval", "type": "u32"},
                {"tag": 3, "name": "static_assert", "type": "u32"},
                {"tag": 4, "name": "and_eq", "type": "u32"},
                {"tag": 5, "name": "thread_local", "type": "u32"},
                {"tag": 6, "name": "asm", "type": "u32"},
                {"tag": 7, "name": "_Atomic", "type": "u32"}
            ]
        }]
    }))
    .unwrap();
    let c_header = generate_c_header(&c_schema, true, Some("KW_TEST_H")).unwrap();
    let h_path = temp.path().join("kw.h");
    let c_path = temp.path().join("kw_harness.c");
    std::fs::write(&h_path, &c_header).unwrap();

    let c_src = format!(
        r#"
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "{h_file}"

int main(void) {{
    class__t s;
    class__init(&s);
    s.NULL_ = 1;
    s.consteval_ = 2;
    s.static_assert_ = 3;
    s.and_eq_ = 4;
    s.thread_local_ = 5;
    s.asm_ = 6;
    s._Atomic_ = 7;

    uint8_t wire[128];
    size_t wire_len = 0;
    assert(class__encode_fval(&s, wire, sizeof(wire), &wire_len) == 0);
    class__t rt;
    assert(class__decode_fval(&rt, wire, wire_len) == 0);
    assert(rt.NULL_ == 1 && rt.consteval_ == 2 && rt.static_assert_ == 3);
    assert(rt.and_eq_ == 4 && rt.thread_local_ == 5 && rt.asm_ == 6 && rt._Atomic_ == 7);

    /* Reject unknown TAGGED (tag 99) containing tag 0 */
    const uint8_t bad_tag0[] = {{ 0xF4, 0x63, 0xF4, 0x00, 0x01, 0xFF, 0xFF }};
    assert(class__decode_fval(&rt, bad_tag0, sizeof(bad_tag0)) != 0);

    /* Reject unknown TAGGED containing tag 2^29 */
    const uint8_t bad_tag_max[] = {{ 0xF4, 0x63, 0xF4, 0xE2, 0x00, 0x00, 0x00, 0x20, 0x01, 0xFF, 0xFF }};
    assert(class__decode_fval(&rt, bad_tag_max, sizeof(bad_tag_max)) != 0);

    /* Reject unknown MAP containing F32 key */
    const uint8_t bad_map_f32[] = {{ 0xF4, 0x63, 0xF3, 0xF7, 0x00, 0x00, 0x80, 0x3F, 0x01, 0xFF, 0xFF }};
    assert(class__decode_fval(&rt, bad_map_f32, sizeof(bad_map_f32)) != 0);

    /* Reject unknown MAP with odd entry count */
    const uint8_t bad_map_odd[] = {{ 0xF4, 0x63, 0xF3, 0x01, 0xFF, 0xFF }};
    assert(class__decode_fval(&rt, bad_map_odd, sizeof(bad_map_odd)) != 0);

    /* Reject unknown SET containing F64 element */
    const uint8_t bad_set_f64[] = {{ 0xF4, 0x63, 0xF2, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF }};
    assert(class__decode_fval(&rt, bad_set_f64, sizeof(bad_set_f64)) != 0);

    /* Reject embedded EOM inside unknown LIST, TAGGED, and chunked bytes */
    const uint8_t bad_list_eom[] = {{ 0xF4, 0x63, 0xF1, 0x01, 0xFE, 0xFF }};
    assert(class__decode_fval(&rt, bad_list_eom, sizeof(bad_list_eom)) != 0);
    const uint8_t bad_tagged_eom[] = {{ 0xF4, 0x63, 0xF4, 0x01, 0x02, 0xFE, 0xFF }};
    assert(class__decode_fval(&rt, bad_tagged_eom, sizeof(bad_tagged_eom)) != 0);
    const uint8_t bad_chunk_eom[] = {{ 0xF4, 0x63, 0xEB, 0x81, 0x61, 0xFE, 0xFF }};
    assert(class__decode_fval(&rt, bad_chunk_eom, sizeof(bad_chunk_eom)) != 0);

    /* Accept valid unknown nested TAGGED + MAP + SET + LIST + chunked bytes */
    const uint8_t good_unknown[] = {{
        0xF4,
        0x01, 0x2A,
        0x63, 0xF4,
            0x01, 0xF3, 0x81, 0x6B, 0xEB, 0x81, 0x76, 0xFF, 0xFF,
            0x02, 0xF2, 0x01, 0x81, 0x73, 0xFA, 0xFF,
            0x03, 0xF1, 0xF0, 0xF7, 0x00, 0x00, 0x80, 0x3F, 0xFF,
        0xFF,
        0xFF
    }};
    assert(class__decode_fval(&rt, good_unknown, sizeof(good_unknown)) == 0);
    assert(rt.NULL_ == 42);
    return 0;
}}
"#,
        h_file = h_path.display(),
    );
    std::fs::write(&c_path, c_src).unwrap();

    let cc = ["cc", "gcc", "clang"]
        .into_iter()
        .find(|b| Command::new(b).arg("--version").output().is_ok())
        .expect("C11 compiler required");
    let c_bin = temp.path().join("kw_c11");
    let cc_out = Command::new(cc)
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror"])
        .arg(&c_path)
        .arg("-o")
        .arg(&c_bin)
        .output()
        .unwrap();
    assert!(
        cc_out.status.success(),
        "C11 compile failed:\n{}",
        String::from_utf8_lossy(&cc_out.stderr)
    );
    let c_out = Command::new(&c_bin).output().unwrap();
    assert!(
        c_out.status.success(),
        "C11 harness failed: {}",
        String::from_utf8_lossy(&c_out.stderr)
    );

    let cpp = ["g++", "c++", "clang++"]
        .into_iter()
        .find(|b| Command::new(b).arg("--version").output().is_ok())
        .expect("C++20 compiler required");
    let cpp_bin = temp.path().join("kw_cpp20");
    let cpp_out = Command::new(cpp)
        .args(["-x", "c++", "-std=c++20", "-Wall", "-Wextra", "-Werror"])
        .arg(&c_path)
        .arg("-o")
        .arg(&cpp_bin)
        .output()
        .unwrap();
    assert!(
        cpp_out.status.success(),
        "C++20 compile failed:\n{}",
        String::from_utf8_lossy(&cpp_out.stderr)
    );
    let cpp_run = Command::new(&cpp_bin).output().unwrap();
    assert!(
        cpp_run.status.success(),
        "C++20 harness failed: {}",
        String::from_utf8_lossy(&cpp_run.stderr)
    );
}
