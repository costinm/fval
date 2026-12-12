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
    let proto = doc.to_proto();
    assert!(proto.contains("option (fval.c_prefix) = \"xip_ble_\";"));
    assert!(proto.contains("option (fval.c_struct) = true;"));
    assert!(proto.contains("option (fval.c_size_field) = true;"));
    assert!(proto.contains("(fval.fixed_len) = 6"));
    assert!(proto.contains("(fval.max_len) = 32"));
    assert!(proto.contains("option (fval.timeout) = \"5s\";"));

    let from_proto = SchemaDoc::from_proto("ble.proto", &proto).unwrap();
    // FileDescriptorSet binary round-trip
    let pb = from_proto.to_proto_descriptor_set("ble.proto").unwrap();
    let from_pb = SchemaDoc::from_proto_descriptor_set(&pb, None).unwrap();
    // schema.fval binary round-trip
    let fval_bytes = from_pb.encode_fval().unwrap();
    let from_fval = SchemaDoc::decode_fval(&fval_bytes).unwrap();
    // RFC 8949 CBOR round-trip
    let rfc_cbor = from_fval.encode_rfc_cbor().unwrap();
    let from_cbor = SchemaDoc::decode_rfc_cbor(&rfc_cbor).unwrap();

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

    /* 4. Reject duplicate tag */
    uint8_t dup_frame[] = {{
        0xF4,
        0x01, 0x86, 1,2,3,4,5,6,
        0x01, 0x86, 1,2,3,4,5,6,
        0xFF
    }};
    assert(xip_ble_adv_config_decode_fval(&d2, dup_frame, sizeof(dup_frame)) != 0);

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

    // 2. --in schema.fval -> .proto / .pb / RFC CBOR / fval::schema / C+Rust / API.md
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
        ])
        .output()
        .unwrap();
    assert!(
        step2.status.success(),
        "cli step2 failed: {}",
        String::from_utf8_lossy(&step2.stderr)
    );

    let proto_src = std::fs::read_to_string(&proto_path).unwrap();
    let from_proto = SchemaDoc::from_proto("ble.proto", &proto_src).unwrap();
    let from_pb =
        SchemaDoc::from_proto_descriptor_set(&std::fs::read(&pb_path).unwrap(), None).unwrap();
    let from_rfc =
        SchemaDoc::decode_rfc_cbor(&std::fs::read(&rfc_cbor_path).unwrap()).unwrap();
    let rt_methods = parse_api_markdown(&std::fs::read_to_string(&md_path).unwrap()).unwrap();
    let fv_schema_bytes = std::fs::read(&fval_schema_path).unwrap();
    assert!(fval::flat::Flat::from_bytes(&fv_schema_bytes).is_ok());

    assert_eq!(from_proto.methods.len(), 2);
    assert_eq!(from_pb.methods.len(), 2);
    assert_eq!(from_rfc.methods.len(), 2);
    assert_eq!(rt_methods.len(), 2);
    assert!(std::fs::read_to_string(&c_rust_path).unwrap().contains("pub struct AdvConfig"));
    assert!(std::fs::read_to_string(&c_hdr_path).unwrap().contains("typedef struct xip_ble_adv_config"));
}
