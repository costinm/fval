use std::path::{Path, PathBuf};
use std::process::Command;

use fval_schema::api_schema::{FieldDef, MethodDef, SchemaDoc, ShapeDef};
use fval_gen::service_gen::{ServiceGenOptions, generate_service_c, generate_service_rust};

const SAMPLE_SERVICE_PROTO: &str = r#"syntax = "proto3";
package demo.svc;

option (fval.c_prefix) = "demo_";

enum Mode {
  MODE_OFF = 0;
  MODE_ON = 1;
}

message StartReq {
  uint32 channel = 1;
  Mode mode = 2;
  bytes mac = 3 [(fval.fixed_len) = 6];
}

message StartResp {
  bool started = 1;
  int32 rssi = 2;
}

message DynamicList {
  repeated string items = 1;
}

service Radio {
  // Deliberately non-ascending method IDs to verify tag sorting.
  rpc GetList (DynamicList) returns (DynamicList) {
    option (fval.method_id) = 5;
  }
  rpc Start (StartReq) returns (StartResp) {
    option (fval.method_id) = 2;
  }
  rpc Ping (StartResp) returns (StartResp) {
    option (fval.method_id) = 1;
  }
}
"#;

fn find_cc() -> &'static str {
    ["cc", "gcc", "clang"]
        .into_iter()
        .find(|bin| Command::new(bin).arg("--version").output().is_ok())
        .expect("a C compiler (cc/gcc/clang) must be available on PATH")
}

fn find_fval_rlib() -> (PathBuf, PathBuf, Option<String>) {
    let exe = std::env::current_exe().expect("current_exe");
    let deps_dir = exe.parent().expect("test deps dir").to_path_buf();
    let profile_parent = deps_dir.parent().and_then(|p| p.parent());
    let triple = profile_parent
        .filter(|p| !p.join("CACHEDIR.TAG").exists())
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|n| n.matches('-').count() >= 2)
        .map(str::to_owned);
    let mut matches: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(&deps_dir)
        .expect("read deps dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("rlib")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "libfval.rlib" || n.starts_with("libfval-"))
        })
        .filter_map(|p| {
            let mtime = std::fs::metadata(&p).ok()?.modified().ok()?;
            Some((mtime, p))
        })
        .collect();
    matches.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let (_, rlib) = matches
        .pop()
        .unwrap_or_else(|| panic!("libfval-*.rlib not found in {}", deps_dir.display()));
    (deps_dir, rlib, triple)
}

fn compile_rust_lib(src_path: &Path, out_rlib: &Path) {
    let (deps_dir, fval_rlib, triple) = find_fval_rlib();
    let mut cmd = Command::new("rustc");
    cmd.args(["--edition", "2024", "--crate-type", "lib", "--crate-name", "gen_svc_check"]);
    if let Some(t) = &triple {
        cmd.args(["--target", t]);
    }
    let out = cmd
        .args([
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("fval={}", fval_rlib.display()),
            "-o",
        ])
        .arg(out_rlib)
        .arg(src_path)
        .output()
        .expect("run rustc lib check");
    assert!(
        out.status.success(),
        "rustc lib failed for {}:\nstderr:\n{}",
        src_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn proto_service_rust_and_c_full_and_gpu_modes() {
    let doc = fval_gen::proto_import::schema_doc_from_proto("demo.proto", SAMPLE_SERVICE_PROTO, None)
        .unwrap();

    let full_opts = ServiceGenOptions {
        include_vtable: true,
        include_async: true,
        selected_methods: None,
        guard_name: Some("DEMO_RADIO_H".to_owned()),
    };
    let full_rs = generate_service_rust(&doc, &full_opts).unwrap();
    let full_c = generate_service_c(&doc, &full_opts).unwrap();

    // Verify tag-ordered constants and zero XIP coupling.
    assert!(full_rs.contains("pub const RADIO_M_PING: u32 = 1;"));
    assert!(full_rs.contains("pub const RADIO_SLOT_PING: usize = 0;"));
    assert!(full_rs.contains("pub const RADIO_M_START: u32 = 2;"));
    assert!(full_rs.contains("pub const RADIO_SLOT_START: usize = 1;"));
    assert!(full_rs.contains("pub const RADIO_M_GET_LIST: u32 = 5;"));
    assert!(full_rs.contains("pub const RADIO_SLOT_GET_LIST: usize = 2;"));
    assert!(full_rs.contains("pub struct RadioVtable"));
    assert!(full_rs.contains("pub struct RadioClient"));
    assert!(full_rs.contains("pub fn radio_dispatch_fval"));
    assert!(full_rs.contains("pub async fn radio_dispatch_fval_async"));
    assert!(!full_rs.contains("xip_abi"));
    assert!(!full_rs.contains("gpu_xip_abi"));
    assert!(!full_rs.contains("std::"));

    // Check field slot order in Vtable matches ascending IDs: ping (1), start (2), get_list (5).
    let ping_pos = full_rs
        .find("pub ping: core::option::Option<unsafe extern \"C\"")
        .unwrap();
    let start_pos = full_rs
        .find("pub start: core::option::Option<unsafe extern \"C\"")
        .unwrap();
    let list_pos = full_rs
        .find("pub get_list: core::option::Option<unsafe extern \"C\"")
        .unwrap();
    assert!(ping_pos < start_pos && start_pos < list_pos);

    // GPU --no-vtable mode: no function pointers, no Vtable, no Client.
    let gpu_opts = ServiceGenOptions {
        include_vtable: false,
        include_async: true,
        selected_methods: None,
        guard_name: Some("DEMO_RADIO_GPU_H".to_owned()),
    };
    let gpu_rs = generate_service_rust(&doc, &gpu_opts).unwrap();
    let gpu_c = generate_service_c(&doc, &gpu_opts).unwrap();

    assert!(!gpu_rs.contains("extern \"C\""));
    assert!(!gpu_rs.contains("Vtable"));
    assert!(!gpu_rs.contains("Client"));
    assert!(!gpu_rs.contains("xip_abi"));
    assert!(gpu_rs.contains("pub fn radio_dispatch_fval"));
    assert!(gpu_rs.contains("pub async fn radio_dispatch_fval_async"));

    assert!(!gpu_c.contains("_vtable_t"));
    assert!(!gpu_c.contains("int32_t (*"));
    assert!(gpu_c.contains("#ifdef DEMO_RADIO_ENABLE_DISPATCH"));
    assert!(gpu_c.contains("demo_radio_dispatch_fval"));

    let temp = tempfile::tempdir().unwrap();

    // 1. Verify GPU `--no-vtable` Rust compiles under `#![no_std]`.
    let gpu_rs_file = temp.path().join("gpu_gen.rs");
    let gpu_lib_file = temp.path().join("gpu_lib.rs");
    std::fs::write(&gpu_rs_file, &gpu_rs).unwrap();
    std::fs::write(
        &gpu_lib_file,
        "#![no_std]\npub mod svc {\n    include!(\"gpu_gen.rs\");\n}\n",
    )
    .unwrap();
    compile_rust_lib(&gpu_lib_file, &temp.path().join("libgpu_gen.rlib"));

    // 2. Compile & run full Rust binary exercising Vtable, truncated Vtable, Client, sync dispatch,
    //    and static RPITIT async dispatch (via noop RawWaker).
    let full_rs_file = temp.path().join("full_gen.rs");
    let full_bin_rs = temp.path().join("rust_runner.rs");
    let full_bin_exe = temp.path().join("rust_runner");
    std::fs::write(&full_rs_file, &full_rs).unwrap();
    std::fs::write(
        &full_bin_rs,
        r#"
mod svc {
    include!("full_gen.rs");
}
use core::pin::pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use fval::wire::{Decoder, Encoder};
use svc::*;

struct DemoHandler {
    starts: u32,
}

impl RadioHandler for DemoHandler {
    fn ping(&mut self, req: &StartResp, resp: &mut StartResp) -> Result<(), i32> {
        resp.started = req.started;
        resp.rssi = req.rssi - 1;
        Ok(())
    }
    fn start(&mut self, req: &StartReq, resp: &mut StartResp) -> Result<(), i32> {
        self.starts += 1;
        assert_eq!(req.channel, 37);
        assert_eq!(req.mode, MODE_MODE_ON);
        assert_eq!(req.mac, [1, 2, 3, 4, 5, 6]);
        resp.started = true;
        resp.rssi = -42;
        Ok(())
    }
    fn get_list(&mut self, req_wire: &[u8], resp_out: &mut [u8]) -> Result<usize, i32> {
        let mut dec = Decoder::new(req_wire);
        dec.begin_tagged_or_map().unwrap();
        assert_eq!(dec.u64().unwrap(), 1);
        dec.consume_break();
        let mut enc = Encoder::from_slice(resp_out);
        enc.begin_tagged().unwrap();
        enc.u64(1).unwrap();
        enc.begin_list().unwrap();
        enc.bytes(b"alpha").unwrap();
        enc.end().unwrap();
        enc.end().unwrap();
        Ok(enc.len())
    }
}

impl RadioAsyncHandler for DemoHandler {
    async fn ping(&mut self, req: StartResp) -> Result<StartResp, i32> {
        Ok(StartResp { started: req.started, rssi: req.rssi - 1 })
    }
    async fn start(&mut self, req: StartReq) -> Result<StartResp, i32> {
        let mut resp = StartResp::init();
        RadioHandler::start(self, &req, &mut resp)?;
        Ok(resp)
    }
    async fn get_list(&mut self, req_wire: &[u8], resp_out: &mut [u8]) -> Result<usize, i32> {
        RadioHandler::get_list(self, req_wire, resp_out)
    }
}

fn noop_waker() -> Waker {
    unsafe fn clone(p: *const ()) -> RawWaker { RawWaker::new(p, &VTABLE) }
    unsafe fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
}

fn main() {
    let mut h = DemoHandler { starts: 0 };
    let vt = RadioVtable::for_handler::<DemoHandler>();
    let client = unsafe { RadioClient::from_raw((&mut h as *mut DemoHandler).cast(), &vt) };

    let mut req = StartReq::init();
    req.channel = 37;
    req.mode = MODE_MODE_ON;
    req.mac = [1, 2, 3, 4, 5, 6];
    let mut resp = StartResp::init();
    client.start(&req, &mut resp).unwrap();
    assert!(resp.started);
    assert_eq!(resp.rssi, -42);

    // Truncated older C/Rust vtable: omit `get_list`, keep `ping` & `start`.
    let mut trunc_vt = vt;
    trunc_vt.size = core::mem::offset_of!(RadioVtable, get_list) as u32;
    let trunc_client = unsafe { RadioClient::from_raw((&mut h as *mut DemoHandler).cast(), &trunc_vt) };
    let mut resp2 = StartResp::init();
    trunc_client.start(&req, &mut resp2).unwrap();
    let mut raw_resp = [0u8; 64];
    assert_eq!(trunc_client.get_list(&[], &mut raw_resp), Err(ERR_UNSUPPORTED));

    // Sync dispatch over FVal wire
    let mut req_wire = [0u8; 64];
    let n_req = req.encode_fval(&mut req_wire).unwrap();
    let mut resp_wire = [0u8; 64];
    let n_resp = radio_dispatch_fval(&mut h, RADIO_M_START, &req_wire[..n_req], &mut resp_wire).unwrap();
    let decoded_resp = StartResp::decode_fval(&resp_wire[..n_resp]).unwrap();
    assert!(decoded_resp.started);
    assert_eq!(decoded_resp.rssi, -42);

    // Dynamic RawWire method via dispatch
    let mut enc = Encoder::from_slice(&mut req_wire);
    enc.begin_tagged().unwrap();
    enc.u64(1).unwrap();
    enc.begin_list().unwrap();
    enc.end().unwrap();
    enc.end().unwrap();
    let len_req = enc.len();
    let len_resp = radio_dispatch_fval(&mut h, RADIO_M_GET_LIST, &req_wire[..len_req], &mut resp_wire).unwrap();
    let mut dec = Decoder::new(&resp_wire[..len_resp]);
    dec.begin_tagged_or_map().unwrap();
    assert_eq!(dec.u64().unwrap(), 1);
    dec.begin_list().unwrap();
    assert_eq!(dec.bytes().unwrap(), b"alpha");
    dec.consume_break();
    dec.consume_break();

    assert_eq!(radio_dispatch_fval(&mut h, 999, &[], &mut resp_wire), Err(ERR_UNSUPPORTED));

    // Async static dispatch polled directly with noop waker
    let req_n = req.encode_fval(&mut req_wire).unwrap();
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let async_n = {
        let fut = pin!(radio_dispatch_fval_async(&mut h, RADIO_M_START, &req_wire[..req_n], &mut resp_wire));
        match fut.poll(&mut cx) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("unexpected async poll: {other:?}"),
        }
    };
    let r = StartResp::decode_fval(&resp_wire[..async_n]).unwrap();
    assert!(r.started);
    assert_eq!(r.rssi, -42);
    assert_eq!(h.starts, 4);
}
"#,
    )
    .unwrap();
    let (deps_dir, fval_rlib, triple) = find_fval_rlib();
    let mut rustc_cmd = Command::new("rustc");
    rustc_cmd.args(["--edition", "2024", "--crate-type", "bin"]);
    if let Some(t) = &triple {
        rustc_cmd.args(["--target", t]);
    }
    let rustc_bin = rustc_cmd
        .args([
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("fval={}", fval_rlib.display()),
            "-o",
        ])
        .arg(&full_bin_exe)
        .arg(&full_bin_rs)
        .output()
        .expect("compile full rust runner");
    assert!(
        rustc_bin.status.success(),
        "rustc runner compile failed:\nstderr:\n{}",
        String::from_utf8_lossy(&rustc_bin.stderr)
    );
    let rust_run = Command::new(&full_bin_exe).output().expect("run rust binary");
    assert!(
        rust_run.status.success(),
        "rust runner failed:\nstderr:\n{}",
        String::from_utf8_lossy(&rust_run.stderr)
    );

    // 3. Compile & run C99 full mode harness (vtable + truncated size check + vtable dispatch + static dispatch).
    let cc = find_cc();
    let full_h = temp.path().join("demo_radio.h");
    let c_full_src = temp.path().join("c_full.c");
    let c_full_exe = temp.path().join("c_full");
    let c_wire_out = temp.path().join("c_resp.bin");
    std::fs::write(&full_h, &full_c).unwrap();
    std::fs::write(
        &c_full_src,
        r#"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define DEMO_RADIO_ENABLE_DISPATCH
#include "demo_radio.h"

typedef struct {
    int calls;
} demo_state_t;

int32_t demo_radio_on_ping(void *ctx, const demo_start_resp_t *req, demo_start_resp_t *resp) {
    (void)ctx;
    resp->started = req->started;
    resp->rssi = req->rssi - 1;
    return FVAL_OK;
}

int32_t demo_radio_on_start(void *ctx, const demo_start_req_t *req, demo_start_resp_t *resp) {
    demo_state_t *st = (demo_state_t *)ctx;
    st->calls += 1;
    assert(req->channel == 37U);
    assert(req->mode == DEMO_MODE_MODE_ON);
    resp->started = true;
    resp->rssi = -55;
    return FVAL_OK;
}

int32_t demo_radio_on_get_list(
    void *ctx,
    const uint8_t *req_buf,
    size_t req_len,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *resp_len
) {
    (void)ctx; (void)req_buf; (void)req_len;
    if (resp_cap < 2U) return FVAL_ERR_SIZE;
    resp_buf[0] = FVAL_C_OP_TAGGED;
    resp_buf[1] = FVAL_C_OP_BREAK;
    *resp_len = 2U;
    return FVAL_OK;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    demo_state_t st = {0};
    demo_radio_vtable_t vt = {
        .version = DEMO_RADIO_VTABLE_VERSION,
        .size = (uint32_t)sizeof(demo_radio_vtable_t),
        .ping = demo_radio_on_ping,
        .start = demo_radio_on_start,
        .get_list = demo_radio_on_get_list,
    };

    demo_start_req_t req;
    demo_start_req_init(&req);
    req.channel = 37U;
    req.mode = DEMO_MODE_MODE_ON;
    for (size_t i = 0; i < 6; ++i) req.mac[i] = (uint8_t)(i + 1U);

    demo_start_resp_t resp;
    demo_start_resp_init(&resp);
    assert(demo_radio_call_start(&vt, &st, &req, &resp) == FVAL_OK);
    assert(resp.started && resp.rssi == -55);

    demo_radio_vtable_t trunc_vt = vt;
    trunc_vt.size = (uint32_t)offsetof(demo_radio_vtable_t, get_list);
    uint8_t tmp[16];
    size_t tmp_n = 0;
    assert(demo_radio_call_start(&trunc_vt, &st, &req, &resp) == FVAL_OK);
    assert(demo_radio_call_get_list(&trunc_vt, &st, NULL, 0, tmp, sizeof(tmp), &tmp_n) == FVAL_ERR_UNSUPPORTED);

    uint8_t req_wire[64];
    size_t req_n = 0;
    assert(demo_start_req_encode_fval(&req, req_wire, sizeof(req_wire), &req_n) == 0);

    uint8_t resp_wire[64];
    size_t resp_n = 0;
    assert(demo_radio_dispatch_vtable_fval(
        &vt, &st, DEMO_RADIO_M_START, req_wire, req_n, resp_wire, sizeof(resp_wire), &resp_n) == FVAL_OK);

    uint8_t resp_static[64];
    size_t resp_static_n = 0;
    assert(demo_radio_dispatch_fval(
        &st, DEMO_RADIO_M_START, req_wire, req_n, resp_static, sizeof(resp_static), &resp_static_n) == FVAL_OK);
    assert(resp_static_n == resp_n);
    assert(memcmp(resp_wire, resp_static, resp_n) == 0);
    assert(st.calls == 4);

    FILE *f = fopen(argv[1], "wb");
    assert(f != NULL);
    assert(fwrite(resp_static, 1, resp_static_n, f) == resp_static_n);
    fclose(f);
    return 0;
}
"#,
    )
    .unwrap();
    let cc_full = Command::new(cc)
        .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic", "-I"])
        .arg(temp.path())
        .arg(&c_full_src)
        .arg("-o")
        .arg(&c_full_exe)
        .output()
        .expect("compile C99 full harness");
    assert!(
        cc_full.status.success(),
        "C99 full harness compile failed:\nstderr:\n{}",
        String::from_utf8_lossy(&cc_full.stderr)
    );
    let c_full_run = Command::new(&c_full_exe).arg(&c_wire_out).output().unwrap();
    assert!(
        c_full_run.status.success(),
        "C99 full harness failed:\nstderr:\n{}",
        String::from_utf8_lossy(&c_full_run.stderr)
    );
    let c_resp_bytes = std::fs::read(&c_wire_out).unwrap();
    let mut dec = fval::wire::Decoder::new(&c_resp_bytes);
    dec.begin_tagged_or_map().unwrap();
    assert_eq!(dec.u64().unwrap(), 1);
    assert!(dec.bool().unwrap());
    assert_eq!(dec.u64().unwrap(), 2);
    assert_eq!(dec.i64().unwrap(), -55);
    dec.consume_break();
    assert!(dec.is_finished());

    // 4. Compile & run C99 GPU `--no-vtable` mode with typed CTX_T + HANDLERS_STATIC.
    let gpu_h = temp.path().join("demo_radio_gpu.h");
    let c_gpu_src = temp.path().join("c_gpu.c");
    let c_gpu_exe = temp.path().join("c_gpu");
    std::fs::write(&gpu_h, &gpu_c).unwrap();
    std::fs::write(
        &c_gpu_src,
        r#"
#include <assert.h>
typedef struct gpu_ctx { int hits; } gpu_ctx_t;
#define DEMO_RADIO_CTX_T gpu_ctx_t *
#define DEMO_RADIO_HANDLERS_STATIC
#define DEMO_RADIO_ENABLE_DISPATCH
#include "demo_radio_gpu.h"

static inline int32_t demo_radio_on_ping(gpu_ctx_t *ctx, const demo_start_resp_t *req, demo_start_resp_t *resp) {
    ctx->hits += 1;
    resp->started = req->started;
    resp->rssi = req->rssi;
    return FVAL_OK;
}
static inline int32_t demo_radio_on_start(gpu_ctx_t *ctx, const demo_start_req_t *req, demo_start_resp_t *resp) {
    ctx->hits += 1;
    resp->started = (req->channel > 0);
    resp->rssi = -33;
    return FVAL_OK;
}
static inline int32_t demo_radio_on_get_list(
    gpu_ctx_t *ctx, const uint8_t *req_buf, size_t req_len,
    uint8_t *resp_buf, size_t resp_cap, size_t *resp_len
) {
    (void)ctx; (void)req_buf; (void)req_len; (void)resp_buf; (void)resp_cap; (void)resp_len;
    return FVAL_ERR_UNSUPPORTED;
}

int main(void) {
    gpu_ctx_t ctx = {0};
    demo_start_req_t req;
    demo_start_req_init(&req);
    req.channel = 12U;
    uint8_t req_wire[64], resp_wire[64];
    size_t req_n = 0, resp_n = 0;
    assert(demo_start_req_encode_fval(&req, req_wire, sizeof(req_wire), &req_n) == 0);
    assert(demo_radio_dispatch_fval(&ctx, DEMO_RADIO_M_START, req_wire, req_n, resp_wire, sizeof(resp_wire), &resp_n) == FVAL_OK);
    assert(ctx.hits == 1);
    assert(demo_radio_dispatch_fval(&ctx, 777U, req_wire, req_n, resp_wire, sizeof(resp_wire), &resp_n) == FVAL_ERR_UNSUPPORTED);
    return 0;
}
"#,
    )
    .unwrap();
    let cc_gpu = Command::new(cc)
        .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic", "-I"])
        .arg(temp.path())
        .arg(&c_gpu_src)
        .arg("-o")
        .arg(&c_gpu_exe)
        .output()
        .expect("compile C99 GPU harness");
    assert!(
        cc_gpu.status.success(),
        "C99 GPU harness compile failed:\nstderr:\n{}",
        String::from_utf8_lossy(&cc_gpu.stderr)
    );
    let c_gpu_run = Command::new(&c_gpu_exe).output().unwrap();
    assert!(c_gpu_run.status.success());
}

#[test]
fn inline_shapes_auto_ids_and_validation_errors() {
    let mut doc = SchemaDoc {
        format: fval_schema::api_schema::SCHEMA_FORMAT.to_owned(),
        package: Some("demo.inline".to_owned()),
        version: Some("1".to_owned()),
        methods: vec![
            MethodDef {
                name: "ctl.reset".to_owned(),
                component: "ctl".to_owned(),
                component_index: Some(3),
                method: "reset".to_owned(),
                doc: Some("Reset controller.".to_owned()),
                summary: "Reset controller.".to_owned(),
                ..Default::default()
            },
            MethodDef {
                name: "ctl.set_gain".to_owned(),
                component: "ctl".to_owned(),
                component_index: Some(3),
                method: "set_gain".to_owned(),
                summary: "Set TX gain.".to_owned(),
                request: ShapeDef {
                    fields: vec![FieldDef {
                        name: "db".to_owned(),
                        tag: 1,
                        field_type: "i8".to_owned(),
                        required: true,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let opts = ServiceGenOptions::default();
    let rs = generate_service_rust(&doc, &opts).unwrap();
    assert!(rs.contains("pub const CTL_M_RESET: u32 = 1;"));
    assert!(rs.contains("pub const CTL_M_SET_GAIN: u32 = 2;"));
    assert!(rs.contains("pub struct CtlSetGainRequest"));
    assert!(rs.contains("fn reset(&mut self) -> core::result::Result<(), i32>;"));

    // Reject method_id = 0
    doc.methods[0].index = Some(0);
    assert!(generate_service_rust(&doc, &opts).is_err());

    // Reject duplicate method_id
    doc.methods[0].index = Some(7);
    doc.methods[1].index = Some(7);
    assert!(generate_service_c(&doc, &opts).is_err());
}

#[test]
fn cli_generates_compiling_services_from_proto_fixtures() {
    let data_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let radio_proto = data_dir.join("radio_svc.proto");
    let sensor_proto = data_dir.join("sensor_svc.proto");
    assert!(
        radio_proto.is_file(),
        "missing test fixture {}",
        radio_proto.display()
    );
    assert!(
        sensor_proto.is_file(),
        "missing test fixture {}",
        sensor_proto.display()
    );

    let bin = env!("CARGO_BIN_EXE_fval-gen");
    let temp = tempfile::tempdir().unwrap();
    let cc = find_cc();

    for (name, c_macro_prefix, proto) in [
        ("radio", "DEMO_RADIO", radio_proto.as_path()),
        ("sensor", "DEMO_SENSOR", sensor_proto.as_path()),
    ] {
        let rs_out = temp.path().join(format!("{name}_svc.rs"));
        let h_out = temp.path().join(format!("{name}_svc.h"));
        let out = Command::new(bin)
            .args([
                "--proto",
                proto.to_str().unwrap(),
                "--out-service-rust",
                rs_out.to_str().unwrap(),
                "--out-service-c",
                h_out.to_str().unwrap(),
            ])
            .output()
            .expect("run fval-gen CLI");
        assert!(
            out.status.success(),
            "CLI failed for {name}:\nstderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let rs_text = std::fs::read_to_string(&rs_out).unwrap();
        assert!(!rs_text.contains("xip_abi"));
        assert!(!rs_text.contains("std::"));

        // Verify generated Rust compiles cleanly under #![no_std].
        let lib_rs = temp.path().join(format!("{name}_lib.rs"));
        std::fs::write(
            &lib_rs,
            format!("#![no_std]\npub mod svc {{\n    include!(\"{name}_svc.rs\");\n}}\n"),
        )
        .unwrap();
        compile_rust_lib(&lib_rs, &temp.path().join(format!("lib{name}_svc.rlib")));

        // Verify generated C99 header compiles cleanly with strict warnings + dispatch enabled.
        let c_file = temp.path().join(format!("{name}_check.c"));
        let obj_file = temp.path().join(format!("{name}_check.o"));
        std::fs::write(
            &c_file,
            format!(
                "#define {c_macro_prefix}_ENABLE_DISPATCH\n#include \"{name}_svc.h\"\nint {name}_ok(void) {{ return 0; }}\n"
            ),
        )
        .unwrap();
        let cc_out = Command::new(cc)
            .args([
                "-std=c99",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pedantic",
                "-c",
                "-I",
            ])
            .arg(temp.path())
            .arg(&c_file)
            .arg("-o")
            .arg(&obj_file)
            .output()
            .unwrap();
        assert!(
            cc_out.status.success(),
            "C99 compile failed for {name}:\nstderr:\n{}",
            String::from_utf8_lossy(&cc_out.stderr)
        );
    }

    // Verify --no-vtable and --methods filters via CLI.
    let gpu_radio_rs = temp.path().join("radio_gpu.rs");
    let gpu_radio_h = temp.path().join("radio_gpu.h");
    let gpu_cmd = Command::new(bin)
        .args([
            "--proto",
            radio_proto.to_str().unwrap(),
            "--no-vtable",
            "--no-async",
            "--methods",
            "start,stop",
            "--out-service-rust",
            gpu_radio_rs.to_str().unwrap(),
            "--out-service-c",
            gpu_radio_h.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        gpu_cmd.status.success(),
        "GPU CLI failed: {}",
        String::from_utf8_lossy(&gpu_cmd.stderr)
    );
    let gpu_rs_text = std::fs::read_to_string(&gpu_radio_rs).unwrap();
    let gpu_h_text = std::fs::read_to_string(&gpu_radio_h).unwrap();
    assert!(!gpu_rs_text.contains("Vtable"));
    assert!(!gpu_rs_text.contains("async fn"));
    assert!(gpu_rs_text.contains("RADIO_METHOD_COUNT: usize = 2;"));
    assert!(!gpu_h_text.contains("_vtable_t"));
    assert!(!gpu_h_text.contains("int32_t (*"));
}
