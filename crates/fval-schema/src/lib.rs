//! Canonical binary API and data schema representation (`schema.fval`).
//!
//! [`SchemaDoc`](api_schema::SchemaDoc) is encoded canonically in integer-tagged `FVal4`
//! (`fval::flat`, `fval-schema/1`) and converts cleanly to and from:
//! - `.proto` text (using typed `(fval.*)` options in [`FVAL_OPTIONS_PROTO`], parsed via `protox-parse`)
//! - Binary Protobuf `FileDescriptorSet` (`.pb` / `.desc`)
//! - RFC 8949 CBOR (via `fval-convert`)
//! - JSON (`fval-schema/1` and `tools.json`)
//! - Compact [`fval::schema::Schema`] descriptors for wire payload bridging

pub mod api_schema;
pub mod proto_binary;
pub mod proto_export;
pub mod proto_import;

/// Canonical proto3 extension definitions for authoring `(fval.*)` schemas.
pub const FVAL_OPTIONS_PROTO: &str = include_str!("fval.proto");

/// Maximum accepted size (4 MiB) for an imported or cached schema artifact.
pub const MAX_SCHEMA_FILE_BYTES: usize = 4 * 1024 * 1024;

pub use api_schema::{
    ComponentDef, EnumValueDef, ErrorDef, FieldDef, MapKeyKind, MethodDef, SCHEMA_FORMAT,
    SchemaDoc, ShapeDef, TypeDef, TypeKind,
};
