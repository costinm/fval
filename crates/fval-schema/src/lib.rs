//! Canonical binary API and data schema representation (`schema.fval`).
//!
//! [`SchemaDoc`](api_schema::SchemaDoc) is encoded canonically in integer-tagged `FVal4`
//! (`fval::flat`, `fval-schema/1`) and projects cleanly to and from:
//! - JSON (`fval-schema/1` and `tools.json`)
//! - Compact [`fval::schema::Schema`] descriptors for dependency-free runtime wire conversions

pub mod api_schema;

/// Maximum accepted size (4 MiB) for an imported or cached schema artifact.
pub const MAX_SCHEMA_FILE_BYTES: usize = 4 * 1024 * 1024;

pub use api_schema::{
    ComponentDef, EnumValueDef, ErrorDef, FieldDef, MapKeyKind, MethodDef, SCHEMA_FORMAT,
    SchemaDoc, ShapeDef, TypeDef, TypeKind,
};
