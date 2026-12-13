//! Export a canonical [`SchemaDoc`] to a binary Protobuf `google.protobuf.FileDescriptorSet`.

use anyhow::{Context, Result};
use prost::Message;
use prost_types::FileDescriptorSet;

use fval_schema::api_schema::SchemaDoc;

/// Encode `doc` as a binary `google.protobuf.FileDescriptorSet` containing one `FileDescriptorProto`.
///
/// Renders canonical `syntax = "proto3";` source via [`crate::proto_export::schema_doc_to_proto`],
/// compiles it to a `FileDescriptorProto` in pure Rust via `protox_parse`, and encodes the
/// enclosing `FileDescriptorSet` wire bytes.
pub fn schema_doc_to_descriptor_set(doc: &SchemaDoc, file_name: &str) -> Result<Vec<u8>> {
    let proto_src = crate::proto_export::schema_doc_to_proto(doc);
    let mut fdp = protox_parse::parse(file_name, &proto_src)
        .with_context(|| format!("compile generated proto for {file_name}"))?;
    if fdp.name.as_deref().unwrap_or_default().is_empty() {
        fdp.name = Some(file_name.to_owned());
    }
    let fds = FileDescriptorSet { file: vec![fdp] };
    Ok(fds.encode_to_vec())
}
