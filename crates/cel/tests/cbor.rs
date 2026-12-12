use fval::compat::{Item, Reader, Writer, get_int, get_text};
use fval::wire::op;

#[test]
fn integer_boundaries_and_minimal_heads() {
    for value in [0, 59, 60, 255, 256, 65535, 65536, u32::MAX as u64, u64::MAX] {
        let mut buf = [0; 16];
        let mut writer = Writer::new(&mut buf);
        writer.uint(value);
        let bytes = writer.finish().unwrap();
        let item = Reader::new(bytes).next().unwrap();
        assert_eq!(item, Item::Uint(value));
        assert_eq!(item.as_uint(), Some(value));
        assert_eq!(item.as_int(), i64::try_from(value).ok());
        for n in 0..bytes.len() {
            assert_eq!(Reader::new(&bytes[..n]).next(), None);
        }
    }
    for value in [
        i64::MIN,
        -60,
        -1,
        0,
        59,
        60,
        255,
        256,
        65535,
        65536,
        u32::MAX as i64,
    ] {
        let mut buf = [0; 16];
        let mut writer = Writer::new(&mut buf);
        writer.int(value);
        let bytes = writer.finish().unwrap();
        assert_eq!(Reader::new(bytes).next().unwrap().as_int(), Some(value));
        for n in 0..bytes.len() {
            assert_eq!(Reader::new(&bytes[..n]).next(), None);
        }
    }
    assert_eq!(Reader::new(&[0xe1, 0, 1]).next(), Some(Item::Uint(256)));
}

#[test]
fn raw_text_null_and_helpers() {
    let mut buf = [0; 64];
    let mut writer = Writer::new(&mut buf);
    writer
        .begin_tagged()
        .uint(1)
        .text_raw(b"\xffx")
        .uint(2)
        .null()
        .uint(3)
        .int(i64::MIN)
        .end();
    let data = writer.finish().unwrap();
    assert_eq!(get_text(data, 1), Ok(Some(&b"\xffx"[..])));
    assert_eq!(get_int(data, 3), Ok(Some(i64::MIN)));
    assert!(data.contains(&op::NONE));
    assert_eq!(Reader::new(&[op::NONE]).next(), Some(Item::None));
    assert_eq!(
        micro_cel::validate_data(&[op::F32, 0, 0, 0, 0], 32),
        Err(micro_cel::Code::Malformed)
    );
    assert_eq!(
        Reader::new(&[0x81, 0xf7]).next(),
        Some(Item::Bytes(&[0xf7]))
    );
}

#[test]
fn malformed_and_truncated_inputs() {
    for bytes in [
        &[0xe0][..],
        &[0xe4],
        &[0xe8],
        &[0x85, b'a'],
        &[0xe1, 0],
        &[0xe7, 0, 0, 0, 0, 0, 0, 0, 0x80],
    ] {
        let mut reader = Reader::new(bytes);
        assert_eq!(reader.next(), None, "{bytes:x?}");
        assert_eq!(reader.rest(), bytes);
    }
    let nested = [op::LIST, 0x82, b'a', b'b', op::TAGGED, 1, op::NONE, op::BREAK, op::BREAK];
    for end in 0..nested.len() {
        assert!(!Reader::new(&nested[..end]).skip());
    }
    assert!(Reader::new(&nested).skip());
}

#[test]
fn deep_skip_uses_no_call_stack() {
    let thread = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(|| {
            let mut bytes = vec![op::LIST; 12_000];
            bytes.push(op::NONE);
            bytes.extend(std::iter::repeat_n(op::BREAK, 12_000));
            let mut reader = Reader::new(&bytes);
            assert!(!reader.skip());
        })
        .unwrap();
    thread.join().unwrap();
}

#[test]
fn overflow_is_sticky_for_all_write_paths() {
    for size in 0..8 {
        let mut buf = vec![0; size];
        let mut writer = Writer::new(&mut buf);
        writer.text("longer than buffer").uint(1).null().raw(&[1]);
        assert!(writer.finish().is_none());
    }
    let mut buf = [0; 1];
    let mut writer = Writer::new(&mut buf);
    writer.raw(&[1, 2]).boolean(true);
    assert!(writer.finish().is_none());
}

#[test]
fn generic_skip_accepts_extended_items_but_cel_rejects_them() {
    for bytes in [
        &[op::F32, 0, 0, 0, 0][..],
        &[op::F64, 0, 0, 0, 0, 0, 0, 0, 0],
        &[op::SET, 1, op::BREAK],
        &[op::VEC, 1, 1, 0],
    ] {
        assert!(Reader::new(bytes).skip(), "{bytes:x?}");
        assert!(micro_cel::validate_data(bytes, 32).is_err(), "{bytes:x?}");
    }
}
