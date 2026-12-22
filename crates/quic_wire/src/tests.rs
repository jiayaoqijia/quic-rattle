use crate::*;

fn hex(text: &str) -> Vec<u8> {
    let clean: Vec<u8> = text.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    clean
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

// RFC 9000, appendix A.1.
#[test]
fn varints_of_the_rfc() {
    let cases: [(&str, u64); 5] = [
        ("c2197c5eff14e88c", 151_288_809_941_952_652),
        ("9d7f3e7d", 494_878_333),
        ("7bbd", 15_293),
        ("25", 37),
        ("4025", 37),
    ];
    for (bytes, value) in cases {
        let bytes = hex(bytes);
        let (read, rest) = read_varint(&bytes).unwrap();
        assert_eq!(read, value);
        assert!(rest.is_empty());
    }
    for value in [0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, MAX_VARINT] {
        let mut out = Vec::new();
        put_varint(&mut out, value);
        assert_eq!(out.len(), varint_size(value));
        assert_eq!(read_varint(&out).unwrap().0, value);
    }
    let mut out = Vec::new();
    put_varint(&mut out, u64::MAX);
    assert_eq!(read_varint(&out).unwrap().0, MAX_VARINT);
    assert!(read_varint(&hex("c2197c")).is_none());
    assert!(read_varint(&[]).is_none());
}

// RFC 9000, appendix A.3, and A.2 for the length.
#[test]
fn packet_numbers_of_the_rfc() {
    assert_eq!(decode_number(Some(0xa82f30ea), 0x9b32, 2), 0xa82f9b32);
    assert_eq!(number_length(0xac5c02, Some(0xabe8b3)), 2);
    assert_eq!(number_length(0xace8fe, Some(0xabe8b3)), 3);
    assert_eq!(decode_number(None, 0, 1), 0);
    assert_eq!(decode_number(Some(255), 0, 1), 256);
    assert_eq!(decode_number(Some(256), 0xff, 1), 255);
    for largest in [0u64, 1, 200, 70_000, 1 << 40] {
        for step in [1u64, 2, 50, 127] {
            let number = largest + step;
            let length = number_length(number, Some(largest));
            let mask = (1u64 << (8 * length)) - 1;
            assert_eq!(decode_number(Some(largest), number & mask, length), number);
        }
    }
}

// The headers of the packets of RFC 9001, appendix A.
#[test]
fn headers_of_the_rfc() {
    let client = hex("c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11");
    let mut datagram = client.clone();
    datagram.resize(1200, 0);
    let (packet, rest) = read_packet(&datagram, 8).unwrap();
    let Packet::Protected(packet) = packet else {
        panic!("not protected");
    };
    assert_eq!(packet.kind, Kind::Initial);
    assert_eq!(packet.dcid.as_slice(), hex("8394c8f03e515708"));
    assert!(packet.scid.is_empty());
    assert!(packet.token.is_empty());
    assert_eq!(packet.number_at, 18);
    assert_eq!(packet.bytes.len(), 18 + 1182);
    assert!(rest.is_empty());

    let server = hex("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a");
    let mut datagram = server.clone();
    datagram.resize(20 + 117, 0);
    let (packet, _) = read_packet(&datagram, 8).unwrap();
    let Packet::Protected(packet) = packet else {
        panic!("not protected");
    };
    assert_eq!(packet.scid.as_slice(), hex("f067a5502a4262b5"));
    assert_eq!(packet.number_at, 18);
    assert_eq!(packet.bytes.len(), 18 + 117);

    let retry = hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
    let (packet, _) = read_packet(&retry, 8).unwrap();
    let Packet::Retry {
        dcid,
        scid,
        token,
        tag,
        body,
    } = packet
    else {
        panic!("not a retry");
    };
    assert!(dcid.is_empty());
    assert_eq!(scid.as_slice(), hex("f067a5502a4262b5"));
    assert_eq!(token, b"token");
    assert_eq!(tag.to_vec(), hex("04a265ba2eff4d829058fb3f0f2496ba"));
    assert_eq!(body.len(), retry.len() - 16);
    assert_eq!(
        retry_body(&dcid, &scid, b"token", 0x0f),
        retry[..retry.len() - 16]
    );

    let short = hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
    let (packet, _) = read_packet(&short, 0).unwrap();
    let Packet::Protected(packet) = packet else {
        panic!("not protected");
    };
    assert_eq!(packet.kind, Kind::Short);
    assert_eq!(packet.number_at, 1);
}

#[test]
fn headers_that_are_written_can_be_read() {
    let dcid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let scid = ConnectionId::new(&[9; 20]).unwrap();
    for kind in [Kind::Initial, Kind::Handshake] {
        let mut out = Vec::new();
        put_long_header(&mut out, kind, &dcid, &scid, b"abc", 77, 2, 30);
        out.extend_from_slice(&[0; 30]);
        let first = out.clone();
        out.extend_from_slice(&first);
        let (packet, rest) = read_packet(&out, 8).unwrap();
        let Packet::Protected(packet) = packet else {
            panic!("not protected");
        };
        assert_eq!(packet.kind, kind);
        assert_eq!(packet.dcid, dcid);
        assert_eq!(packet.scid, scid);
        assert_eq!(packet.bytes, &first[..]);
        assert_eq!(rest, &first[..]);
        let token: &[u8] = if kind == Kind::Initial { b"abc" } else { b"" };
        assert_eq!(packet.token, token);
    }
    let mut out = Vec::new();
    put_short_header(&mut out, true, &dcid, 0x1234, 2);
    assert_eq!(out, [0x45, 1, 2, 3, 4, 5, 6, 7, 8, 0x12, 0x34]);
    let negotiation = version_negotiation(&dcid, &scid, 0x55);
    let (packet, _) = read_packet(&negotiation, 8).unwrap();
    assert_eq!(
        packet,
        Packet::Negotiation {
            dcid: scid,
            scid: dcid,
            versions: vec![VERSION_1],
        }
    );
}

#[test]
fn bad_headers_are_refused() {
    // A connection id of 21 bytes.
    let mut bad = hex("c00000000115");
    bad.extend_from_slice(&[0; 40]);
    assert!(read_packet(&bad, 8).is_none());
    // No fixed bit.
    let mut bad = hex("8000000001088394c8f03e5157080000449e");
    bad.resize(1200, 0);
    assert!(read_packet(&bad, 8).is_none());
    // A length past the end.
    let bad = hex("c000000001088394c8f03e5157080000449e00");
    assert!(read_packet(&bad, 8).is_none());
    // Another version.
    let other = hex("c0ff00001d088394c8f03e51570800");
    let (packet, _) = read_packet(&other, 8).unwrap();
    assert!(matches!(
        packet,
        Packet::Unknown {
            version: 0xff00001d,
            ..
        }
    ));
    for size in 0..40 {
        let bytes: Vec<u8> = (0..size).map(|i| (i * 37 + 0xc1) as u8).collect();
        let _ = read_packet(&bytes, 8);
    }
}

// The payloads of RFC 9001, appendix A.2 and A.3.
#[test]
fn payloads_of_the_rfc() {
    let mut client = hex(
        "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868\
         04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578\
         616d706c652e636f6dff01000100000a00080006001d00170018001000070005\
         04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba\
         baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400\
         0d0010000e0403050306030203080408 050806002d00020101001c0002400100\
         3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000\
         75300901100f088394c8f03e51570806 048000ffff",
    );
    let crypto_length = client.len();
    client.resize(1162, 0);
    let frames = read_frames(&client).unwrap();
    assert_eq!(frames.len(), 2);
    let Frame::Crypto { offset, data } = &frames[0] else {
        panic!("no crypto");
    };
    assert_eq!(*offset, 0);
    assert_eq!(data.len(), 0xf1);
    assert_eq!(frames[1], Frame::Padding);
    let mut again = Vec::new();
    put_frame(&mut again, &frames[0]);
    assert_eq!(again, client[..crypto_length]);

    // The transport parameters in that ClientHello.
    let at = data
        .windows(4)
        .position(|w| w == [0x00, 0x39, 0x00, 0x32])
        .unwrap();
    let params = Params::decode(&data[at + 4..at + 4 + 0x32], false).unwrap();
    assert_eq!(params.initial_max_data, MAX_VARINT);
    assert_eq!(params.initial_max_stream_data_bidi_local, 0xffff);
    assert_eq!(params.initial_max_stream_data_bidi_remote, 0xffff);
    assert_eq!(params.initial_max_stream_data_uni, 0xffff);
    assert_eq!(params.initial_max_streams_bidi, 16);
    assert_eq!(params.initial_max_streams_uni, 16);
    assert_eq!(params.max_idle_timeout, 30000);
    assert_eq!(
        params.initial_scid.unwrap().as_slice(),
        hex("8394c8f03e515708")
    );
    // A client may not send what only servers send.
    let mut with_token = data[at + 4..at + 4 + 0x32].to_vec();
    with_token.extend_from_slice(&[0x02, 0x10]);
    with_token.extend_from_slice(&[7; 16]);
    assert!(Params::decode(&with_token, false).is_none());
    assert!(Params::decode(&with_token, true).is_some());

    let server = hex(
        "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739\
         88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94\
         0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00\
         020304",
    );
    let frames = read_frames(&server).unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(
        frames[0],
        Frame::Ack(Ack {
            ranges: vec![(0, 0)],
            delay: 0,
            ecn: None,
        })
    );
    let mut again = Vec::new();
    for frame in &frames {
        put_frame(&mut again, frame);
    }
    assert_eq!(again, server);
}

#[test]
fn frames_go_back_and_forth() {
    let id = ConnectionId::new(&[4; 8]).unwrap();
    let frames = vec![
        Frame::Ping,
        Frame::Ack(Ack {
            ranges: vec![(90, 100), (50, 80), (0, 10)],
            delay: 1234,
            ecn: Some((1, 2, 3)),
        }),
        Frame::ResetStream {
            id: 4,
            code: 7,
            final_size: 1 << 40,
        },
        Frame::StopSending { id: 8, code: 9 },
        Frame::Crypto {
            offset: 1000,
            data: vec![1, 2, 3],
        },
        Frame::NewToken(vec![5; 30]),
        Frame::Stream {
            id: 12,
            offset: 0,
            data: vec![],
            fin: true,
        },
        Frame::Stream {
            id: 1 << 50,
            offset: 77,
            data: vec![9; 2000],
            fin: false,
        },
        Frame::MaxData(1 << 20),
        Frame::MaxStreamData { id: 0, most: 5 },
        Frame::MaxStreams {
            bidi: true,
            most: 100,
        },
        Frame::MaxStreams {
            bidi: false,
            most: 3,
        },
        Frame::DataBlocked(17),
        Frame::StreamDataBlocked { id: 4, limit: 1 },
        Frame::StreamsBlocked {
            bidi: false,
            limit: 0,
        },
        Frame::NewConnectionId {
            sequence: 3,
            retire_prior_to: 1,
            id,
            reset_token: [6; 16],
        },
        Frame::RetireConnectionId(2),
        Frame::PathChallenge([1; 8]),
        Frame::PathResponse([2; 8]),
        Frame::Close {
            code: 0x10a,
            frame: Some(6),
            reason: b"no".to_vec(),
        },
        Frame::Close {
            code: 0,
            frame: None,
            reason: vec![],
        },
        Frame::HandshakeDone,
        Frame::Padding,
    ];
    let mut out = Vec::new();
    for frame in &frames {
        put_frame(&mut out, frame);
    }
    out.extend_from_slice(&[0; 10]);
    assert_eq!(read_frames(&out).unwrap(), frames);
}

#[test]
fn bad_frames_are_refused() {
    // An ACK range below zero.
    assert_eq!(read_frames(&[0x02, 5, 0, 0, 6]), Err(BadFrame(0x02)));
    assert_eq!(read_frames(&[0x02, 5, 0, 1, 2, 2, 0]), Err(BadFrame(0x02)));
    // A type in two bytes that fits in one.
    assert_eq!(read_frames(&[0x40, 0x01]), Err(BadFrame(0x01)));
    // An unknown type.
    assert_eq!(read_frames(&[0x21]), Err(BadFrame(0x21)));
    // A stream frame that ends too early.
    assert_eq!(read_frames(&[0x0a, 0, 5, 1]), Err(BadFrame(0x0a)));
    // A NEW_CONNECTION_ID that retires itself.
    assert_eq!(
        read_frames(&[
            0x18, 1, 2, 1, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ]),
        Err(BadFrame(0x18))
    );
    assert!(read_frames(&[]).is_err());
    // A stream frame without a length goes to the end of the packet.
    assert_eq!(
        read_frames(&[0x08, 4, 1, 2, 3]).unwrap(),
        vec![Frame::Stream {
            id: 4,
            offset: 0,
            data: vec![1, 2, 3],
            fin: false
        }]
    );
    // Very many ranges are read, and only some kept.
    let mut many = vec![0x02];
    put_varint(&mut many, 100_000);
    many.push(0);
    put_varint(&mut many, 200);
    many.push(0);
    for _ in 0..200 {
        many.push(0);
        many.push(0);
    }
    let frames = read_frames(&many).unwrap();
    let Frame::Ack(ack) = &frames[0] else {
        panic!("no ack");
    };
    assert_eq!(ack.ranges.len(), MOST_ACK_RANGES);
    assert_eq!(ack.largest(), 100_000);
}

#[test]
fn params_go_back_and_forth() {
    let mut params = Params::new();
    params.original_dcid = ConnectionId::new(&[1; 8]);
    params.max_idle_timeout = 30_000;
    params.stateless_reset_token = Some([3; 16]);
    params.max_udp_payload_size = 1452;
    params.initial_max_data = 1 << 24;
    params.initial_max_stream_data_bidi_local = 1 << 20;
    params.initial_max_stream_data_bidi_remote = 1 << 20;
    params.initial_max_streams_bidi = 256;
    params.ack_delay_exponent = 4;
    params.max_ack_delay = 20;
    params.disable_active_migration = true;
    params.active_connection_id_limit = 4;
    params.initial_scid = ConnectionId::new(&[2; 8]);
    params.retry_scid = ConnectionId::new(&[]);
    assert_eq!(Params::decode(&params.encode(), true), Some(params.clone()));
    assert_eq!(Params::decode(&params.encode(), false), None);
    // A parameter twice.
    let mut twice = params.encode();
    twice.extend_from_slice(&[0x01, 0x01, 0x05]);
    assert_eq!(Params::decode(&twice, true), None);
    // Unknown and reserved ones are skipped.
    let mut unknown = params.encode();
    unknown.extend_from_slice(&[0x40, 0x1b, 0x02, 0xaa, 0xbb]);
    assert_eq!(Params::decode(&unknown, true), Some(params.clone()));
    // Values out of range.
    let mut small = Params::new();
    small.max_udp_payload_size = 1199;
    assert_eq!(Params::decode(&small.encode(), true), None);
    let mut limit = Params::new();
    limit.active_connection_id_limit = 1;
    assert_eq!(Params::decode(&limit.encode(), true), None);
}
