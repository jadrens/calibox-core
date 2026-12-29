use super::super::server::{Arrival, Server};
use super::super::{QuicCarrier, UdpCarrier, tls};
use super::*;
use crate::carrier::PacketCarrier;

/// What the helper printed for libcronet 154.0.8037.49 and this name.
const RECORDED: &[u8] = include_bytes!("libcronet-154.0.8037.49.bin");
const SNI: &str = "www.example.com";
const PSK: [u8; 32] = [0x42; 32];
const LIMIT: Duration = Duration::from_secs(5);

fn recorded() -> Vec<Vec<u8>> {
    let mut rest = RECORDED;
    let mut out = Vec::new();
    while let Some((len, tail)) = rest.split_first_chunk() {
        let (datagram, tail) = tail.split_at(usize::from(u16::from_be_bytes(*len)));
        out.push(datagram.to_vec());
        rest = tail;
    }
    out
}

/// Datagrams of a client, read as anyone on the path can.
fn read(datagrams: &[Vec<u8>]) -> Sample {
    Sample::read(datagrams).unwrap().unwrap()
}

/// A directory where the helper prints `output`, then stops with an error.
#[cfg(unix)]
fn installed(output: &[u8]) -> (tempfile::TempDir, Cronet) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(LIBRARY), output).unwrap();
    // It gets the library and the server name, and there is no file of that name.
    std::os::unix::fs::symlink("/bin/cat", dir.path().join(HELPER)).unwrap();
    let cronet = Cronet::in_dir(dir.path()).unwrap();
    (dir, cronet)
}

async fn udp() -> UdpCarrier {
    UdpCarrier::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
}

/// Open a connection with `samples` and send a packet each way. Returns the first flight.
async fn connect(samples: Arc<Samples>, sni: &str) -> Vec<Vec<u8>> {
    let server = Server::new(&[PSK]);
    let socket = udp().await;
    let to = socket.local_addr().unwrap();
    let client = QuicCarrier::client(udp().await, &PSK, sni, false).with_samples(samples);
    let hello = [&[0x13][..], &[b'h'; 199]].concat();
    client.send_inner(to, &hello).await.unwrap();

    let (mut buf, mut flight, mut got) = (vec![0; 65_535], Vec::new(), None);
    let mut from = None;
    while got.is_none() {
        let received = socket.inner_socket().recv_from(&mut buf);
        let (len, src) = tokio::time::timeout(LIMIT, received)
            .await
            .unwrap()
            .unwrap();
        flight.push(buf[..len].to_vec());
        from = Some(src);
        let Arrival::Ours { packet, .. } = server.accept(&mut buf[..len], src) else {
            panic!("the server does not know its client");
        };
        got = packet.map(|range| buf[range].to_vec());
    }
    assert_eq!(got.unwrap(), hello);

    let answer = [&[0x13][..], &[b'a'; 149]].concat();
    for datagram in server.open_with(from.unwrap(), &answer) {
        socket.send_inner(from.unwrap(), &datagram).await.unwrap();
    }
    let received = client.recv_inner(&mut buf);
    let (len, _) = tokio::time::timeout(LIMIT, received)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[..len], answer);
    flight
}

/// `flight` differs from `sample` in the connection ID and the ML-KEM key only.
#[cfg(unix)]
fn assert_follows(flight: &[Vec<u8>], sample: &Sample) {
    let ours = read(flight);
    assert_eq!(ours.packets.len(), sample.packets.len());
    for (a, b) in ours.packets.iter().zip(&sample.packets) {
        assert_eq!((a.number, a.number_len), (b.number, b.number_len));
        assert_eq!(a.frames(&sample.hello), b.frames(&sample.hello));
    }
    let mut same_key = ours.hello.clone();
    let at = tls::key_in_client_hello(&sample.hello).unwrap();
    assert_ne!(ours.hello[at.clone()], sample.hello[at.clone()]);
    same_key[at.clone()].copy_from_slice(&sample.hello[at]);
    assert_eq!(same_key, sample.hello);
}

#[test]
fn a_recorded_flight_is_written_back_byte_for_byte() {
    let datagrams = recorded();
    assert_eq!(datagrams.len(), 2);
    assert!(Sample::read(&datagrams[..1]).unwrap().is_none());
    let sample = read(&datagrams);
    for (packet, original) in sample.packets.iter().zip(&datagrams) {
        let dcid = &original[parse_long(original).unwrap().dcid];
        let mut datagram = Vec::new();
        InitialKeys::client(dcid).seal(
            &mut datagram,
            dcid,
            &[],
            u32::from(packet.number),
            packet.number_len,
            &packet.frames(&sample.hello),
        );
        assert_eq!(datagram, *original);
    }
}

#[test]
fn damaged_flights_are_refused() {
    let datagrams = recorded();
    for at in [0, 5, 6, 14, 15, 16, 18, 40, 1249] {
        let mut damaged = datagrams.clone();
        damaged[1][at] ^= 0x81;
        assert!(Sample::read(&damaged).is_err(), "byte {at}");
    }
    for len in 0..datagrams[0].len() {
        let mut short = datagrams.clone();
        short[1].truncate(len);
        assert!(Sample::read(&short).is_err(), "{len} bytes");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_opening_follows_the_sample() {
    let (_dir, cronet) = installed(RECORDED);
    let samples = Samples::new(cronet, SNI, LIMIT).await.unwrap();
    let flight = connect(samples, SNI).await;
    assert_eq!(flight.len(), 2);
    assert!(flight.iter().all(|datagram| datagram.len() == 1250));
    assert_follows(&flight, &read(&recorded()));
    // The first connection ID still proves who the client is.
    let dcid = &flight[0][parse_long(&flight[0]).unwrap().dcid];
    let proof = super::super::proof::Proof::new(&PSK);
    assert!(
        proof
            .read(dcid, super::super::proof::Ticks::now())
            .is_some()
    );
}

/// Any datagram of the first flight may get lost. The repetition brings all of the ClientHello.
#[cfg(unix)]
#[tokio::test]
async fn a_lost_datagram_is_repeated() {
    use super::super::client::Client;

    let (_dir, cronet) = installed(RECORDED);
    let home = std::net::IpAddr::from([192, 0, 2, 1]);
    let src = "10.0.0.1:4000".parse().unwrap();
    let hello = [&[0x13][..], &[b'h'; 199]].concat();
    for lost in 0..2 {
        let samples = Samples::new(cronet.clone(), SNI, LIMIT).await.unwrap();
        let mut client = Client::new(&PSK, SNI, false);
        client.use_samples(samples);
        let server = Server::new(&[PSK]);
        let start = crate::clock::Instant::now();
        let mut first = client.open_with(home, &hello, start);
        assert_eq!(first.len(), 2);
        first.remove(lost);
        let second = client.open_with(home, &hello, start + Duration::from_millis(200));
        assert_eq!(second.len(), 2);
        let mut got = Vec::new();
        for mut datagram in first.into_iter().chain(second) {
            if let Arrival::Ours {
                packet: Some(range),
                ..
            } = server.accept(&mut datagram, src)
            {
                got.push(datagram[range].to_vec());
            }
        }
        assert_eq!(got.first(), Some(&hello));
    }
}

/// A new opening waits for a sample of its own and never repeats one.
#[cfg(unix)]
#[tokio::test]
async fn starting_over_takes_a_new_sample() {
    use super::super::client::Client;

    let (_dir, cronet) = installed(RECORDED);
    let samples = Samples::new(cronet, SNI, LIMIT).await.unwrap();
    let mut client = Client::new(&PSK, SNI, false);
    client.use_samples(Arc::clone(&samples));
    let home = std::net::IpAddr::from([192, 0, 2, 1]);
    let dcid = |flight: &[Vec<u8>]| flight[0][parse_long(&flight[0]).unwrap().dcid].to_vec();
    let start = crate::clock::Instant::now();
    let first = client.open_with(home, &[0x13; 200], start);
    let later = start + Duration::from_secs(3);
    let meanwhile = client.open_with(home, &[0x13; 200], later);
    assert_eq!(dcid(&first), dcid(&meanwhile));
    tokio::time::timeout(LIMIT, async {
        while !samples.ready() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let second = client.open_with(home, &[0x13; 200], later);
    assert_ne!(dcid(&first), dcid(&second));
    assert_follows(&second, &read(&recorded()));
}

#[cfg(unix)]
#[tokio::test]
async fn a_broken_helper_gives_a_clear_error() {
    let error = |cronet: Cronet, sni: &'static str, limit| async move {
        let error = cronet.sample(sni, limit).await.err().unwrap();
        error.to_string()
    };
    let half = &RECORDED[..RECORDED.len() / 2];
    let noise = [0x04, 0xe2].repeat(5000);
    for (output, sni, expected) in [
        // `cat` complains about the missing file.
        (half, SNI, "the helper stopped: "),
        (&[][..], SNI, SNI),
        (&[0xff; 100][..], SNI, "unusual size"),
        (&noise[..], SNI, "not a QUIC v1 packet"),
        (RECORDED, "www.example.org", "another server name"),
    ] {
        let (_dir, cronet) = installed(output);
        let got = error(cronet, sni, LIMIT).await;
        assert!(got.contains(expected), "{got}");
    }

    // The helper hangs: it reads from a pipe that nobody writes to.
    let (dir, cronet) = installed(&[]);
    std::fs::remove_file(dir.path().join(LIBRARY)).unwrap();
    let pipe = std::ffi::CString::new(dir.path().join(LIBRARY).to_str().unwrap()).unwrap();
    // SAFETY: `pipe` is a valid path.
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    let got = error(cronet, SNI, Duration::from_millis(100)).await;
    assert!(got.contains("in time"), "{got}");
}

#[test]
fn both_files_have_to_be_there() {
    let dir = tempfile::tempdir().unwrap();
    for missing in [HELPER, LIBRARY] {
        let error = Cronet::in_dir(dir.path()).err().unwrap().to_string();
        assert!(error.contains(missing), "{error}");
        std::fs::write(dir.path().join(missing), "").unwrap();
    }
    assert!(Cronet::in_dir(dir.path()).is_ok());
}

/// Needs a directory with the helper and libcronet.
#[tokio::test]
#[ignore = "needs libcronet in CALIBOX_CRONET_DIR"]
async fn libcronet_opens_real_connections() {
    let dir = std::env::var_os("CALIBOX_CRONET_DIR").expect("CALIBOX_CRONET_DIR");
    let cronet = Cronet::in_dir(Path::new(&dir)).unwrap();
    let mut hellos = std::collections::HashSet::new();
    for sni in [SNI, "WWW.Example.org", "a.example"] {
        for _ in 0..5 {
            let samples = Samples::new(cronet.clone(), sni, LIMIT).await.unwrap();
            let flight = connect(samples, sni).await;
            let hello = read(&flight).hello;
            let (name, _) = tls::read_client_hello(&hello).unwrap();
            assert!(name.eq_ignore_ascii_case(sni));
            // The random of the ClientHello.
            assert!(hellos.insert(hello[6..38].to_vec()));
        }
    }
}
