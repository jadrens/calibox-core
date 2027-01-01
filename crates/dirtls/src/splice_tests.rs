use crate::{
    hello::{ECH, Hello, SNI, sni},
    splice::{CHROME, EchLimit, EchOverflow, Identity, Masked, Member, Opened, Sealed},
    upgrade_tests::client_hello_with,
};
use anyhow::{Result, bail};
use rand::rngs::OsRng;
use std::collections::HashMap;
use x25519_dalek::{PublicKey, StaticSecret};

const NAME: &str = "origin.example";

struct Pair {
    identity: Identity,
    private: StaticSecret,
    members: HashMap<[u8; 2], Member>,
}

fn random_id() -> String {
    uuid::Uuid::from_bytes(rand::random()).to_string()
}

impl Pair {
    fn new() -> Result<Self> {
        let identity = Identity::new("cover.example".into(), random_id(), random_id())?;
        let members = HashMap::from([(identity.user, identity.member(7))]);
        Ok(Self {
            identity,
            private: StaticSecret::random_from_rng(OsRng),
            members,
        })
    }

    fn mask(&self, hello: &[u8], host: &str, port: u16, limit: EchLimit) -> Result<Masked> {
        let server = PublicKey::from(&self.private);
        self.identity.mask(hello, host, port, &server, limit)
    }

    fn seal(&self, hello: &[u8], host: &str, port: u16) -> Result<Sealed> {
        match self.mask(hello, host, port, EchLimit::default())? {
            Masked::Splice(sealed) => Ok(*sealed),
            Masked::Reality(size) => bail!("needs REALITY with {size:?}"),
        }
    }

    fn open(&self, record: &[u8]) -> Result<Opened> {
        self.identity.open(record, &self.private, &self.members)
    }
}

/// An application's ClientHello with this ECH payload size and server name.
fn hello(ech: Option<usize>, name: Option<&str>) -> Result<Vec<u8>> {
    let mut hello = Hello::parse(&client_hello_with(ech)?)?;
    if ech.is_none() {
        hello.extensions.retain(|(kind, _)| *kind != ECH);
    }
    match name {
        Some(name) => hello.replace(SNI, sni(name)),
        None => hello.extensions.retain(|(kind, _)| *kind != SNI),
    }
    Ok(hello.encode()?.0)
}

fn payload(record: &[u8]) -> Result<usize> {
    let hello = Hello::parse(record)?;
    let ext = &hello.extensions[hello.find(ECH).unwrap()].1;
    assert_eq!(ext[..5], [0, 0, 1, 0, 1]);
    Ok(ext.len() - 42)
}

#[test]
fn every_target_arrives_with_the_original_hello() -> Result<()> {
    let pair = Pair::new()?;
    for ech in [Some(144), Some(176), Some(208), None] {
        for (host, name) in [
            (NAME, Some(NAME)),
            ("192.0.2.7", None),
            ("192.0.2.7", Some(NAME)),
            ("2001:db8::7", None),
            ("2001:db8::7", Some("a.com")),
        ] {
            for port in [443, 8443] {
                let hello = hello(ech, name)?;
                let sealed = match pair.seal(&hello, host, port) {
                    Ok(sealed) => sealed,
                    // An IPv6 address, a port and a name are too much for 32 bytes.
                    Err(_) if ech.is_some() && host.contains(':') && name.is_some() => continue,
                    Err(error) => return Err(error),
                };
                match ech {
                    Some(size) => assert_eq!(payload(&sealed.record)?, size + 32),
                    None => assert!(CHROME.contains(&payload(&sealed.record)?)),
                }
                let parsed = Hello::parse(&sealed.record)?;
                let cover = &parsed.extensions[parsed.find(SNI).unwrap()].1;
                assert_eq!(*cover, sni("cover.example"));
                let opened = pair.open(&sealed.record)?;
                assert!(opened.original == hello, "{host} {name:?}");
                assert_eq!((&*opened.host, opened.port), (host, port));
                assert_eq!(opened.user, 7);
                assert_eq!(opened.upgrade.tag, sealed.upgrade.tag);
                assert_eq!(opened.upgrade.vision, sealed.upgrade.vision);
            }
        }
    }
    Ok(())
}

#[test]
fn a_changed_or_foreign_hello_is_refused() -> Result<()> {
    let pair = Pair::new()?;
    let stranger = Pair::new()?;
    for ech in [Some(144), None] {
        let hello = hello(ech, Some(NAME))?;
        let sealed = pair.seal(&hello, NAME, 443)?.record;
        for at in (11..sealed.len()).step_by(7) {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(pair.open(&changed).is_err(), "byte {at}");
        }
        assert!(stranger.open(&sealed).is_err());
        let other_server = StaticSecret::random_from_rng(OsRng);
        let opened = pair.identity.open(&sealed, &other_server, &pair.members);
        assert!(opened.is_err());
        // Two connections never look alike or share their keys.
        let again = pair.seal(&hello, NAME, 443)?;
        if ech.is_none() {
            assert_ne!(again.record, sealed);
        }
    }
    for _ in 0..200 {
        assert!(
            pair.open(&hello(Some(176), Some("cover.example"))?)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn users_of_one_secret_cannot_pose_as_each_other() -> Result<()> {
    let secret = random_id();
    let user = |id| Identity::new("cover.example".into(), secret.clone(), id);
    let (one, two) = (user(random_id())?, user(random_id())?);
    let private = StaticSecret::random_from_rng(OsRng);
    let hello = hello(Some(144), Some(NAME))?;
    let server = PublicKey::from(&private);
    let Masked::Splice(sealed) = one.mask(&hello, NAME, 443, &server, EchLimit::default())? else {
        bail!("not spliced")
    };
    let members = HashMap::from([(one.user, one.member(1)), (two.user, two.member(2))]);
    assert_eq!(two.open(&sealed.record, &private, &members)?.user, 1);
    let posing = HashMap::from([(one.user, two.member(1))]);
    assert!(one.open(&sealed.record, &private, &posing).is_err());
    Ok(())
}

#[test]
fn large_payloads_follow_the_limit() -> Result<()> {
    let pair = Pair::new()?;
    let long = format!("{}.example", "q7x".repeat(20));
    let limit = |max, overflow| EchLimit { max, overflow };
    let chrome = limit(240, EchOverflow::RealityChrome);
    let ignore = limit(240, EchOverflow::Ignore);
    let firefox = |size| -> Result<_> {
        let mut raw = hello(Some(size), Some(NAME))?;
        let ciphers = 46 + raw[43] as usize;
        raw[ciphers..ciphers + 2].copy_from_slice(&[0x13, 0x01]);
        Ok(raw)
    };
    for (hello, host, limit, expected) in [
        (hello(Some(208), Some(NAME))?, NAME, chrome, Ok(240)),
        (hello(Some(240), Some(NAME))?, NAME, chrome, Err(Some(144))),
        (hello(Some(240), Some(NAME))?, NAME, ignore, Ok(272)),
        (
            hello(Some(144), Some(&long))?,
            &*long,
            chrome,
            Err(Some(176)),
        ),
        (
            hello(Some(208), Some(&long))?,
            &*long,
            chrome,
            Err(Some(240)),
        ),
        (
            hello(Some(240), Some(&long))?,
            &*long,
            ignore,
            Err(Some(144)),
        ),
        (
            hello(Some(144), Some("other.example"))?,
            NAME,
            chrome,
            Err(Some(176)),
        ),
        (
            hello(Some(208), Some(NAME))?,
            NAME,
            limit(208, EchOverflow::RealityChrome),
            Err(Some(144)),
        ),
        (
            hello(Some(240), Some(NAME))?,
            NAME,
            limit(272, EchOverflow::RealityChrome),
            Ok(272),
        ),
        (firefox(255)?, NAME, chrome, Err(None)),
        (firefox(240)?, NAME, chrome, Err(None)),
        (firefox(144)?, NAME, chrome, Err(None)),
        (firefox(255)?, NAME, ignore, Ok(287)),
    ] {
        let got = match pair.mask(&hello, host, 443, limit)? {
            Masked::Splice(sealed) => {
                assert!(pair.open(&sealed.record)?.original == hello);
                Ok(payload(&sealed.record)?)
            }
            Masked::Reality(size) => Err(size),
        };
        assert_eq!(got, expected, "{limit:?}");
    }
    Ok(())
}

/// The largest payload leaves with the smallest size, and the other ones as they always do.
#[test]
fn a_cut_payload_is_put_together_again() -> Result<()> {
    let pair = Pair::new()?;
    let limit = |max| EchLimit {
        max,
        overflow: EchOverflow::SideChannel,
    };
    for (app, max, wire, missing) in [
        (144, 240, 176, 0),
        (176, 240, 208, 0),
        (208, 240, 240, 0),
        (240, 240, 144, 128),
        (208, 208, 144, 96),
        (176, 144, 144, 64),
    ] {
        let hello = hello(Some(app), Some(NAME))?;
        let Masked::Splice(sealed) = pair.mask(&hello, NAME, 443, limit(max))? else {
            bail!("not spliced")
        };
        assert_eq!(payload(&sealed.record)?, wire);
        let mut opened = pair.open(&sealed.record)?;
        assert_eq!((&*opened.host, opened.port), (NAME, 443));
        let rest = sealed.rest.map(|part| {
            assert_eq!(Some(part.key), opened.cut);
            part.rest
        });
        assert_eq!(rest.as_ref().map_or(0, Vec::len), missing);
        if let Some(rest) = rest {
            assert!(opened.original != hello);
            opened.complete(&rest)?;
        }
        assert!(opened.cut.is_none() && opened.original == hello);
    }
    // A name that does not fit still gets the size that the payload leads to.
    let long = format!("{}.example", "q7x".repeat(20));
    for (app, wire) in [(208, 240), (240, 144)] {
        let hello = hello(Some(app), Some(&long))?;
        let masked = pair.mask(&hello, &long, 443, limit(240))?;
        assert!(matches!(masked, Masked::Reality(Some(size)) if size == wire));
    }
    Ok(())
}
