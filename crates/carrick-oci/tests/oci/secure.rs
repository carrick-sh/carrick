//! A registry behind TLS. Its certificate is new each time, so there is no key in the repository.
//!
//! Whom a process trusts is decided for all of it. So each pull happens in a second one, which trusts only whom we say.
use super::{
    hostile::blob_path,
    other::{Other, say, that_folder, that_name},
    registry::*,
    *,
};
use carrick_oci::{Digest, What};
use graviola::{
    hashing::Sha256,
    signing::ecdsa::{P256, SigningKey},
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, PKCS_ECDSA_P256_SHA256,
    PublicKeyData, SignatureAlgorithm,
};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    server::Acceptor,
};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    sync::Arc,
};

/// A key, and its public half as a certificate has it.
struct Key(SigningKey<P256>, [u8; 65]);

impl Key {
    fn new() -> Key {
        let key = SigningKey::<P256>::generate().unwrap();
        let public = key.private_key.public_key_uncompressed();
        Key(key, public)
    }
}
impl PublicKeyData for Key {
    fn der_bytes(&self) -> &[u8] {
        &self.1
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}
impl rcgen::SigningKey for Key {
    fn sign(&self, text: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut room = [0; 128];
        let signature = self.0.sign_asn1::<Sha256>(&[text], &mut room).unwrap();
        Ok(signature.into())
    }
}

/// Somebody who gives out certificates.
struct Issuer(CertifiedIssuer<'static, Key>);

impl Issuer {
    fn new() -> Issuer {
        let mut it = CertificateParams::new([]).unwrap();
        it.serial_number = Some(1.into());
        it.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Issuer(CertifiedIssuer::self_signed(it, Key::new()).unwrap())
    }
    /// A file that says whom to trust: this one alone.
    fn file(&self, folder: &Folder) -> PathBuf {
        let file = folder.path().join("issuer.pem");
        fs::write(&file, self.0.pem()).unwrap();
        file
    }
    /// What a server needs to say that it's `host`.
    fn server(&self, host: &str) -> Arc<ServerConfig> {
        let mut it = CertificateParams::new([host.to_owned()]).unwrap();
        it.serial_number = Some(2.into());
        let key = Key::new();
        let certificate = it.signed_by(&key, &self.0).unwrap();
        let mut room = [0; 512];
        let key = key.0.to_pkcs8_der(&mut room).unwrap().to_vec();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        let provider = Arc::new(rustls_graviola::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.into()], key);
        Arc::new(config.unwrap())
    }
}

/// How the bytes of an answer leave, once they are secret.
#[derive(Clone, Copy)]
enum Pace {
    AtOnce,
    /// So many at a time, with a pause after each. A record is much longer.
    InPiecesOf(usize),
}

/// Hands each question on to a registry, and its answer back.
fn before(registry: SocketAddr, config: &Arc<ServerConfig>, pace: Pace) -> Door {
    let config = config.clone();
    Door::new(move |caller| {
        let mut out = caller.try_clone()?;
        let server = ServerConnection::new(config.clone()).unwrap();
        let mut lines = BufReader::new(StreamOwned::new(server, caller));
        let mut question = String::new();
        while !question.ends_with("\r\n\r\n") {
            if lines.read_line(&mut question)? == 0 {
                return Ok(());
            }
        }
        let mut registry = TcpStream::connect(registry)?;
        registry.write_all(question.as_bytes())?;
        let mut answer = Vec::new();
        registry.read_to_end(&mut answer)?;

        let mut server = lines.into_inner().conn;
        // The head has a record of its own.
        let head = answer.windows(4).position(|it| it == b"\r\n\r\n").unwrap() + 4;
        for part in [&answer[..head], &answer[head..]] {
            server.writer().write_all(part)?;
        }
        server.send_close_notify();
        let mut secret = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut secret)?;
        }
        match pace {
            Pace::AtOnce => out.write_all(&secret),
            Pace::InPiecesOf(many) => drips(&mut out, secret.chunks(many)),
        }
    })
}

/// Has `a:1`, whose only layer is behind this door.
fn leads_to(registry: &Registry, door: &Door, layer: &[u8]) {
    let port = door.address.port();
    let there = format!("https://localhost:{port}{}", blob_path(layer));
    registry.reply(&blob_path(layer), Reply::Redirect(there));
}

fn in_words(pulled: Result<Image<'_>, Error>) -> String {
    match pulled {
        Ok(_) => "all of it is here".into(),
        Err(why) => why.to_string(),
    }
}

#[test]
fn only_the_right_certificate_will_do() {
    if let Some(folder) = that_folder() {
        let store = Store::open(&folder).unwrap();
        let pulled = store.pull(&that_name(), CPU, &Limits::default(), &mut on);
        return say(&in_words(pulled));
    }
    let (ours, another) = (Issuer::new(), Issuer::new());
    let mut wrong = Vec::new();
    for (what, trusted, server, wanted) in [
        (
            "the right one",
            &ours,
            ours.server("localhost"),
            "all of it is here",
        ),
        (
            "another host's",
            &ours,
            ours.server("elsewhere.test"),
            "certificate not valid for name",
        ),
        (
            "a stranger's with the same names in it",
            &another,
            ours.server("localhost"),
            "BadSignature",
        ),
    ] {
        let (front, behind, folder) = (Registry::new(), Registry::new(), Folder::new());
        front.add("a", "1", &image(CPU, &["one"]));
        behind.add("a", "1", &image(CPU, &["one"]));
        let door = before(behind.address, &server, Pace::AtOnce);
        leads_to(&front, &door, b"one");
        let test = "secure::only_the_right_certificate_will_do";
        let name = front.name("a:1");
        let mut other = Other::who_trusts(&trusted.file(&folder), test, &folder, &name);
        let got = other.step();
        other.kill();
        let asked = behind.asked().len();
        if !got.contains(wanted) || asked != usize::from(what == "the right one") {
            wrong.push(format!("{what}: {got}, and it was asked {asked} times"));
        }
    }
    assert!(
        wrong.is_empty(),
        "wrong with these certificates: {wrong:#?}"
    );
}

/// Several pieces of a layer that come one by one aren't a whole record of TLS, so nobody can read them yet. Nor is a
/// handshake whole before its end.
#[test]
fn a_record_may_come_in_pieces() {
    let layer = "layer".repeat(1000);
    if let Some(folder) = that_folder() {
        let name = that_name();
        let store = Store::open(&folder).unwrap();
        let short = Limits {
            silence: DRIP * 10,
            ..Limits::default()
        };
        say(&in_words(store.pull(&name, CPU, &short, &mut on)));
        let (mut heard, digest) = (0, Digest::of(layer.as_bytes()));
        let stopped = store.pull(&name, CPU, &Limits::default(), &mut |step| {
            let ours =
                matches!(step, Step::Has { what: What::Blob(it), bytes: 0, .. } if *it == digest);
            heard += u32::from(ours);
            if heard == 3 {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        });
        say(&in_words(stopped));
        return say(&in_words(store.pull(
            &name,
            CPU,
            &Limits::default(),
            &mut on,
        )));
    }
    let ours = Issuer::new();
    let (front, behind) = (Registry::new(), Registry::new());
    front.add("a", "1", &image(CPU, &[&layer]));
    behind.add("a", "1", &image(CPU, &[&layer]));
    let test = "secure::a_record_may_come_in_pieces";
    let start = |door: &Door, folder: &Folder| {
        leads_to(&front, door, layer.as_bytes());
        Other::who_trusts(&ours.file(folder), test, folder, &front.name("a:1"))
    };

    let door = before(
        behind.address,
        &ours.server("localhost"),
        Pace::InPiecesOf(100),
    );
    let folder = Folder::new();
    let mut other = start(&door, &folder);
    let mut got = Vec::new();
    for _ in 0..3 {
        got.push(other.step());
        other.go();
    }
    assert!(
        got[0].contains("doesn't answer any more"),
        "a layer: {got:?}"
    );
    assert!(got[1].contains("stopped"), "nobody could stop it: {got:?}");
    assert_eq!(got[2], "all of it is here");

    // The head of a record with 16 KiB of a handshake, and then too little of it.
    let door = Door::new(|mut caller| {
        let mut hello = Acceptor::default();
        while matches!(hello.accept(), Ok(None)) {
            if hello.read_tls(&mut caller)? == 0 {
                return Ok(());
            }
        }
        caller.write_all(&[0x16, 3, 3, 0x40, 0])?;
        drips(&mut caller, [2; 200].chunks(1))
    });
    let folder = Folder::new();
    let mut other = start(&door, &folder);
    let got = other.step();
    other.kill();
    assert!(
        got.contains("doesn't answer any more"),
        "a handshake: {got}"
    );
}

/// The whole-pull time limit also bounds the TLS handshake when `pull` is shorter than `silence`.
#[test]
fn a_pull_limit_stops_a_slow_tls_pull() {
    use std::time::Duration;

    if let Some(folder) = that_folder() {
        let store = Store::open(&folder).unwrap();
        let short = Limits {
            silence: Duration::from_secs(60),
            pull: Duration::from_millis(250),
            ..Limits::default()
        };
        return say(&in_words(store.pull(&that_name(), CPU, &short, &mut on)));
    }
    let ours = Issuer::new();
    let (front, folder) = (Registry::new(), Folder::new());
    front.add("a", "1", &image(CPU, &["one"]));
    // The head of a 16 KiB handshake record, dripping for ~1.5s (well under `silence`, past `pull`).
    let door = Door::new(|mut caller| {
        let mut hello = Acceptor::default();
        while matches!(hello.accept(), Ok(None)) {
            if hello.read_tls(&mut caller)? == 0 {
                return Ok(());
            }
        }
        caller.write_all(&[0x16, 3, 3, 0x40, 0])?;
        drips(&mut caller, [2; 60].chunks(1))
    });
    leads_to(&front, &door, b"one");
    let test = "secure::a_pull_limit_stops_a_slow_tls_pull";
    let mut other = Other::who_trusts(&ours.file(&folder), test, &folder, &front.name("a:1"));
    let got = other.step();
    other.kill();
    assert!(
        got.contains("the pull took longer than"),
        "a slow TLS handshake went past `Limits::pull`: {got}"
    );
}

/// Separate TLS connections within one pull resume the TLS session instead of doing a full handshake for every layer.
#[test]
fn tls_sessions_are_resumed() {
    use rustls::HandshakeKind;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    if let Some(folder) = that_folder() {
        let store = Store::open(&folder).unwrap();
        return say(&in_words(store.pull(
            &that_name(),
            CPU,
            &Limits::default(),
            &mut on,
        )));
    }
    let layers = ["l1", "l2", "l3", "l4", "l5"];
    let ours = Issuer::new();
    let (front, behind, folder) = (Registry::new(), Registry::new(), Folder::new());
    front.add("a", "1", &image(CPU, &layers));
    behind.add("a", "1", &image(CPU, &layers));

    let full = Arc::new(AtomicUsize::new(0));
    let resumed = Arc::new(AtomicUsize::new(0));
    let (count_full, count_resumed) = (full.clone(), resumed.clone());
    let config = ours.server("localhost");
    let registry_addr = behind.address;
    let door = Door::new(move |caller| {
        let mut out = caller.try_clone()?;
        let server = ServerConnection::new(config.clone()).unwrap();
        let mut lines = BufReader::new(StreamOwned::new(server, caller));
        let mut question = String::new();
        while !question.ends_with("\r\n\r\n") {
            if lines.read_line(&mut question)? == 0 {
                return Ok(());
            }
        }
        let mut server = lines.into_inner().conn;
        match server.handshake_kind() {
            Some(HandshakeKind::Resumed) => {
                count_resumed.fetch_add(1, SeqCst);
            }
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest) => {
                count_full.fetch_add(1, SeqCst);
            }
            None => {}
        }
        let mut registry = TcpStream::connect(registry_addr)?;
        registry.write_all(question.as_bytes())?;
        let mut answer = Vec::new();
        registry.read_to_end(&mut answer)?;

        let head = answer.windows(4).position(|it| it == b"\r\n\r\n").unwrap() + 4;
        for part in [&answer[..head], &answer[head..]] {
            server.writer().write_all(part)?;
        }
        server.send_close_notify();
        let mut secret = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut secret)?;
        }
        out.write_all(&secret)
    });
    for layer in layers {
        leads_to(&front, &door, layer.as_bytes());
    }
    let test = "secure::tls_sessions_are_resumed";
    let mut other = Other::who_trusts(&ours.file(&folder), test, &folder, &front.name("a:1"));
    let got = other.step();
    other.kill();
    assert_eq!(got, "all of it is here");
    let (full, resumed) = (full.load(SeqCst), resumed.load(SeqCst));
    assert_eq!(
        (full, resumed),
        (1, layers.len() - 1),
        "TLS sessions were not resumed across layers (full={full}, resumed={resumed})"
    );
}
