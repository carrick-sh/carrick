//! A registry that lies, or can't do better. The pull ends with an error that says so, and the store is as before.
use super::{registry::*, *};
use carrick_oci::{Digest, What};
use serde_json::json;
use std::time::Duration;

/// Pulls `a:1`, which can't end well, and gives back why.
fn refused(registry: &Registry, folder: &Folder) -> Error {
    refused_with(registry, folder, &Limits::default())
}
fn refused_with(registry: &Registry, folder: &Folder, limits: &Limits) -> Error {
    let store = Store::open(folder.path()).unwrap();
    let name = name(registry, "a:1");
    let why = store.pull(&name, CPU, limits, &mut on);
    let why = why.expect_err("it should have been refused");
    assert!(store.image(&name, CPU).unwrap().is_none());
    folder.check_blobs();
    assert_eq!(
        folder.files("partial"),
        [""; 0],
        "a failed pull leaves something"
    );
    // Whatever goes wrong, nobody hears a token.
    let words = format!("{why} {why:?}");
    assert!(!words.contains("secret"), "a token is in this: {words}");
    why
}
pub fn blob_path(bytes: &[u8]) -> String {
    format!("/v2/a/blobs/{}", Digest::of(bytes))
}
/// An image in the registry whose manifest says that its only layer is this.
fn says(registry: &Registry, layer: &serde_json::Value) {
    let settings = settings(CPU, 1);
    registry.reply(&blob_path(&settings), Reply::Bytes(settings.clone()));
    let manifest = manifest(&blob(SETTINGS, &settings), std::slice::from_ref(layer));
    registry.add_manifest("a", "1", &manifest);
}

#[test]
fn bytes_with_another_digest_are_refused() {
    let made = image(CPU, &["layer"]);
    let list = index(&[(CPU, &made)]);
    let id = format!("/v2/a/manifests/{}", made.id());
    // One of each kind of file. All have the length that they should.
    for (what, path) in [
        ("the settings", blob_path(&made.blobs[0])),
        ("a layer", blob_path(b"layer")),
        ("a manifest out of a list", id),
    ] {
        let (registry, folder) = (Registry::new(), Folder::new());
        registry.add("a", "0", &made);
        registry.add_manifest("a", "1", &list);
        let bytes = made.blobs.iter().chain([&made.manifest]);
        let mut bytes = bytes
            .clone()
            .find(|it| path.ends_with(Digest::of(it).hex()))
            .unwrap()
            .clone();
        bytes.reverse();
        registry.reply(&path, Reply::Bytes(bytes.clone()));
        let why = refused(&registry, &folder);
        let Error::WrongDigest { wanted, got } = why else {
            panic!("{what}: {why}")
        };
        assert!(path.ends_with(wanted.hex()), "{what}");
        assert_eq!(got, Digest::of(&bytes), "{what}");
    }
    // The user has a digest too.
    let (registry, folder) = (Registry::new(), Folder::new());
    let wanted = Digest::of(b"what the user wants");
    registry.reply(
        &format!("/v2/a/manifests/{wanted}"),
        Reply::Bytes(made.manifest),
    );
    let store = Store::open(folder.path()).unwrap();
    let why = pull(&store, &registry, &format!("a@{wanted}")).unwrap_err();
    assert!(matches!(why, Error::WrongDigest { .. }), "{why}");
}

#[test]
fn a_registry_that_says_no_is_quoted() {
    let (registry, folder) = (Registry::new(), Folder::new());
    for (status, words) in [
        (
            404,
            "404 Not Found when asked for /v2/a/manifests/1. It isn't there, or it isn't public",
        ),
        (403, "it isn't public"),
        (429, "Try again later"),
        (500, "500 Internal Server Error"),
        // Nobody has asked for half of it.
        (206, "206 Partial Content"),
        (304, "304 Not Modified"),
    ] {
        registry.reply("/v2/a/manifests/1", Reply::Status(status));
        let why = refused(&registry, &folder).to_string();
        assert!(why.contains(words), "{why}");
    }
    let gone = registry.address;
    drop(registry);
    let store = Store::open(folder.path()).unwrap();
    let name = format!("{gone}/a:1").parse().unwrap();
    let why = store
        .pull(&name, CPU, &Limits::default(), &mut on)
        .unwrap_err();
    assert!(matches!(why, Error::Unreachable { .. }), "{why}");
}

/// What the manifest says about a size is a promise. Whoever breaks it is stopped at once.
#[test]
fn a_layer_of_another_size_is_refused() {
    let layer = b"layer";
    let of_size = |size: u64| json!({"mediaType": GZIP, "digest": Digest::of(layer), "size": size});
    let whole = Reply::Bytes(layer.into());
    for (size, reply, words) in [
        (4, whole.clone(), "should have 4 bytes, and more came"),
        (4, Reply::Endless, "should have 4 bytes, and more came"),
        (0, whole.clone(), "should have 0 bytes, and more came"),
        (6, whole, "only 5 of the 6 bytes"),
        (6, Reply::Unsized(layer.into()), "only 5 of the 6 bytes"),
        // The connection ends in the middle, whatever the registry has said.
        (5, Reply::Cut(b"lay".into()), "only 3 of the 5 bytes"),
        (5, Reply::Unsized(b"lay".into()), "only 3 of the 5 bytes"),
        (5, Reply::Bytes(Vec::new()), "only 0 of the 5 bytes"),
    ] {
        let (registry, folder) = (Registry::new(), Folder::new());
        says(&registry, &of_size(size));
        registry.reply(&blob_path(layer), reply);
        let why = refused(&registry, &folder);
        assert!(why.to_string().contains(words), "{size}: {why}");
    }
    // All of it came, and the registry says that there is more. That is good enough.
    let (registry, folder) = (Registry::new(), Folder::new());
    says(&registry, &of_size(5));
    registry.reply(&blob_path(layer), Reply::Cut(layer.into()));
    pull(&Store::open(folder.path()).unwrap(), &registry, "a:1").unwrap();
}

/// Large registries keep their blobs somewhere else. Whoever has them there must not see the token.
#[test]
fn a_redirect_gets_no_token() {
    let (registry, elsewhere, folder) = (Registry::new(), Registry::new(), Folder::new());
    let made = image(CPU, &["one", "two"]);
    registry.add("a", "1", &made);
    registry.wants_a_token(100);
    elsewhere.reply("/store/one?signed=yes", Reply::Bytes(b"one".into()));
    let far = format!("http://{}/store/one?signed=yes", elsewhere.address);
    registry.reply(&blob_path(b"one"), Reply::Redirect(far));
    // And this one stays in the house, where it needs the token.
    registry.reply(&blob_path(b"two"), Reply::Redirect("/v2/a/there".into()));
    registry.reply("/v2/a/there", Reply::Bytes(b"two".into()));
    let store = Store::open(folder.path()).unwrap();
    let pulled = pull(&store, &registry, "a:1").unwrap();
    assert_eq!(contents(&pulled), ["one", "two"]);
    let asked = elsewhere.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].login, None, "somebody else got the token");
    assert_eq!(Registry::count(&registry.asked(), "/token"), 1);
}

#[test]
fn a_redirect_leads_somewhere() {
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["one"]));
    let path = blob_path(b"one");
    for (to, words) in [
        (path.as_str(), "from one to the next for ever"),
        ("http://user:word@127.0.0.1/", "a user in it"),
        ("ftp://127.0.0.1/", "neither http nor https"),
        ("elsewhere", ""),
        ("", ""),
    ] {
        registry.asked();
        registry.reply(&path, Reply::Redirect(to.into()));
        let why = refused(&registry, &folder);
        assert!(matches!(why, Error::BadAddress { .. }), "{to}: {why}");
        assert!(why.to_string().contains(words), "{to}: {why}");
        assert!(Registry::count(&registry.asked(), &path) <= 6, "{to}");
    }
}

#[test]
fn a_token_may_run_out() {
    for lasts in 1..=5 {
        let (registry, folder) = (Registry::new(), Folder::new());
        registry.add("a", "1", &image(CPU, &["one", "two", "three"]));
        registry.wants_a_token(lasts);
        let store = Store::open(folder.path()).unwrap();
        let pulled = pull(&store, &registry, "a:1").unwrap();
        assert_eq!(contents(&pulled), ["one", "two", "three"]);
        let asked = registry.asked();
        // The manifest, the settings and three layers.
        assert_eq!(
            Registry::count(&asked, "/token"),
            5usize.div_ceil(lasts),
            "{lasts}"
        );
        let first = asked
            .iter()
            .find(|it| it.path.starts_with("/token"))
            .unwrap();
        // The scope goes whole, comma and all, and nobody has logged in.
        assert_eq!(
            first.path,
            "/token?service=ours&scope=repository%3Aa%2Fb%3Apull%2Cpush"
        );
        assert_eq!(first.login, None);
    }
}

#[test]
fn a_registry_that_wants_a_login_is_refused() {
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["one"]));
    let path = "/v2/a/manifests/1";
    // It never likes the token that it gave us, and we don't ask for ever.
    let ours = format!("Bearer realm=\"http://{}/token\"", registry.address);
    registry.reply(path, Reply::Challenge(ours.clone()));
    let why = refused(&registry, &folder);
    assert!(why.to_string().contains("401 Unauthorized"), "{why}");
    assert_eq!(Registry::count(&registry.asked(), path), 2);

    for (challenge, words) in [
        ("Basic realm=\"x\"", "it wants a user and a password"),
        ("Bearer", "it wants a user and a password"),
        (
            "Bearer realm=\"ftp://127.0.0.1/\"",
            "neither http nor https",
        ),
    ] {
        registry.reply(path, Reply::Challenge(challenge.into()));
        let why = refused(&registry, &folder);
        assert!(why.to_string().contains(words), "{challenge}: {why}");
    }
    registry.reply(path, Reply::Challenge(ours));
    let text = |text: &str| Reply::Bytes(text.into());
    for (reply, words) in [
        (Reply::Status(500), "it answered 500"),
        (text("{}"), "there is none in its answer"),
        (text("\"secret\""), "its answer makes no sense"),
        (
            text(r#"{"token": ["secret"]}"#),
            "its answer makes no sense",
        ),
        (
            text(r#"{"token": "secret\n"}"#),
            "the one that it sent has odd letters",
        ),
        (Reply::Endless, "a token is too big"),
    ] {
        registry.reply("/token", reply);
        let why = refused(&registry, &folder);
        assert!(why.to_string().contains(words), "{why}");
    }
}

#[test]
fn a_document_that_is_too_long_is_refused() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let made = image(CPU, &["one"]);
    registry.add("a", "1", &made);
    // It's a good manifest, but for the spaces after it.
    let mut long = made.manifest.clone();
    long.resize(4 << 20, b' ');
    registry.add_manifest("a", "1", &long);
    pull(&Store::open(folder.path()).unwrap(), &registry, "a:1").unwrap();
    let folder = Folder::new();
    long.push(b' ');
    registry.add_manifest("a", "1", &long);
    for reply in [None, Some(Reply::Endless)] {
        if let Some(reply) = reply {
            registry.reply("/v2/a/manifests/1", reply);
        }
        let why = refused(&registry, &folder);
        assert!(
            why.to_string()
                .contains("a manifest is too big: we take 4194304"),
            "{why}"
        );
    }
}

/// How large an image is stands in its manifest, so nobody has to get it first.
#[test]
fn an_image_that_is_too_large_is_refused() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let made = image(CPU, &["one", "two"]);
    registry.add("a", "1", &made);
    let size = made.blobs.iter().map(|it| it.len() as u64).sum();
    let limits = |image| Limits {
        image,
        ..Limits::default()
    };
    let why = refused_with(&registry, &folder, &limits(size - 1));
    assert!(
        matches!(
            why,
            Error::TooBig {
                what: "the image",
                ..
            }
        ),
        "{why}"
    );
    assert_eq!(Registry::count(&registry.asked(), "/blobs/"), 0);
    let store = Store::open(folder.path()).unwrap();
    store
        .pull(&name(&registry, "a:1"), CPU, &limits(size), &mut on)
        .unwrap();

    // No blob has two sizes. Nobody asks for one of which the manifest says so.
    let (small, large) = ("large".as_bytes(), "large".repeat(10_000));
    let mut two = [blob(GZIP, large.as_bytes()), blob(GZIP, large.as_bytes())];
    two[1]["size"] = json!(small.len());
    let ours = settings(CPU, 2);
    let mut both = [two.clone(), two];
    both[1].reverse();
    for two in both {
        registry.reply(
            &blob_path(large.as_bytes()),
            Reply::Bytes(large.clone().into()),
        );
        registry.reply(&blob_path(&ours), Reply::Bytes(ours.clone()));
        registry.add_manifest("a", "1", &manifest(&blob(SETTINGS, &ours), &two));
        registry.asked();
        let folder = Folder::new();
        let why = refused_with(&registry, &folder, &limits(1000));
        assert_eq!(
            Registry::count(&registry.asked(), "/blobs/"),
            0,
            "it should have been refused at once: {why}"
        );
        assert!(
            matches!(why, Error::NotAnImage(_) | Error::TooBig { .. }),
            "{why}"
        );
    }

    // The sum doesn't fit into any number.
    let settings = settings(CPU, 2);
    let huge = |text: &str| json!({"mediaType": GZIP, "digest": Digest::of(text.as_bytes()), "size": u64::MAX});
    let manifest = manifest(&blob(SETTINGS, &settings), &[huge("one"), huge("two")]);
    registry.add_manifest("a", "1", &manifest);
    let why = refused_with(&registry, &Folder::new(), &limits(u64::MAX));
    assert!(
        matches!(
            why,
            Error::TooBig {
                what: "the image",
                ..
            }
        ),
        "{why}"
    );
}

/// An image has at most 512 layers; Docker's own limit is 128.
#[test]
fn an_image_with_too_many_layers_is_refused() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let names: Vec<String> = (0..513).map(|n| format!("layer-{n}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    registry.add("a", "1", &image(CPU, &refs));
    let why = refused(&registry, &folder);
    assert!(
        matches!(
            why,
            Error::TooManyLayers {
                got: 513,
                most: 512
            }
        ),
        "{why}"
    );
    assert_eq!(Registry::count(&registry.asked(), "/blobs/"), 0);

    // An embedder can tighten the limit.
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["l1", "l2", "l3", "l4"]));
    let tight = Limits {
        layers: 3,
        ..Limits::default()
    };
    let why = refused_with(&registry, &folder, &tight);
    assert!(
        matches!(why, Error::TooManyLayers { got: 4, most: 3 }),
        "{why}"
    );
    assert_eq!(Registry::count(&registry.asked(), "/blobs/"), 0);

    // Exactly 512 layers is accepted with the default limit.
    let (registry, folder) = (Registry::new(), Folder::new());
    let at_limit = vec!["one"; 512];
    registry.add("a", "1", &image(CPU, &at_limit));
    let store = Store::open(folder.path()).unwrap();
    let pulled = store
        .pull(&name(&registry, "a:1"), CPU, &Limits::default(), &mut on)
        .unwrap();
    assert_eq!(pulled.layers().len(), 512);

    // Raising the limit pulls more than 512 layers, and the store still opens and lists the image later.
    let (registry, folder) = (Registry::new(), Folder::new());
    let over_default = vec!["one"; 513];
    registry.add("a", "1", &image(CPU, &over_default));
    let store = Store::open(folder.path()).unwrap();
    let raised = Limits {
        layers: 513,
        ..Limits::default()
    };
    let target = name(&registry, "a:1");
    let pulled = store.pull(&target, CPU, &raised, &mut on).unwrap();
    assert_eq!(pulled.layers().len(), 513);
    drop(pulled);
    assert_eq!(
        store.image(&target, CPU).unwrap().unwrap().layers().len(),
        513
    );
    let listed = store.list().unwrap();
    assert_eq!(listed.images.len(), 1);
    assert!(listed.damaged.is_empty(), "{:?}", listed.damaged);
}

/// The only names that the store uses are digests, and these aren't.
#[test]
fn a_name_that_leads_out_is_refused() {
    for digest in [
        "sha256:../../../../evil",
        "../evil",
        "sha256:",
        "sha512:00",
        "",
    ] {
        let (registry, folder) = (Registry::new(), Folder::new());
        let layer = json!({"mediaType": GZIP, "digest": digest, "size": 4});
        says(&registry, &layer);
        let why = refused(&registry, &folder);
        assert!(matches!(why, Error::NotAnImage(_)), "{digest}: {why}");
        assert!(
            why.to_string().contains("isn't a digest"),
            "{digest}: {why}"
        );
        assert_eq!(folder.files("blobs"), [""; 0]);
        // It may be for an image out of a list as well.
        let one = json!({"digest": digest, "platform": {"os": "linux", "architecture": "arm64"}});
        let list = json!({"manifests": [one]}).to_string();
        registry.add_manifest("a", "1", list.as_bytes());
        let why = refused(&registry, &folder);
        assert!(
            why.to_string().contains("isn't a digest"),
            "{digest}: {why}"
        );
    }
}

#[test]
fn what_is_no_image_is_refused() {
    let made = image(CPU, &["one"]);
    let good: serde_json::Value = serde_json::from_slice(&made.manifest).unwrap();
    let list: serde_json::Value = serde_json::from_slice(&index(&[(CPU, &made)])).unwrap();
    let with = |what: &serde_json::Value, key: &str, value: serde_json::Value| {
        let mut what = what.clone();
        what[key] = value;
        what.to_string()
    };
    let layer = |kind: &str| with(&good, "layers", json!([blob(kind, b"one")]));
    for (what, text) in [
        ("nothing", String::new()),
        ("no JSON", "<html>".into()),
        ("half of it", good.to_string()[..90].into()),
        ("neither", "{}".into()),
        ("deep", "[".repeat(100_000)),
        // The next one who reads this may take the other half of it.
        ("both", with(&good, "manifests", list["manifests"].clone())),
        (
            "a list that says it's an image",
            with(&list, "mediaType", json!(MANIFEST)),
        ),
        (
            "an image that says it's a list",
            with(&good, "mediaType", json!(INDEX)),
        ),
        (
            "no size",
            with(
                &good,
                "layers",
                json!([{"mediaType": GZIP, "digest": made.id()}]),
            ),
        ),
        ("less than nothing", {
            let mut layer = blob(GZIP, b"one");
            layer["size"] = json!(-1);
            with(&good, "layers", json!([layer]))
        }),
        (
            "a chart",
            with(
                &good,
                "config",
                blob("application/vnd.cncf.helm.config.v1+json", b"x"),
            ),
        ),
        ("a layer that is no tar", layer("text/plain")),
        (
            "a layer that isn't here",
            layer("application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"),
        ),
        ("a list in a list", list.to_string()),
    ] {
        let (registry, folder) = (Registry::new(), Folder::new());
        registry.add("a", "0", &made);
        registry.add_manifest("a", "1", text.as_bytes());
        if what == "a list in a list" {
            let made = Made {
                manifest: text.into_bytes(),
                blobs: Vec::new(),
            };
            registry.add_manifest("a", "1", &index(&[(CPU, &made)]));
            registry.add_manifest("a", "0", &made.manifest);
        }
        let why = refused(&registry, &folder);
        assert!(matches!(why, Error::NotAnImage(_)), "{what}: {why}");
        assert!(why.to_string().len() < 1000, "{what}: {why}");
    }
}

/// Nobody waits for ever, whatever it is that doesn't come.
#[test]
fn a_registry_that_falls_silent_is_given_up() {
    let made = image(CPU, &["one"]);
    let limits = Limits {
        silence: Duration::from_millis(200),
        ..Limits::default()
    };
    for (path, reply) in [
        ("/v2/a/manifests/1", Reply::Silence),
        ("/v2/a/manifests/1", Reply::Stall(b"{".into())),
        (&blob_path(b"one"), Reply::Silence),
        (&blob_path(b"one"), Reply::Stall(b"on".into())),
    ] {
        let (registry, folder) = (Registry::new(), Folder::new());
        registry.add("a", "1", &made);
        registry.reply(path, reply.clone());
        let why = refused_with(&registry, &folder, &limits);
        assert!(
            matches!(why, Error::Silent { .. }),
            "{path} {reply:?}: {why}"
        );
    }
}

/// A byte now and then isn't silence, and nobody can wait for ever.
#[test]
fn a_registry_that_drips_is_given_up() {
    let head = "HTTP/1.1 200 So\r\nConnection: close\r\n";
    let chunked = format!("{head}Transfer-Encoding: chunked\r\n\r\n");
    // It takes several times as long as we wait, though no pause does.
    let long = "x".repeat(200);
    let layer = blob_path(b"one");
    let manifest = "/v2/a/manifests/1";
    let cases = [
        ("a manifest", manifest, format!("{head}\r\n"), long.clone()),
        (
            "its head",
            manifest,
            head.into(),
            format!("X-Long: {long}\r\n\r\none"),
        ),
        ("a token", "/token", format!("{head}\r\n"), long.clone()),
        (
            "a layer's head",
            &layer,
            head.into(),
            format!("X-Long: {long}\r\n\r\none"),
        ),
        (
            "a layer",
            &layer,
            format!("{chunked}3;"),
            format!("{long}\r\none\r\n0\r\n\r\n"),
        ),
        (
            "its end",
            &layer,
            format!("{chunked}3\r\none\r\n0\r\n"),
            format!("X: {long}\r\n\r\n"),
        ),
    ];
    let given_up = |path: &str, at_once: &str, slowly: &str| {
        let (registry, folder) = (Registry::new(), Folder::new());
        registry.add("a", "1", &image(CPU, &["one"]));
        if path == "/token" {
            let ours = format!("Bearer realm=\"http://{}/token\"", registry.address);
            registry.reply(manifest, Reply::Challenge(ours));
        }
        registry.reply(path, Reply::Drips(at_once.into(), slowly.into()));
        let limits = Limits {
            silence: DRIP * 40,
            ..Limits::default()
        };
        let store = Store::open(folder.path()).unwrap();
        let done = store.pull(&name(&registry, "a:1"), CPU, &limits, &mut on);
        matches!(done, Err(Error::Silent { .. }))
    };
    let all: Vec<_> = std::thread::scope(|scope| {
        let each = cases.each_ref();
        let each = each
            .map(|(_, path, at_once, slowly)| scope.spawn(move || given_up(path, at_once, slowly)));
        each.map(|it| it.join().unwrap()).into()
    });
    let whole = cases.iter().zip(all).filter(|(_, given_up)| !given_up);
    let whole: Vec<_> = whole.map(|((what, ..), _)| what).collect();
    assert!(
        whole.is_empty(),
        "we waited for these to the end: {whole:?}"
    );
}

/// Nobody has to wait until we give up.
#[test]
fn a_slow_layer_can_be_stopped() {
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["one"]));
    let head = "HTTP/1.1 200 So\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n";
    let at_once = format!("{head}3\r\none\r\n0\r\n");
    let slowly = format!("X: {}\r\n\r\n", "x".repeat(200));
    registry.reply(
        &blob_path(b"one"),
        Reply::Drips(at_once.into(), slowly.into()),
    );
    let store = Store::open(folder.path()).unwrap();
    let layer = Digest::of(b"one");
    let mut heard = 0;
    let done = store.pull(
        &name(&registry, "a:1"),
        CPU,
        &Limits::default(),
        &mut |step| {
            heard +=
                u32::from(matches!(step, Step::Has { what: What::Blob(it), .. } if *it == layer));
            if heard == 3 {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        },
    );
    assert!(
        matches!(done, Err(Error::Stopped)),
        "nobody could stop it: {done:?}"
    );
    assert_eq!(folder.files("partial"), [""; 0]);
}

/// A large layer may take longer than any silence may last. Whoever watches can stop it.
#[test]
fn a_layer_may_take_its_time() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let long = "a long layer".repeat(100_000);
    registry.add("a", "1", &image(CPU, &[&long]));
    let limits = Limits {
        silence: Duration::from_secs(3),
        ..Limits::default()
    };
    let layer = Digest::of(long.as_bytes());
    let mut first = true;
    let store = Store::open(folder.path()).unwrap();
    let pulled = store.pull(&name(&registry, "a:1"), CPU, &limits, &mut |step| {
        let ours = matches!(step, Step::Has { what: What::Blob(it), .. } if *it == layer);
        if ours && std::mem::take(&mut first) {
            // Most of the layer is still to come.
            #[expect(clippy::disallowed_methods, reason = "that time goes by is the event")]
            std::thread::sleep(limits.silence * 5 / 4);
        }
        ControlFlow::Continue(())
    });
    let pulled = pulled.expect("a layer may take its time");
    assert!(!first && contents(&pulled) == [long]);
}

/// A watcher that pauses longer than `silence` in the middle of a piece does not count against an honest server.
#[test]
fn a_watchers_pause_is_not_the_servers_silence() {
    use std::io::{BufRead, BufReader, Write};
    use std::sync::{Mutex, mpsc};

    let (begun_tx, begun_rx) = mpsc::channel();
    let (paused_tx, paused_rx) = mpsc::channel();
    let (sent_tx, sent_rx) = mpsc::channel();
    let begun_rx = Mutex::new(begun_rx);
    let paused_rx = Mutex::new(paused_rx);

    let layer = b"one";
    let door = Door::new(move |mut caller| {
        let mut lines = BufReader::new(caller.try_clone()?).lines();
        for line in &mut lines {
            if line?.is_empty() {
                break;
            }
        }
        // Send only the headers first so `Step::Begins` runs before the partial piece arrives.
        caller.write_all(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
        )?;
        caller.flush()?;
        if begun_rx.lock().unwrap().recv().is_err() {
            return Ok(());
        }
        // Send an incomplete chunk header so the client gets bytes, has no full piece yet, and asks the watcher.
        caller.write_all(b"3;a")?;
        caller.flush()?;
        // Wait until the watcher says it is in its pause, then send the rest immediately.
        if paused_rx.lock().unwrap().recv().is_err() {
            return Ok(());
        }
        caller.write_all(b"b\r\none\r\n0\r\n\r\n")?;
        caller.flush()?;
        let _ = sent_tx.send(());
        Ok(())
    });

    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["one"]));
    let target = format!("http://{}{}", door.address, blob_path(layer));
    registry.reply(&blob_path(layer), Reply::Redirect(target));

    let limits = Limits {
        silence: Duration::from_millis(400),
        ..Limits::default()
    };
    let digest = Digest::of(layer);
    let mut paused = false;
    let store = Store::open(folder.path()).unwrap();
    let pulled = store.pull(&name(&registry, "a:1"), CPU, &limits, &mut |step| {
        if matches!(step, Step::Begins { what: What::Blob(it), .. } if *it == digest) {
            begun_tx.send(()).unwrap();
        } else if matches!(
            step,
            Step::Has {
                what: What::Blob(it),
                bytes: 0,
                ..
            } if *it == digest
        ) && !paused
        {
            paused = true;
            paused_tx.send(()).unwrap();
            // Wait until the server has already sent the rest of the piece, then pause longer than `silence`.
            sent_rx.recv().unwrap();
            #[expect(clippy::disallowed_methods, reason = "that time goes by is the event")]
            std::thread::sleep(limits.silence + Duration::from_millis(200));
        }
        ControlFlow::Continue(())
    });
    let pulled = pulled.expect("the watcher's pause counted against the registry");
    assert!(paused, "the watcher never paused in the middle of a piece");
    assert_eq!(contents(&pulled), ["one"]);
}

/// One limit covers a whole pull from start to finish: steady pieces, redirects, tokens, multiple layers, silence, and
/// waiting together cannot keep it going past `Limits::pull`.
#[test]
fn a_pull_has_a_time_limit() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;

    /// Waits for `pause`, or returns `false` at once if the client has closed the connection.
    fn pause_or_gone(caller: &mut TcpStream, pause: Duration) -> std::io::Result<bool> {
        caller.set_read_timeout(Some(pause))?;
        let gone = caller.read(&mut [0]).is_ok_and(|n| n == 0);
        caller.set_read_timeout(None)?;
        Ok(!gone)
    }

    let check_limit = |why: Error, expected: Duration, what: &str| {
        assert!(
            matches!(why, Error::TookTooLong { most } if most == expected),
            "{what}: {why}"
        );
    };

    // 1. Steady pieces of a layer: every chunk arrives well within `silence`, yet the whole layer exceeds `pull`.
    let layer = b"0123456789";
    let door = Door::new(move |mut caller| {
        let mut lines = BufReader::new(caller.try_clone()?).lines();
        for line in &mut lines {
            if line?.is_empty() {
                break;
            }
        }
        caller.write_all(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
        )?;
        for byte in layer {
            caller.write_all(&[b'1', b'\r', b'\n', *byte, b'\r', b'\n'])?;
            caller.flush()?;
            if !pause_or_gone(&mut caller, Duration::from_millis(60))? {
                return Ok(());
            }
        }
        caller.write_all(b"0\r\n\r\n")
    });
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["0123456789"]));
    let target = format!("http://{}{}", door.address, blob_path(layer));
    registry.reply(&blob_path(layer), Reply::Redirect(target));
    let pull_limit = Duration::from_millis(250);
    let limits = Limits {
        silence: Duration::from_secs(60),
        pull: pull_limit,
        ..Limits::default()
    };
    let store = Store::open(folder.path()).unwrap();
    let why = store
        .pull(&name(&registry, "a:1"), CPU, &limits, &mut on)
        .expect_err("the pull went on past its limit");
    check_limit(why, pull_limit, "steady layer pieces");
    assert_eq!(folder.files("partial"), [""; 0]);

    // 2. Token exchange plus redirects: every hop is well under `silence`, yet together they exceed `pull`.
    let made = image(CPU, &["one"]);
    let manifest_bytes = made.manifest.clone();
    let settings_bytes = made.blobs[0].clone();
    let layer_bytes = made.blobs[1].clone();
    let settings_path = blob_path(&settings_bytes);
    let one_path = blob_path(&layer_bytes);
    let door = Door::new(move |mut caller| {
        let addr = caller.local_addr()?;
        let mut lines = BufReader::new(caller.try_clone()?).lines();
        let first = lines.next().unwrap_or(Ok(String::new()))?;
        let path = first.split(' ').nth(1).unwrap_or_default().to_owned();
        let mut has_auth = false;
        for line in &mut lines {
            let line = line?;
            if line.is_empty() {
                break;
            }
            if line.to_ascii_lowercase().starts_with("authorization:") {
                has_auth = true;
            }
        }
        let write_body = |caller: &mut TcpStream, body: &[u8]| {
            let head = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            caller.write_all(head.as_bytes())?;
            caller.write_all(body)
        };
        if path == "/v2/a/manifests/1" && !has_auth {
            let head = format!(
                "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\"\r\nContent-Length: 0\r\n\r\n"
            );
            return caller.write_all(head.as_bytes());
        }
        if !pause_or_gone(&mut caller, Duration::from_millis(100))? {
            return Ok(());
        }
        if path.starts_with("/token") {
            return write_body(&mut caller, br#"{"token":"secret"}"#);
        }
        let redirect = |caller: &mut TcpStream, to: &str| {
            let head = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nConnection: close\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n"
            );
            caller.write_all(head.as_bytes())
        };
        match path.as_str() {
            "/v2/a/manifests/1" => redirect(&mut caller, "/hop/1"),
            "/hop/1" => redirect(&mut caller, "/hop/2"),
            "/hop/2" => redirect(&mut caller, "/hop/3"),
            "/hop/3" => write_body(&mut caller, &manifest_bytes),
            p if p == settings_path => write_body(&mut caller, &settings_bytes),
            p if p == one_path => write_body(&mut caller, &layer_bytes),
            _ => caller.write_all(
                b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            ),
        }
    });
    let folder = Folder::new();
    let store = Store::open(folder.path()).unwrap();
    let target_name: Reference = format!("{}/a:1", door.address).parse().unwrap();
    let why = store
        .pull(&target_name, CPU, &limits, &mut on)
        .expect_err("the pull went on past its limit");
    check_limit(why, pull_limit, "token and redirects");

    // 3. Multiple layers: each layer answers well within `silence`, yet all layers together exceed `pull`.
    let multi = image(CPU, &["l1", "l2", "l3", "l4", "l5"]);
    let multi_blobs: std::collections::BTreeMap<String, Vec<u8>> = multi
        .blobs
        .iter()
        .map(|b| (blob_path(b), b.clone()))
        .collect();
    let multi_manifest = multi.manifest.clone();
    let door = Door::new(move |mut caller| {
        let mut lines = BufReader::new(caller.try_clone()?).lines();
        let first = lines.next().unwrap_or(Ok(String::new()))?;
        let path = first.split(' ').nth(1).unwrap_or_default().to_owned();
        for line in &mut lines {
            if line?.is_empty() {
                break;
            }
        }
        if let Some(body) = multi_blobs.get(&path) {
            if !pause_or_gone(&mut caller, Duration::from_millis(80))? {
                return Ok(());
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            caller.write_all(head.as_bytes())?;
            return caller.write_all(body);
        }
        if path == "/v2/a/manifests/1" {
            let head = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                multi_manifest.len()
            );
            caller.write_all(head.as_bytes())?;
            return caller.write_all(&multi_manifest);
        }
        caller
            .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
    });
    let folder = Folder::new();
    let store = Store::open(folder.path()).unwrap();
    let target_name: Reference = format!("{}/a:1", door.address).parse().unwrap();
    let why = store
        .pull(&target_name, CPU, &limits, &mut on)
        .expect_err("the pull went on past its limit");
    check_limit(why, pull_limit, "multiple layers");

    // 4. Silent server when `pull` is shorter than `silence`: gives up at `pull`, not `silence`.
    for path in ["/v2/a/manifests/1", &blob_path(b"one")] {
        let (registry, folder) = (Registry::new(), Folder::new());
        registry.add("a", "1", &made);
        registry.reply(path, Reply::Silence);
        let short = Limits {
            silence: Duration::from_secs(60),
            pull: Duration::from_millis(150),
            ..Limits::default()
        };
        let why = refused_with(&registry, &folder, &short);
        check_limit(why, short.pull, path);
    }

    // 5. A zero pull limit fails at once without asking the registry anything.
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &made);
    let zero = Limits {
        pull: Duration::ZERO,
        ..Limits::default()
    };
    let why = refused_with(&registry, &folder, &zero);
    check_limit(why, Duration::ZERO, "zero pull limit");
    assert!(registry.asked().is_empty(), "asked with zero pull limit");

    // 6. Time spent waiting in the watcher still counts toward the whole pull limit.
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &made);
    let short = Limits {
        silence: Duration::from_secs(60),
        pull: Duration::from_millis(150),
        ..Limits::default()
    };
    let store = Store::open(folder.path()).unwrap();
    let mut waited = false;
    let why = store
        .pull(&name(&registry, "a:1"), CPU, &short, &mut |step| {
            if matches!(step, Step::Begins { .. }) && !waited {
                waited = true;
                #[expect(clippy::disallowed_methods, reason = "that time goes by is the event")]
                std::thread::sleep(short.pull + Duration::from_millis(100));
            }
            ControlFlow::Continue(())
        })
        .expect_err("the pull went on past its limit");
    check_limit(why, short.pull, "watcher pause past pull limit");
}

/// An error response's body is never read, so a server that stalls after a 500 status cannot hold up the pull.
#[test]
fn an_error_body_is_not_read() {
    use std::io::{BufRead, BufReader, Write};
    use std::sync::Mutex;

    let held = std::sync::Arc::new(Mutex::new(Vec::new()));
    let keep = held.clone();
    let door = Door::new(move |mut caller| {
        let mut lines = BufReader::new(caller.try_clone()?).lines();
        for line in &mut lines {
            if line?.is_empty() {
                break;
            }
        }
        caller.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 1000000\r\n\r\n",
        )?;
        caller.flush()?;
        keep.lock().unwrap().push(caller);
        Ok(())
    });
    let folder = Folder::new();
    let store = Store::open(folder.path()).unwrap();
    let target_name: Reference = format!("{}/a:1", door.address).parse().unwrap();
    let why = store
        .pull(&target_name, CPU, &Limits::default(), &mut on)
        .unwrap_err();
    assert!(matches!(why, Error::Refused { .. }), "{why}");
    held.lock().unwrap().clear();
}

/// Setting `silence` or `pull` to `Duration::MAX` switches the limit off and never panics.
#[test]
fn unlimited_times_do_not_panic() {
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["one"]));
    let store = Store::open(folder.path()).unwrap();
    for limits in [
        Limits {
            silence: Duration::MAX,
            ..Limits::default()
        },
        Limits {
            pull: Duration::MAX,
            ..Limits::default()
        },
        Limits {
            silence: Duration::MAX,
            pull: Duration::MAX,
            ..Limits::default()
        },
    ] {
        let pulled = store
            .pull(&name(&registry, "a:1"), CPU, &limits, &mut on)
            .unwrap();
        assert_eq!(contents(&pulled), ["one"]);
    }
}

/// An error goes to somebody's terminal, and part of its text is the registry's.
#[test]
fn an_error_is_plain_text() {
    let evil = "\u{1b}[2Jevil\u{7}\u{202e}\u{9b}1m\r\n";
    let made = image(CPU, &["one"]);
    let good: serde_json::Value = serde_json::from_slice(&made.manifest).unwrap();
    let with = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut manifest = good.clone();
        change(&mut manifest);
        manifest.to_string()
    };
    let for_nobody = |os: &str, cpu: &str, variant: &str| {
        let platform = json!({"os": os, "architecture": cpu, "variant": variant});
        json!({"manifests": [{"digest": made.id(), "platform": platform}]}).to_string()
    };
    let mut settings: serde_json::Value = serde_json::from_slice(&made.blobs[0]).unwrap();
    settings["os"] = json!(evil);
    let settings = settings.to_string();
    let texts = [
        for_nobody(evil, "arm64", "v8"),
        for_nobody("linux", evil, ""),
        for_nobody("linux", "arm64", evil),
        with(&|it| it["mediaType"] = json!(evil)),
        with(&|it| it["config"]["mediaType"] = json!(evil)),
        with(&|it| it["layers"][0]["mediaType"] = json!(evil)),
        with(&|it| it["layers"][0]["digest"] = json!(evil)),
        with(&|it| it["layers"][0]["size"] = json!(evil)),
        with(&|it| it["layers"] = json!(evil)),
        with(&|it| it["config"] = blob(SETTINGS, settings.as_bytes())),
        evil.to_owned(),
    ];
    for text in texts {
        let (registry, folder) = (Registry::new(), Folder::new());
        registry.add("a", "0", &made);
        registry.reply(
            &blob_path(settings.as_bytes()),
            Reply::Bytes(settings.clone().into()),
        );
        registry.add_manifest("a", "1", text.as_bytes());
        let why = refused(&registry, &folder).to_string();
        let odd = why.chars().any(|c| c.is_control() || c == '\u{202e}');
        assert!(!odd, "this moves the cursor: {why:?} of {text}");
    }
    let (registry, folder) = (Registry::new(), Folder::new());
    for location in [evil, "http://\u{1b}[2J/", "\u{1b}[2J"] {
        let location = location.trim_end().to_owned();
        registry.reply("/v2/a/manifests/1", Reply::Redirect(location));
        let why = refused(&registry, &folder).to_string();
        assert!(
            !why.chars().any(char::is_control),
            "this moves the cursor: {why:?}"
        );
    }
}
