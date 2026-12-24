//! A registry of our own on this machine, which can also misbehave. So no test needs anybody else's server.
use carrick_oci::{Digest, Platform};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub const GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const SETTINGS: &str = "application/vnd.oci.image.config.v1+json";

/// The pause between two bytes of [`Reply::Drips`].
pub const DRIP: Duration = Duration::from_millis(25);

/// What it does when asked for a path.
#[derive(Clone, Debug)]
pub enum Reply {
    Bytes(Vec<u8>),
    /// So many bytes that nobody should keep them in memory, and none of them does.
    Many(u64),
    /// It says that there are more, and closes the connection after these.
    Cut(Vec<u8>),
    /// It doesn't say how many there are.
    Unsized(Vec<u8>),
    /// It never ends.
    Endless,
    Status(u16),
    Redirect(String),
    /// It takes the question, and says nothing.
    Silence,
    /// It says that there are more, and sends nothing after these.
    Stall(Vec<u8>),
    /// The first part at once. Then the second, one byte after the other, with a pause after each. Both begin with the
    /// answer's head, and it's never silent for long.
    Drips(Vec<u8>, Vec<u8>),
    /// 401 with this for `WWW-Authenticate`.
    Challenge(String),
}

/// One question that somebody asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub path: String,
    pub login: Option<String>,
}

#[derive(Default)]
struct State {
    replies: Mutex<BTreeMap<String, Reply>>,
    asked: Mutex<Vec<Asked>>,
    /// After so many questions a token has run out. 0 is no token at all.
    token_lasts: AtomicUsize,
    /// How many the current one has seen, and how many there were.
    token: Mutex<(usize, usize)>,
    /// Those who still wait for an answer. They are let go at the end.
    waiting: Mutex<Vec<TcpStream>>,
}

/// Somebody who listens on this machine, and does the same with each caller. It's gone when this is over.
pub struct Door {
    pub address: SocketAddr,
    over: Arc<AtomicBool>,
    waits: Option<JoinHandle<()>>,
}

impl Door {
    /// Whoever goes away in the middle is no concern of a server's.
    pub fn new(serve: impl Fn(TcpStream) -> std::io::Result<()> + Send + Sync + 'static) -> Door {
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = door.local_addr().unwrap();
        let (over, serve) = (Arc::new(AtomicBool::new(false)), Arc::new(serve));
        let ends = over.clone();
        let waits = thread::spawn(move || {
            for caller in door.incoming() {
                if ends.load(SeqCst) {
                    return;
                }
                let (serve, caller) = (serve.clone(), caller.unwrap());
                thread::spawn(move || serve(caller).ok());
            }
        });
        Door {
            address,
            over,
            waits: Some(waits),
        }
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        self.over.store(true, SeqCst);
        // It waits for one more caller.
        TcpStream::connect(self.address).unwrap();
        self.waits.take().unwrap().join().unwrap();
    }
}

pub struct Registry {
    pub address: SocketAddr,
    state: Arc<State>,
    _door: Door,
}

impl Registry {
    pub fn new() -> Registry {
        let state = Arc::new(State::default());
        let ours = state.clone();
        let door = Door::new(move |caller| ours.serve(caller));
        Registry {
            address: door.address,
            state,
            _door: door,
        }
    }
    /// The name of something in here.
    pub fn name(&self, rest: &str) -> String {
        format!("{}/{rest}", self.address)
    }
    pub fn reply(&self, path: &str, reply: Reply) {
        self.state
            .replies
            .lock()
            .unwrap()
            .insert(path.into(), reply);
    }
    /// Has this image under this tag, and all that is in it.
    pub fn add(&self, repository: &str, tag: &str, image: &Made) {
        for blob in &image.blobs {
            let path = format!("/v2/{repository}/blobs/{}", Digest::of(blob));
            self.reply(&path, Reply::Bytes(blob.clone()));
        }
        self.add_manifest(repository, tag, &image.manifest);
    }
    pub fn add_manifest(&self, repository: &str, tag: &str, manifest: &[u8]) {
        for which in [tag, &Digest::of(manifest).to_string()] {
            let path = format!("/v2/{repository}/manifests/{which}");
            self.reply(&path, Reply::Bytes(manifest.into()));
        }
    }
    /// Lets nobody in without a token, and each lasts for so many questions.
    pub fn wants_a_token(&self, lasts: usize) {
        self.state.token_lasts.store(lasts, SeqCst);
    }
    /// All questions since the last time.
    pub fn asked(&self) -> Vec<Asked> {
        std::mem::take(&mut *self.state.asked.lock().unwrap())
    }
    /// How often somebody has asked for one of these.
    pub fn count(asked: &[Asked], part: &str) -> usize {
        asked.iter().filter(|it| it.path.contains(part)).count()
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.state.waiting.lock().unwrap().clear();
    }
}

impl State {
    fn serve(&self, caller: TcpStream) -> std::io::Result<()> {
        let mut lines = BufReader::new(caller.try_clone()?).lines();
        let first = lines.next().unwrap_or(Ok(String::new()))?;
        let path = first.split(' ').nth(1).unwrap_or_default().to_owned();
        let mut login = None;
        for line in lines {
            let line = line?;
            if line.is_empty() {
                break;
            }
            let (key, value) = line.split_once(": ").unwrap();
            if key.eq_ignore_ascii_case("authorization") {
                login = Some(value.to_owned());
            }
        }
        let asked = Asked {
            path: path.clone(),
            login: login.clone(),
        };
        self.asked.lock().unwrap().push(asked);
        let reply = self.choose(&path, login.as_deref(), caller.local_addr()?);
        self.answer(caller, reply)
    }

    fn choose(&self, path: &str, login: Option<&str>, here: SocketAddr) -> Reply {
        let lasts = self.token_lasts.load(SeqCst);
        let set = self.replies.lock().unwrap().get(path).cloned();
        if path.starts_with("/token") && set.is_none() {
            let mut token = self.token.lock().unwrap();
            *token = (0, token.1 + 1);
            let answer = json!({ "token": format!("secret-{}", token.1), "expires_in": 300 });
            return Reply::Bytes(answer.to_string().into());
        }
        if lasts > 0 && path.starts_with("/v2/") {
            let mut token = self.token.lock().unwrap();
            let good = login == Some(&format!("Bearer secret-{}", token.1)) && token.0 < lasts;
            if !good {
                // The comma belongs to the scope.
                let scope = "repository:a/b:pull,push";
                return Reply::Challenge(format!(
                    "Bearer realm=\"http://{here}/token\",service=\"ours\",scope=\"{scope}\""
                ));
            }
            token.0 += 1;
        }
        set.unwrap_or(Reply::Status(404))
    }

    fn answer(&self, mut to: TcpStream, reply: Reply) -> std::io::Result<()> {
        let head = |status: u16, more: &str| {
            format!("HTTP/1.1 {status} So\r\nConnection: close\r\n{more}\r\n")
        };
        let sized = |size: u64| head(200, &format!("Content-Length: {size}\r\n"));
        match reply {
            Reply::Bytes(bytes) => {
                to.write_all(sized(bytes.len() as u64).as_bytes())?;
                to.write_all(&bytes)
            }
            Reply::Many(size) => {
                to.write_all(sized(size).as_bytes())?;
                std::io::copy(&mut many(size), &mut to).map(|_| ())
            }
            Reply::Cut(bytes) => {
                to.write_all(sized(bytes.len() as u64 + 1).as_bytes())?;
                to.write_all(&bytes)
            }
            Reply::Unsized(bytes) => {
                to.write_all(head(200, "").as_bytes())?;
                to.write_all(&bytes)
            }
            Reply::Endless => {
                to.write_all(head(200, "").as_bytes())?;
                loop {
                    to.write_all(&[b' '; 4096])?;
                }
            }
            Reply::Status(status) => to.write_all(head(status, "Content-Length: 0\r\n").as_bytes()),
            Reply::Redirect(location) => {
                let more = format!("Location: {location}\r\nContent-Length: 0\r\n");
                to.write_all(head(307, &more).as_bytes())
            }
            Reply::Challenge(challenge) => {
                let more = format!("WWW-Authenticate: {challenge}\r\nContent-Length: 0\r\n");
                to.write_all(head(401, &more).as_bytes())
            }
            Reply::Silence => {
                self.waiting.lock().unwrap().push(to);
                Ok(())
            }
            Reply::Stall(bytes) => {
                to.write_all(sized(bytes.len() as u64 + 1).as_bytes())?;
                to.write_all(&bytes)?;
                self.waiting.lock().unwrap().push(to);
                Ok(())
            }
            Reply::Drips(at_once, slowly) => {
                to.write_all(&at_once)?;
                drips(&mut to, slowly.chunks(1))
            }
        }
    }
}

/// Sends one piece after the other, with a pause after each, until they are gone.
pub fn drips<'a>(
    to: &mut TcpStream,
    pieces: impl Iterator<Item = &'a [u8]>,
) -> std::io::Result<()> {
    to.set_read_timeout(Some(DRIP))?;
    for piece in pieces {
        to.write_all(piece)?;
        // Nothing more comes from the other side. So this ends when they have gone, or the time is over.
        if to.read(&mut [0]).is_ok_and(|n| n == 0) {
            break;
        }
    }
    to.set_read_timeout(None)
}

/// So many bytes, one piece at a time.
pub fn many(size: u64) -> impl Read {
    std::io::repeat(b'x').take(size)
}

/// An image as a registry has it.
#[derive(Clone, Debug)]
pub struct Made {
    pub manifest: Vec<u8>,
    /// Its settings first, then its layers.
    pub blobs: Vec<Vec<u8>>,
}

impl Made {
    pub fn id(&self) -> Digest {
        Digest::of(&self.manifest)
    }
}

pub fn settings(platform: Platform, layers: usize) -> Vec<u8> {
    let platform = platform.to_string();
    let (os, cpu) = platform.split_once('/').unwrap();
    let unpacked = |n| Digest::of(format!("layer {n}, unpacked").as_bytes()).to_string();
    json!({
        "architecture": cpu,
        "os": os,
        "config": {"Cmd": ["/bin/sh"], "Env": ["PATH=/bin"]},
        "rootfs": {"type": "layers", "diff_ids": (0..layers).map(unpacked).collect::<Vec<_>>()},
    })
    .to_string()
    .into()
}
pub fn blob(kind: &str, bytes: &[u8]) -> serde_json::Value {
    json!({"mediaType": kind, "digest": Digest::of(bytes), "size": bytes.len()})
}
/// A manifest out of what [`blob`] makes.
pub fn manifest(settings: &serde_json::Value, layers: &[serde_json::Value]) -> Vec<u8> {
    let all =
        json!({"schemaVersion": 2, "mediaType": MANIFEST, "config": settings, "layers": layers});
    all.to_string().into()
}
/// A list with one image for each of these.
pub fn index(all: &[(Platform, &Made)]) -> Vec<u8> {
    let each = all.iter().map(|(platform, image)| {
        let platform = platform.to_string();
        let (os, cpu) = platform.split_once('/').unwrap();
        let mut one = blob(MANIFEST, &image.manifest);
        one["platform"] = json!({"os": os, "architecture": cpu});
        one
    });
    let each: Vec<_> = each.collect();
    let all = json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": each});
    all.to_string().into()
}
/// Nobody here unpacks a layer, so it can be any bytes.
pub fn image(platform: Platform, layers: &[&str]) -> Made {
    let settings = settings(platform, layers.len());
    let list: Vec<_> = layers.iter().map(|it| blob(GZIP, it.as_bytes())).collect();
    let mut blobs = vec![settings.clone()];
    blobs.extend(layers.iter().map(|it| it.as_bytes().to_vec()));
    Made {
        manifest: manifest(&blob(SETTINGS, &settings), &list),
        blobs,
    }
}

/// A folder for one test, gone when that is over. The same test may run several times at once.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new() -> Folder {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, SeqCst);
        let name = format!("oci-{}-{n}", process::id());
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        // From a process that was killed, and had the same number.
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Folder(path)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    /// The files in a folder in here, sorted.
    pub fn files(&self, dir: &str) -> Vec<String> {
        let all = fs::read_dir(self.0.join(dir)).unwrap();
        let mut all: Vec<_> = all
            .map(|it| it.unwrap().file_name().into_string().unwrap())
            .collect();
        all.sort();
        all
    }
    /// Every blob is what its name says.
    pub fn check_blobs(&self) {
        for name in self.files("blobs") {
            let bytes = fs::read(self.0.join("blobs").join(&name)).unwrap();
            assert_eq!(
                Digest::of(&bytes).hex(),
                name,
                "a bad file under a good digest"
            );
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
