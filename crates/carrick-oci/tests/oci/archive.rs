//! Makes tars, with all that can be wrong with one. It shares nothing with the reader that it's there to test.
use super::{CPU, registry::*};
use carrick_oci::{Digest, Packed};
use miniz_oxide::deflate::compress_to_vec;
use serde_json::json;

/// A file in a tar. What isn't said is as in [`one`].
#[derive(Clone, Debug)]
pub struct One {
    pub name: Vec<u8>,
    pub kind: u8,
    pub mode: u32,
    pub owner: (u64, u64),
    pub time: u64,
    /// The contents, or where a link leads.
    pub text: Vec<u8>,
    pub device: (u32, u32),
    /// What an extended head says about it.
    pub more: Vec<(&'static str, Vec<u8>)>,
}

pub fn one(
    name: &(impl AsRef<[u8]> + ?Sized),
    kind: u8,
    text: &(impl AsRef<[u8]> + ?Sized),
) -> One {
    One {
        name: name.as_ref().into(),
        kind,
        mode: if kind == b'5' { 0o755 } else { 0o644 },
        owner: (0, 0),
        time: 1000,
        text: text.as_ref().into(),
        device: (0, 0),
        more: Vec::new(),
    }
}
pub fn folder(name: &str) -> One {
    one(name, b'5', "")
}
pub fn file(name: &str, text: &str) -> One {
    one(name, b'0', text)
}
pub fn link(name: &str, to: &str) -> One {
    one(name, b'2', to)
}
/// One more name for a file.
pub fn same(name: &str, other: &str) -> One {
    one(name, b'1', other)
}

impl One {
    pub fn mode(mut self, mode: u32) -> One {
        self.mode = mode;
        self
    }
    pub fn owner(mut self, user: u64, group: u64) -> One {
        self.owner = (user, group);
        self
    }
    pub fn more(mut self, key: &'static str, value: &(impl AsRef<[u8]> + ?Sized)) -> One {
        self.more.push((key, value.as_ref().into()));
        self
    }
    fn is_link(&self) -> bool {
        matches!(self.kind, b'1' | b'2')
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut more = self.more.clone();
        // What has no room in the head.
        if self.name.len() > 100 {
            more.push(("path", self.name.clone()));
        }
        if self.is_link() && self.text.len() > 100 {
            more.push(("linkpath", self.text.clone()));
        }
        for (key, id) in [("uid", self.owner.0), ("gid", self.owner.1)] {
            if id >= 1 << 21 {
                more.push((key, id.to_string().into()));
            }
        }
        let mut all = Vec::new();
        if !more.is_empty() {
            let lines: Vec<u8> = more
                .iter()
                .flat_map(|(key, value)| line(key, value))
                .collect();
            all.extend(whole(&head(b"more", b'x', lines.len() as u64), &lines));
        }
        let contents: &[u8] = if self.is_link() { b"" } else { &self.text };
        let short = |text: &[u8]| text[..text.len().min(100)].to_vec();
        let mut head = head(&short(&self.name), self.kind, contents.len() as u64);
        put(&mut head, 100, &octal(self.mode.into(), 8));
        put(&mut head, 108, &octal(self.owner.0 % (1 << 21), 8));
        put(&mut head, 116, &octal(self.owner.1 % (1 << 21), 8));
        put(&mut head, 136, &octal(self.time, 12));
        if self.is_link() {
            put(&mut head, 157, &short(&self.text));
        }
        put(&mut head, 329, &octal(self.device.0.into(), 8));
        put(&mut head, 337, &octal(self.device.1.into(), 8));
        summed(&mut head);
        all.extend(whole(&head, contents));
        all
    }
}

fn octal(number: u64, field: usize) -> Vec<u8> {
    format!("{number:0width$o}\0", width = field - 1).into()
}
pub fn put(head: &mut [u8], at: usize, text: &[u8]) {
    head[at..at + text.len()].copy_from_slice(text);
}
/// A head that says nothing but this. Its sum is right.
pub fn head(name: &[u8], kind: u8, size: u64) -> Vec<u8> {
    let mut head = vec![0; 512];
    put(&mut head, 0, name);
    for (at, field) in [(100, 8), (108, 8), (116, 8), (136, 12), (329, 8), (337, 8)] {
        put(&mut head, at, &octal(0, field));
    }
    put(&mut head, 124, &octal(size, 12));
    head[156] = kind;
    put(&mut head, 257, b"ustar\x0000");
    summed(&mut head);
    head
}
/// Makes its sum right.
pub fn summed(head: &mut [u8]) {
    put(head, 148, b"        ");
    let sum = head.iter().map(|&byte| u64::from(byte)).sum();
    put(head, 148, &octal(sum, 8));
}
/// A line of an extended head. Its length counts itself.
pub fn line(key: &str, value: &[u8]) -> Vec<u8> {
    let rest = [b" ", key.as_bytes(), b"=", value, b"\n"].concat();
    let mut len = rest.len();
    while len != rest.len() + len.to_string().len() {
        len = rest.len() + len.to_string().len();
    }
    [len.to_string().as_bytes(), &rest].concat()
}
/// With zeros up to a whole block.
pub fn whole(head: &[u8], contents: &[u8]) -> Vec<u8> {
    let mut all = [head, contents].concat();
    all.resize(all.len().next_multiple_of(512), 0);
    all
}
pub fn tar(files: &[One]) -> Vec<u8> {
    let mut all: Vec<u8> = files.iter().flat_map(One::bytes).collect();
    all.extend([0; 1024]);
    all
}

/// A gzip file with a single member. Nobody looks at the sum, so there is none.
pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let head = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    [&head[..], &compress_to_vec(bytes, 6), &[0; 8]].concat()
}
pub fn pack(how: Packed, bytes: &[u8]) -> Vec<u8> {
    match how {
        Packed::Plain => bytes.into(),
        Packed::Gzip => gzip(bytes),
        Packed::Zstd => panic!("nobody here can do that"),
    }
}
fn kind(how: Packed) -> &'static str {
    match how {
        Packed::Plain => "application/vnd.oci.image.layer.v1.tar",
        Packed::Gzip => GZIP,
        Packed::Zstd => "application/vnd.oci.image.layer.v1.tar+zstd",
    }
}

/// An image's settings that name these tars.
pub fn settings_for(tars: &[&[u8]]) -> Vec<u8> {
    let ids: Vec<_> = tars.iter().map(|tar| Digest::of(tar).to_string()).collect();
    let (os, cpu) = ("linux", CPU.to_string());
    let cpu = cpu.split_once('/').unwrap().1;
    json!({"architecture": cpu, "os": os, "config": {"Cmd": ["/x"]}, "rootfs": {"type": "layers", "diff_ids": ids}})
        .to_string()
        .into()
}
/// An image whose layers are packed as it says. The second part of each is the tar that the settings name.
pub fn image_of(layers: &[(Packed, Vec<u8>, &[u8])]) -> Made {
    let tars: Vec<_> = layers.iter().map(|(_, _, tar)| *tar).collect();
    let settings = settings_for(&tars);
    let list = layers
        .iter()
        .map(|(how, packed, _)| blob(kind(*how), packed));
    let list: Vec<_> = list.collect();
    let mut blobs = vec![settings.clone()];
    blobs.extend(layers.iter().map(|(_, packed, _)| packed.clone()));
    Made {
        manifest: manifest(&blob(SETTINGS, &settings), &list),
        blobs,
    }
}
