//! Reads a packed file on the host. The tests of `carrick-oci` have it too.
use carrick_linux_abi::Owner;
use carrick_wire::{
    Cursor, Record,
    image::{
        BadImage, Folder, Name, NameNr, NodeNr, PackedHead, PackedName, PackedNode, Piece, Tables,
        What,
    },
};
use std::{cmp::Ordering, collections::BTreeMap, fs::File, os::unix::fs::FileExt};

/// What the packed file has for one path.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub nr: u32,
    pub links: u32,
    pub runnable: bool,
    pub modified: i64,
    pub mode: u32,
    pub owner: (u32, u32),
    pub is: u64,
    pub what: Inside,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Inside {
    Folder,
    File(Vec<u8>),
    Link(Vec<u8>),
    Special,
}
/// Reads a packed file as the kernel does: whatever the file says is checked first.
pub struct Packed {
    pub all: Vec<u8>,
    pub tables: Tables,
}
/// What is damaged.
pub type Damage = &'static str;
impl Packed {
    pub fn of(file: &File) -> Packed {
        let mut all = vec![0; file.metadata().unwrap().len() as usize];
        file.read_exact_at(&mut all, 0).unwrap();
        let tables = Packed::look_at(&all).unwrap();
        Packed { all, tables }
    }
    pub fn look_at(all: &[u8]) -> Result<Tables, BadImage> {
        let head: PackedHead = Cursor::new(all).take().unwrap();
        head.tables(all.len() as u64)
    }
    pub fn piece(&self, piece: Piece) -> &[u8] {
        let behind = self.all.get(piece.at() as usize..);
        let bytes = behind.and_then(|behind| behind.get(..piece.len() as usize));
        bytes.unwrap_or_else(|| panic!("{piece:?} is outside the file"))
    }
    pub fn record<T: Record>(&self, piece: Piece) -> T {
        Cursor::new(self.piece(piece)).take().unwrap()
    }
    pub fn node(&self, nr: NodeNr) -> Result<(PackedNode, What), Damage> {
        let node = self.tables.node(nr).ok_or("there is no such node")?;
        let node = self.record(node);
        let what = self.tables.what(nr, &node);
        Ok((node, what.ok_or("a node makes no sense")?))
    }
    pub fn folder(&self, nr: NodeNr) -> Result<Folder, Damage> {
        match self.node(nr)?.1 {
            What::Folder(folder) => Ok(folder),
            What::File(_) | What::Link(_) | What::Special => Err("this is no folder"),
        }
    }
    pub fn name(&self, nr: NameNr) -> Result<(Name<'_>, NodeNr), Damage> {
        let name = self.tables.name(nr).ok_or("there is no such name")?;
        let name: PackedName = self.record(name);
        let text = self.tables.text(&name).ok_or("a name has no place")?;
        let text = Name::new(self.piece(text)).map_err(|_| "this is no name")?;
        Ok((text, name.node()))
    }
    /// All names in a folder.
    pub fn list(&self, folder: Folder) -> Result<Vec<(NameNr, Name<'_>, NodeNr)>, Damage> {
        let nrs = (0..folder.len()).map(|place| folder.name(place).unwrap());
        let names = nrs.map(|nr| self.name(nr).map(|(name, node)| (nr, name, node)));
        let names = names.collect::<Result<Vec<_>, _>>()?;
        let sorted = names.is_sorted_by(|(_, one, _), (_, next, _)| one < next);
        sorted
            .then_some(names)
            .ok_or("the names in a folder aren't sorted")
    }
    /// One name in a folder, found by halves.
    pub fn look_up(&self, folder: Folder, wanted: Name<'_>) -> Result<Option<NodeNr>, Damage> {
        let (mut from, mut to) = (0, folder.len());
        while from < to {
            let middle = from + (to - from) / 2;
            let (name, node) = self.name(folder.name(middle).unwrap())?;
            match wanted.cmp(&name) {
                Ordering::Less => to = middle,
                Ordering::Equal => return Ok(Some(node)),
                Ordering::Greater => from = middle + 1,
            }
        }
        Ok(None)
    }
    /// The way from a folder up to the root, as getcwd(3) goes it.
    pub fn climb(&self, mut nr: NodeNr) -> Result<(), Damage> {
        let mut steps = 0;
        while nr != NodeNr::ROOT {
            let folder = self.folder(nr)?;
            self.name(folder.own_name().ok_or("a folder without a name")?)?;
            nr = folder.parent();
            steps += 1;
            assert!(steps < 1000, "{nr:?} never gets to the root");
        }
        Ok(())
    }
    /// Every path in it.
    pub fn tree(&self) -> Result<BTreeMap<Vec<u8>, Found>, Damage> {
        let mut tree = BTreeMap::new();
        let mut folders = vec![(NodeNr::ROOT, Vec::new())];
        tree.insert(b"/".to_vec(), self.found(NodeNr::ROOT)?);
        while let Some((nr, path)) = folders.pop() {
            for (name, text, node) in self.list(self.folder(nr)?)? {
                let path = [&path, &b"/"[..], text.bytes()].concat();
                if let What::Folder(inner) = self.node(node)?.1 {
                    // Otherwise a folder could be below itself, and there would be no end.
                    if (inner.parent(), inner.own_name()) != (nr, Some(name)) {
                        return Err("this isn't the way to the folder");
                    }
                    folders.push((node, path.clone()));
                }
                tree.insert(path, self.found(node)?);
            }
        }
        Ok(tree)
    }
    pub fn found(&self, nr: NodeNr) -> Result<Found, Damage> {
        let (node, what) = self.node(nr)?;
        let what = match what {
            What::Folder(_) => Inside::Folder,
            What::File(bytes) => Inside::File(self.piece(bytes.piece()).into()),
            What::Link(way) => Inside::Link(self.piece(way).into()),
            What::Special => Inside::Special,
        };
        let facts = node.facts();
        let owner: Owner = facts.owner.read();
        Ok(Found {
            nr: nr.get(),
            links: facts.links,
            runnable: facts.runnable,
            modified: facts.modified.0,
            mode: owner.mode.0,
            owner: (owner.user.0, owner.group.0),
            is: owner.is.0,
            what,
        })
    }
}
