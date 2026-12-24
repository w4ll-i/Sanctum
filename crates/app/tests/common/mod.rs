//! What the integration tests share.
#![allow(dead_code)]

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use sanctum_app::{App, Icon, Item, ItemKind, KdfParams, Options, Summary};
use sanctum_core::vault::{CardData, IdentityData, LoginData};
use tempfile::TempDir;
use uuid::Uuid;

pub const PASSWORD: &str = "correct horse battery";
pub const OTHER_PASSWORD: &str = "another long password";
pub const NOW: u64 = 1_800_000_000_000;
pub const DAY: u64 = 86_400_000;

/// A clock that the test moves.
#[derive(Clone)]
pub struct Time(Arc<AtomicU64>);

impl Time {
    pub fn new() -> Self {
        Self(Arc::new(AtomicU64::new(NOW)))
    }

    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    pub fn options(&self) -> Options {
        let time = self.clone();
        Options {
            kdf: KdfParams::MIN,
            clock: Arc::new(move || time.now()),
            ..Options::default()
        }
    }
}

pub struct Test {
    pub folder: TempDir,
    pub time: Time,
    pub app: App,
}

impl Test {
    /// A new, unlocked vault.
    pub fn new() -> Self {
        let (folder, time) = (tempfile::tempdir().unwrap(), Time::new());
        let mut app = App::open_with(folder.path(), time.options()).unwrap();
        app.create_vault(PASSWORD).unwrap();
        Self { folder, time, app }
    }

    /// Quits and starts again; the vault is locked.
    pub fn restart(self) -> Self {
        let Self { folder, time, app } = self;
        drop(app);
        let app = open(folder.path(), &time);
        Self { folder, time, app }
    }

    pub fn add(&mut self, item: Item) -> Item {
        self.app.save_item(item).unwrap()
    }

    pub fn folder(&mut self, name: &str, parent: Option<Uuid>) -> Uuid {
        self.add(within(new(name, ItemKind::Folder), parent)).id
    }

    pub fn summary(&self, id: Uuid) -> Summary {
        let list = self.app.list().unwrap();
        list.into_iter().find(|s| s.id == id).expect("in the list")
    }

    pub fn names(&self) -> Vec<String> {
        names(&self.app.list().unwrap())
    }
}

pub fn open(folder: &Path, time: &Time) -> App {
    App::open_with(folder, time.options()).unwrap()
}

pub fn names(list: &[Summary]) -> Vec<String> {
    let mut names: Vec<String> = list.iter().map(|s| s.name.clone()).collect();
    names.sort();
    names
}

pub fn new(name: &str, kind: ItemKind) -> Item {
    Item {
        id: Uuid::nil(),
        kind,
        name: name.into(),
        folder_id: None,
        favorite: false,
        icon: None,
        notes: String::new(),
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        created_ms: 0,
        updated_ms: 0,
    }
}

pub fn within(mut item: Item, folder: Option<Uuid>) -> Item {
    item.folder_id = folder;
    item
}

pub fn with_icon(mut item: Item, icon: Icon) -> Item {
    item.icon = Some(icon);
    item
}

pub fn login(name: &str, password: &str) -> Item {
    let kind = ItemKind::Login(LoginData {
        username: format!("{name} user"),
        password: password.into(),
        uris: vec![format!("https://{name}.example")],
        totp: None,
    });
    new(name, kind)
}

pub fn login_mut(item: &mut Item) -> &mut LoginData {
    match &mut item.kind {
        ItemKind::Login(login) => login,
        _ => panic!("not a login"),
    }
}

pub fn card(name: &str, number: &str) -> Item {
    let kind = ItemKind::Card(CardData {
        holder: "Ann Holder".into(),
        number: number.into(),
        exp_month: "01".into(),
        exp_year: "2030".into(),
        cvv: "987".into(),
        brand: "Visa".into(),
    });
    new(name, kind)
}

pub fn identity(name: &str) -> Item {
    let kind = ItemKind::Identity(IdentityData {
        title: String::new(),
        first_name: "First-Name".into(),
        last_name: "Lastname".into(),
        email: "ann@mail.example".into(),
        phone: "0102030405".into(),
        address: "1 Secret Street".into(),
    });
    new(name, kind)
}
