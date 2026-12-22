use std::collections::HashSet;

use proptest::prelude::*;
use sanctum_core::import::{import, import_sanctum_v1, ImportFormat, ImportResult};
use sanctum_core::vault::{Item, ItemKind, LoginData};
use sanctum_core::CoreError;
use serde_json::{json, Value};
use uuid::Uuid;

const NOW: u64 = 1_800_000_000_000;
const V1_PASSWORD: &str = "correct horse v1";

const BITWARDEN_JSON: &[u8] = include_bytes!("fixtures/import/bitwarden.json");
const BITWARDEN_CSV: &[u8] = include_bytes!("fixtures/import/bitwarden.csv");
const CHROME_CSV: &[u8] = include_bytes!("fixtures/import/chrome.csv");
const CHROME_BOM_CSV: &[u8] = include_bytes!("fixtures/import/chrome-bom.csv");
const CHROME_CRLF_CSV: &[u8] = include_bytes!("fixtures/import/chrome-crlf.csv");
const FIREFOX_CSV: &[u8] = include_bytes!("fixtures/import/firefox.csv");
const ONEPASSWORD_CSV: &[u8] = include_bytes!("fixtures/import/onepassword.csv");
const KEEPASS_XML: &[u8] = include_bytes!("fixtures/import/keepass.xml");
const KEEPASS_CSV: &[u8] = include_bytes!("fixtures/import/keepass.csv");
const V1_EXPORT: &[u8] = include_bytes!("fixtures/import/sanctum-v1-export.json");

const TOTP: &str = "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP";
const CAFE: &str = "Café \"Le Grand\", Paris";
const CAFE_PASSWORD: &str = "pa,ss\"wörd'é";
const CAFE_URL: &str = "https://cafe.example.fr/connexion?lang=fr&x=1";
const CAFE_NOTES: &str = "Ligne un\nLigne deux – déjà vu";

const ALL_FORMATS: [ImportFormat; 7] = [
    ImportFormat::BitwardenJson,
    ImportFormat::BitwardenCsv,
    ImportFormat::ChromeCsv,
    ImportFormat::FirefoxCsv,
    ImportFormat::OnePasswordCsv,
    ImportFormat::KeePassXml,
    ImportFormat::KeePassCsv,
];

fn run(format: ImportFormat, data: &[u8]) -> ImportResult {
    import(format, data, NOW).unwrap_or_else(|e| panic!("{format:?}: {e}"))
}

fn find<'a>(result: &'a ImportResult, name: &str) -> &'a Item {
    result
        .items
        .iter()
        .find(|i| i.name == name && !matches!(i.kind, ItemKind::Folder(_)))
        .unwrap_or_else(|| panic!("no item {name:?} in {:?}", result.items))
}

fn login(item: &Item) -> &LoginData {
    match &item.kind {
        ItemKind::Login(data) => data,
        other => panic!("not a login: {other:?}"),
    }
}

/// `Work/Clients`-style path of the folder containing `item`.
fn folder_path(result: &ImportResult, item: &Item) -> String {
    let mut names = Vec::new();
    let mut next = item.folder_id;
    while let Some(id) = next {
        let folder = result
            .items
            .iter()
            .find(|i| i.id == id)
            .expect("dangling folder id");
        let ItemKind::Folder(data) = &folder.kind else {
            panic!("folder_id points at a non-folder");
        };
        names.push(folder.name.clone());
        next = data.parent_id;
    }
    names.reverse();
    names.join("/")
}

fn assert_fresh(result: &ImportResult) {
    let mut ids = HashSet::new();
    for item in &result.items {
        assert_eq!(item.id.get_version_num(), 4);
        assert_ne!(item.id, Uuid::nil());
        assert!(ids.insert(item.id), "duplicate id");
        assert_eq!((item.created_ms, item.updated_ms), (NOW, NOW));
    }
}

struct Expected {
    name: &'static str,
    username: &'static str,
    password: &'static str,
    uri: &'static str,
    notes: &'static str,
    folder: &'static str,
}

fn expected(names: [&'static str; 3], uris: [&'static str; 3]) -> [Expected; 3] {
    [
        Expected {
            name: names[0],
            username: "octocat@example.com",
            password: "gh-Pass-1!",
            uri: uris[0],
            notes: "work account",
            folder: "",
        },
        Expected {
            name: names[1],
            username: "zoë@exemple.fr",
            password: CAFE_PASSWORD,
            uri: uris[1],
            notes: CAFE_NOTES,
            folder: "",
        },
        Expected {
            name: names[2],
            username: "jdoe",
            password: "Acme-Pass-3",
            uri: uris[2],
            notes: "",
            folder: "",
        },
    ]
}

fn titled() -> [Expected; 3] {
    expected(
        ["GitHub", CAFE, "Acme Intranet"],
        [
            "https://github.com/login",
            CAFE_URL,
            "https://intranet.acme.example/",
        ],
    )
}

fn with_folders(mut rows: [Expected; 3]) -> [Expected; 3] {
    rows[1].folder = "Personal";
    rows[2].folder = "Work/Clients";
    rows
}

fn check(format: ImportFormat, data: &[u8], rows: [Expected; 3]) {
    let result = run(format, data);
    assert_fresh(&result);
    let logins = result
        .items
        .iter()
        .filter(|i| matches!(i.kind, ItemKind::Login(_)));
    assert_eq!(logins.count(), 3, "{format:?}");
    for row in rows {
        let item = find(&result, row.name);
        let data = login(item);
        assert_eq!(data.username, row.username, "{format:?} {}", row.name);
        assert_eq!(data.password, row.password, "{format:?} {}", row.name);
        assert_eq!(
            data.uris,
            vec![row.uri.to_string()],
            "{format:?} {}",
            row.name
        );
        assert_eq!(item.notes, row.notes, "{format:?} {}", row.name);
        assert_eq!(
            folder_path(&result, item),
            row.folder,
            "{format:?} {}",
            row.name
        );
    }
}

#[test]
fn each_format_imports_expected_items() {
    check(
        ImportFormat::BitwardenJson,
        BITWARDEN_JSON,
        with_folders(titled()),
    );
    check(
        ImportFormat::BitwardenCsv,
        BITWARDEN_CSV,
        with_folders(titled()),
    );
    check(ImportFormat::ChromeCsv, CHROME_CSV, titled());
    check(ImportFormat::OnePasswordCsv, ONEPASSWORD_CSV, titled());
    check(
        ImportFormat::KeePassXml,
        KEEPASS_XML,
        with_folders(titled()),
    );
    check(
        ImportFormat::KeePassCsv,
        KEEPASS_CSV,
        with_folders(titled()),
    );

    // Firefox has neither titles nor notes: the name is the host.
    let mut rows = expected(
        ["github.com", "cafe.example.fr", "intranet.acme.example"],
        [
            "https://github.com",
            "https://cafe.example.fr",
            "https://intranet.acme.example:8443",
        ],
    );
    rows.iter_mut().for_each(|r| r.notes = "");
    check(ImportFormat::FirefoxCsv, FIREFOX_CSV, rows);
}

#[test]
fn clean_fixtures_produce_no_warnings() {
    for (format, data) in [
        (ImportFormat::BitwardenJson, BITWARDEN_JSON),
        (ImportFormat::BitwardenCsv, BITWARDEN_CSV),
        (ImportFormat::ChromeCsv, CHROME_CSV),
        (ImportFormat::FirefoxCsv, FIREFOX_CSV),
        (ImportFormat::OnePasswordCsv, ONEPASSWORD_CSV),
        (ImportFormat::KeePassCsv, KEEPASS_CSV),
    ] {
        assert_eq!(
            run(format, data).warnings,
            Vec::<String>::new(),
            "{format:?}"
        );
    }
}

#[test]
fn totp_secrets_go_to_the_login_field() {
    for (format, data) in [
        (ImportFormat::BitwardenJson, BITWARDEN_JSON),
        (ImportFormat::BitwardenCsv, BITWARDEN_CSV),
        (ImportFormat::OnePasswordCsv, ONEPASSWORD_CSV),
        (ImportFormat::KeePassXml, KEEPASS_XML),
        (ImportFormat::KeePassCsv, KEEPASS_CSV),
    ] {
        let result = run(format, data);
        assert_eq!(
            login(find(&result, "GitHub")).totp.as_deref(),
            Some(TOTP),
            "{format:?}"
        );
        assert_eq!(login(find(&result, CAFE)).totp, None, "{format:?}");
    }
}

#[test]
fn favorites_and_custom_fields() {
    let result = run(ImportFormat::BitwardenJson, BITWARDEN_JSON);
    assert!(find(&result, "GitHub").favorite);
    assert!(!find(&result, CAFE).favorite);
    let pin = &find(&result, CAFE).custom_fields[0];
    assert_eq!(
        (pin.name.as_str(), pin.value.as_str(), pin.hidden),
        ("PIN", "4242", true)
    );

    assert!(find(&run(ImportFormat::BitwardenCsv, BITWARDEN_CSV), "GitHub").favorite);
    assert!(
        find(
            &run(ImportFormat::OnePasswordCsv, ONEPASSWORD_CSV),
            "GitHub"
        )
        .favorite
    );

    let result = run(ImportFormat::KeePassXml, KEEPASS_XML);
    let pin = &find(&result, CAFE).custom_fields[0];
    assert_eq!(
        (pin.name.as_str(), pin.value.as_str(), pin.hidden),
        ("PIN", "4242", true)
    );
}

#[test]
fn csv_with_bom_and_crlf() {
    assert!(CHROME_BOM_CSV.starts_with(b"\xef\xbb\xbf"));
    assert!(CHROME_CRLF_CSV.windows(2).any(|w| w == b"\r\n"));
    check(ImportFormat::ChromeCsv, CHROME_BOM_CSV, titled());
    check(ImportFormat::ChromeCsv, CHROME_CRLF_CSV, titled());

    let mut both = b"\xef\xbb\xbf".to_vec();
    both.extend_from_slice(CHROME_CRLF_CSV);
    check(ImportFormat::ChromeCsv, &both, titled());

    // Header names are matched regardless of case and order.
    let result = run(
        ImportFormat::ChromeCsv,
        b"\xef\xbb\xbfPASSWORD, UserName ,Name\r\npw,me,Site\r\n",
    );
    let data = login(find(&result, "Site"));
    assert_eq!(
        (data.username.as_str(), data.password.as_str()),
        ("me", "pw")
    );
}

#[test]
fn bitwarden_folders_become_folder_items() {
    let result = run(ImportFormat::BitwardenJson, BITWARDEN_JSON);
    let folders: Vec<&Item> = result
        .items
        .iter()
        .filter(|i| matches!(i.kind, ItemKind::Folder(_)))
        .collect();
    let mut names: Vec<&str> = folders.iter().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    // "Work/Clients" is Bitwarden's nesting; empty folders are kept.
    assert_eq!(names, ["Clients", "Empty folder", "Personal", "Work"]);

    let work = folders.iter().find(|f| f.name == "Work").unwrap();
    let clients = folders.iter().find(|f| f.name == "Clients").unwrap();
    assert!(matches!(&clients.kind, ItemKind::Folder(f) if f.parent_id == Some(work.id)));
    assert_eq!(find(&result, "Acme Intranet").folder_id, Some(clients.id));
    assert_eq!(find(&result, "GitHub").folder_id, None);
}

#[test]
fn bitwarden_card_identity_note_and_unknown_type() {
    let data = json!({
        "items": [
            { "type": 3, "name": "Visa", "notes": "blue", "card": {
                "cardholderName": "Zoe", "brand": "Visa", "number": "4111111111111111",
                "expMonth": "4", "expYear": "2031", "code": "123" } },
            { "type": 4, "name": "Me", "identity": {
                "title": "Mx", "firstName": "Zoe", "middleName": "Q", "lastName": "Martin",
                "email": "z@example.com", "phone": "0600", "address1": "1 rue",
                "city": "Paris", "postalCode": "75002", "country": "FR",
                "ssn": "SSN-SECRET", "company": "Acme" } },
            { "type": 2, "name": "Note", "notes": "text", "secureNote": { "type": 0 } },
            { "type": 5, "name": "Key", "notes": "ssh", "sshKey": { "privateKey": "PRIVATE" } }
        ]
    });
    let result = run(ImportFormat::BitwardenJson, data.to_string().as_bytes());

    let ItemKind::Card(card) = &find(&result, "Visa").kind else {
        panic!("card")
    };
    assert_eq!(
        [
            &card.holder,
            &card.brand,
            &card.number,
            &card.exp_month,
            &card.exp_year,
            &card.cvv
        ],
        ["Zoe", "Visa", "4111111111111111", "4", "2031", "123"]
    );
    assert_eq!(find(&result, "Visa").notes, "blue");

    let me = find(&result, "Me");
    let ItemKind::Identity(identity) = &me.kind else {
        panic!("identity")
    };
    assert_eq!(identity.first_name, "Zoe Q");
    assert_eq!(identity.last_name, "Martin");
    assert_eq!(identity.address, "1 rue\n75002 Paris\nFR");
    let ssn = me.custom_fields.iter().find(|f| f.name == "SSN").unwrap();
    assert!(ssn.hidden && ssn.value == "SSN-SECRET");
    assert!(me
        .custom_fields
        .iter()
        .any(|f| f.name == "Company" && !f.hidden));

    assert_eq!(find(&result, "Note").kind, ItemKind::SecureNote);
    assert_eq!(find(&result, "Key").kind, ItemKind::SecureNote);
    assert!(
        result.warnings.iter().any(|w| w.contains("type 5")),
        "{:?}",
        result.warnings
    );
    assert!(result.warnings.iter().all(|w| !w.contains("PRIVATE")));
}

#[test]
fn bitwarden_encrypted_or_invalid_json_is_an_import_error() {
    for data in [
        &br#"{"encrypted":true,"items":[]}"#[..],
        br#"{"items":"nope"}"#,
        br#"{"items":[],}"#,
        br#"[]"#,
        br#"{}"#,
        br#"{"items":[]} trailing"#,
    ] {
        let error = import(ImportFormat::BitwardenJson, data, NOW).unwrap_err();
        assert!(matches!(error, CoreError::Import(_)), "{error}");
    }
}

#[test]
fn json_errors_do_not_echo_values() {
    let error = import(
        ImportFormat::BitwardenJson,
        br#"{"items":"hunter2-secret"}"#,
        NOW,
    )
    .unwrap_err();
    assert!(!error.to_string().contains("hunter2"), "{error}");
}

#[test]
fn unknown_columns_produce_warning_not_error() {
    let result = run(
        ImportFormat::ChromeCsv,
        b"name,url,username,password,shoe size\nSite,https://x.test,me,s3cr3t-pw,44\n",
    );
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.warnings.len(), 1);
    assert!(
        result.warnings[0].contains("shoe size"),
        "{:?}",
        result.warnings
    );
    assert!(!result.warnings[0].contains("s3cr3t-pw"));

    let result = run(
        ImportFormat::BitwardenJson,
        br#"{"mystery":1,"items":[{"type":1,"name":"a","surprise":"s3cr3t-pw"}]}"#,
    );
    assert_eq!(result.items.len(), 1);
    let all = result.warnings.join("\n");
    assert!(all.contains("mystery") && all.contains("surprise"), "{all}");
    assert!(!all.contains("s3cr3t-pw"));
}

#[test]
fn rows_without_useful_fields_are_skipped() {
    let result = run(
        ImportFormat::ChromeCsv,
        b"name,url,username,password,note\n,,,,\nSite,,,,\n  ,,,,\n",
    );
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.warnings.len(), 2, "{:?}", result.warnings);
    assert!(result.warnings[0].contains("row 2"));
    assert!(result.warnings[1].contains("row 4"));
}

#[test]
fn a_row_that_is_not_utf8_is_skipped_with_a_warning() {
    let result = run(
        ImportFormat::ChromeCsv,
        b"name,password\nbad,\xff\xfe\ngood,pw\n",
    );
    assert_eq!(result.items.len(), 1);
    assert!(
        result.warnings[0].contains("row 2"),
        "{:?}",
        result.warnings
    );
}

#[test]
fn a_csv_without_any_known_column_is_an_error() {
    for data in [&b"a,b\n1,2\n"[..], b"", b"\xff\xfen\x00a\x00"] {
        let error = import(ImportFormat::ChromeCsv, data, NOW).unwrap_err();
        assert!(matches!(error, CoreError::Import(_)), "{error}");
    }
}

#[test]
fn keepass_nested_groups() {
    let result = run(ImportFormat::KeePassXml, KEEPASS_XML);
    let folders: Vec<&Item> = result
        .items
        .iter()
        .filter(|i| matches!(i.kind, ItemKind::Folder(_)))
        .collect();
    let names: Vec<&str> = folders.iter().map(|f| f.name.as_str()).collect();
    // The root group is the database itself and the recycle bin is left out.
    assert_eq!(names, ["Personal", "Work", "Clients"]);
    assert_eq!(
        folder_path(&result, find(&result, "Acme Intranet")),
        "Work/Clients"
    );
    // History entries and deleted entries are not items.
    assert_eq!(result.items.len(), 6);
    assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
    assert!(result.warnings[0].to_lowercase().contains("recycle bin"));
}

fn keepass(body: &str) -> Vec<u8> {
    format!("<KeePassFile><Root><Group><Name>Db</Name>{body}</Group></Root></KeePassFile>")
        .into_bytes()
}

fn keepass_error(data: &[u8]) -> String {
    match import(ImportFormat::KeePassXml, data, NOW) {
        Err(CoreError::Import(message)) => message,
        other => panic!("expected an import error, got {other:?}"),
    }
}

#[test]
fn keepass_rejects_doctype() {
    let bomb = br#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><KeePassFile><Root><Group><Name>&b;</Name></Group></Root></KeePassFile>"#;
    assert!(keepass_error(bomb).contains("DOCTYPE"));
    assert!(keepass_error(b"<!doctype KeePassFile><KeePassFile/>").contains("DOCTYPE"));
}

#[test]
fn keepass_limits_element_depth() {
    // `keepass` already nests three elements around the body.
    let nest = |n: usize| keepass(&("<a>".repeat(n) + &"</a>".repeat(n)));
    assert!(import(ImportFormat::KeePassXml, &nest(61), NOW).is_ok());
    assert!(keepass_error(&nest(62)).contains("deep"));
    let empty_too_deep = keepass(&("<a>".repeat(61) + "<b/>" + &"</a>".repeat(61)));
    assert!(keepass_error(&empty_too_deep).contains("deep"));
}

#[test]
fn keepass_malformed_xml_is_an_import_error() {
    for data in [
        &b"<KeePassFile><Root></KeePassFile>"[..],
        b"<KeePassFile><Root>",
        b"<KeePassFile",
        b"<pwlist/>",
        b"not xml",
        b"",
        b"\xff\xfe<\x00",
        b"<KeePassFile><Root><Group><Name>&nope;</Name></Group></Root></KeePassFile>",
    ] {
        keepass_error(data);
    }
}

#[test]
fn keepass_protected_values_are_not_imported_as_if_plain() {
    let data = keepass(
        "<Entry><String><Key>Title</Key><Value>T</Value></String>\
         <String><Key>Password</Key><Value Protected=\"True\">Q0lQSEVS</Value></String></Entry>",
    );
    let result = run(ImportFormat::KeePassXml, &data);
    assert_eq!(login(find(&result, "T")).password, "");
    assert!(
        result.warnings.iter().any(|w| w.contains("Password")),
        "{:?}",
        result.warnings
    );
    assert!(result.warnings.iter().all(|w| !w.contains("Q0lQSEVS")));
}

#[test]
fn oversized_input_is_rejected() {
    let data = vec![b'a'; 64 * 1024 * 1024 + 1];
    for format in ALL_FORMATS {
        assert!(matches!(
            import(format, &data, NOW),
            Err(CoreError::Malformed(_))
        ));
    }
    assert!(matches!(
        import_sanctum_v1(&data, "pw", NOW),
        Err(CoreError::Malformed(_))
    ));
}

#[test]
fn the_number_of_items_is_capped() {
    let mut data = b"name,password\n".to_vec();
    data.extend_from_slice("n,p\n".repeat(100_001).as_bytes());
    assert!(matches!(
        import(ImportFormat::ChromeCsv, &data, NOW),
        Err(CoreError::Malformed(_))
    ));
}

#[test]
fn the_number_of_warnings_is_capped() {
    let mut data = b"name,password\n".to_vec();
    data.extend_from_slice(",\n".repeat(5_000).as_bytes());
    let result = run(ImportFormat::ChromeCsv, &data);
    assert!(result.warnings.len() <= 101, "{}", result.warnings.len());
}

// ---------------------------------------------------------------------------
// Sanctum v1
// ---------------------------------------------------------------------------

fn v1_with(change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut export: Value = serde_json::from_slice(V1_EXPORT).unwrap();
    change(&mut export);
    export.to_string().into_bytes()
}

#[test]
fn sanctum_v1_roundtrip() {
    let result = import_sanctum_v1(V1_EXPORT, V1_PASSWORD, NOW).unwrap();
    assert_fresh(&result);
    assert_eq!(result.warnings, Vec::<String>::new());
    assert_eq!(result.items.len(), 4);

    let cafe = find(&result, CAFE);
    assert!(cafe.favorite);
    assert_eq!(cafe.notes, CAFE_NOTES);
    let data = login(cafe);
    assert_eq!(data.username, "zoë@exemple.fr");
    assert_eq!(data.password, CAFE_PASSWORD);
    assert_eq!(
        data.uris,
        [
            "https://cafe.example.fr/connexion",
            "https://cafe.example.fr/admin"
        ]
    );
    let fields: Vec<_> = cafe
        .custom_fields
        .iter()
        .map(|f| (f.name.as_str(), f.value.as_str(), f.hidden))
        .collect();
    assert_eq!(fields, [("PIN", "4242", true), ("Table", "7", false)]);

    let wifi = find(&result, "Wi-Fi");
    assert_eq!(wifi.kind, ItemKind::SecureNote);
    assert_eq!(wifi.notes, "SSID: maison\nClé: s3cr3t");

    let visa = find(&result, "Visa perso");
    let ItemKind::Card(card) = &visa.kind else {
        panic!("card")
    };
    assert_eq!(
        [
            &card.holder,
            &card.number,
            &card.exp_month,
            &card.exp_year,
            &card.cvv
        ],
        ["Zoë Martin", "4111 1111 1111 1111", "04", "2031", "123"]
    );
    assert_eq!(visa.notes, "bleue");

    let ItemKind::Identity(identity) = &find(&result, "Moi").kind else {
        panic!("identity")
    };
    assert_eq!(identity.first_name, "Zoë");
    assert_eq!(identity.last_name, "Martin");
    assert_eq!(identity.email, "zoe@exemple.fr");
    assert_eq!(identity.phone, "+33 6 00 00 00 00");
    assert_eq!(identity.address, "1 rue de la Paix\n75002 Paris\nFrance");
}

#[test]
fn sanctum_v1_wrong_password() {
    for password in ["correct horse v2", "", "Correct horse v1"] {
        assert_eq!(
            import_sanctum_v1(V1_EXPORT, password, NOW).unwrap_err(),
            CoreError::WrongPassword
        );
    }
}

#[test]
fn sanctum_v1_hostile_kdf_parameters_are_rejected() {
    for (field, value) in [
        ("memory", json!(262_145)),
        ("memory", json!(4_294_967_295_u64)),
        ("memory", json!(1)),
        ("memory", json!(-1)),
        ("memory", json!(1e30)),
        ("iterations", json!(13)),
        ("iterations", json!(0)),
        ("parallelism", json!(17)),
        ("parallelism", json!(0)),
        ("algorithm", json!("argon2i")),
        ("salt", json!("zz")),
        ("salt", json!("abcd")),
        ("salt", json!("a".repeat(1000))),
    ] {
        let data = v1_with(|e| e["kdfParams"][field] = value.clone());
        let error = import_sanctum_v1(&data, V1_PASSWORD, NOW).unwrap_err();
        assert!(
            matches!(error, CoreError::Malformed(_)),
            "{field}={value}: {error}"
        );
    }
}

#[test]
fn sanctum_v1_bad_structure() {
    for data in [
        b"{}".to_vec(),
        b"nonsense".to_vec(),
        v1_with(|e| e["version"] = json!(2)),
    ] {
        let error = import_sanctum_v1(&data, V1_PASSWORD, NOW).unwrap_err();
        assert!(matches!(error, CoreError::Import(_)), "{error}");
    }
    for key in [json!("!!!"), json!("AAAA")] {
        let data = v1_with(|e| e["protectedSymmetricKey"] = key.clone());
        let error = import_sanctum_v1(&data, V1_PASSWORD, NOW).unwrap_err();
        assert!(matches!(error, CoreError::Malformed(_)), "{error}");
    }
}

#[test]
fn sanctum_v1_damaged_items_are_skipped_with_a_warning() {
    let data = v1_with(|e| {
        let text = e["items"][0]["encrypted_data"].as_str().unwrap().to_owned();
        let flipped = if text.starts_with('A') { "B" } else { "A" };
        e["items"][0]["encrypted_data"] = json!(format!("{flipped}{}", &text[1..]));
        e["items"][1]["encrypted_data"] = json!("***");
    });
    let result = import_sanctum_v1(&data, V1_PASSWORD, NOW).unwrap();
    assert_eq!(result.items.len(), 2);
    assert_eq!(result.warnings.len(), 2, "{:?}", result.warnings);
    assert!(result.warnings[0].contains("item 1"));
    assert!(result.warnings[1].contains("item 2"));
}

// ---------------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------------

/// Bytes shaped enough like the inputs to reach past the first syntax check.
fn hostile_bytes() -> impl Strategy<Value = Vec<u8>> {
    let token = prop::sample::select(vec![
        "name",
        "url",
        "username",
        "password",
        "folder",
        "Group",
        "fields",
        "type",
        "login",
        ",",
        "\"",
        "\n",
        "\r",
        "/",
        ":",
        " ",
        "é",
        "\u{feff}",
        "{",
        "}",
        "[",
        "]",
        "1",
        "4",
        "\"items\"",
        "\"folders\"",
        "\"folderId\"",
        "null",
        "<",
        ">",
        "</",
        "/>",
        "KeePassFile",
        "Root",
        "Entry",
        "String",
        "Key",
        "Value",
        "Name",
        "Meta",
        "RecycleBinUUID",
        "UUID",
        "&",
        "amp;",
        "#x0;",
        "<!",
        "DOCTYPE",
        "<![CDATA[",
        "]]>",
        "<!--",
        "<?",
        "=",
    ]);
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..512),
        prop::collection::vec(token, 0..160).prop_map(|t| t.concat().into_bytes()),
    ]
}

proptest! {
    #[test]
    fn parsers_never_panic(data in hostile_bytes()) {
        for format in ALL_FORMATS {
            let _ = import(format, &data, NOW);
        }
        let _ = import_sanctum_v1(&data, "pw", NOW);
    }

    #[test]
    fn truncated_fixtures_never_panic(cut in any::<prop::sample::Index>(), noise in any::<u8>()) {
        for (format, fixture) in [
            (ImportFormat::BitwardenJson, BITWARDEN_JSON),
            (ImportFormat::BitwardenCsv, BITWARDEN_CSV),
            (ImportFormat::KeePassXml, KEEPASS_XML),
        ] {
            let mut data = fixture[..cut.index(fixture.len())].to_vec();
            data.push(noise);
            let _ = import(format, &data, NOW);
        }
    }
}
