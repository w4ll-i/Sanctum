use std::collections::HashSet;

use proptest::prelude::*;
use sanctum_core::import::{import, import_sanctum_v1, ImportFormat, ImportResult};
use sanctum_core::sync::hlc::Hlc;
use sanctum_core::vault::{encrypt_item, Item, ItemKind, LoginData, MAX_ITEM_PLAINTEXT_BYTES};
use sanctum_core::{CoreError, SecretKey32};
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
const KEEPASS1_CSV: &[u8] = include_bytes!("fixtures/import/keepass1.csv");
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
        .find(|i| i.name == name && !matches!(i.kind, ItemKind::Folder))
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
        assert_eq!(
            folder.kind,
            ItemKind::Folder,
            "folder_id points at a non-folder"
        );
        names.push(folder.name.clone());
        next = folder.folder_id;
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
        (ImportFormat::ChromeCsv, CHROME_CSV),
        (ImportFormat::FirefoxCsv, FIREFOX_CSV),
        (ImportFormat::OnePasswordCsv, ONEPASSWORD_CSV),
        (ImportFormat::KeePassCsv, KEEPASS_CSV),
    ] {
        let warnings = run(format, data).warnings;
        // The 1Password fixture has one tagged row, kept as a custom field.
        assert_eq!(warnings, Vec::<String>::new(), "{format:?}");
    }
    // Bitwarden's CSV does not say which custom fields are hidden.
    let warnings = run(ImportFormat::BitwardenCsv, BITWARDEN_CSV).warnings;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("hidden") && warnings[0].contains("count: 1"));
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
        .filter(|i| matches!(i.kind, ItemKind::Folder))
        .collect();
    let mut names: Vec<&str> = folders.iter().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    // "Work/Clients" is Bitwarden's nesting; empty folders are kept.
    assert_eq!(names, ["Clients", "Empty folder", "Personal", "Work"]);

    let work = folders.iter().find(|f| f.name == "Work").unwrap();
    let clients = folders.iter().find(|f| f.name == "Clients").unwrap();
    assert_eq!(clients.folder_id, Some(work.id));
    assert_eq!(work.folder_id, None);
    assert_eq!(find(&result, "Acme Intranet").folder_id, Some(clients.id));
    assert_eq!(find(&result, "GitHub").folder_id, None);
}

/// Every item can be saved, and every `folder_id` leads to a folder of the import.
fn assert_can_be_saved(result: &ImportResult) {
    let key = SecretKey32::random();
    let hlc = Hlc {
        wall_ms: 1,
        counter: 0,
        device: sanctum_core::identity::DeviceId([1; 16]),
    };
    for item in &result.items {
        encrypt_item(&key, item, hlc, None, &[]).expect("an item that can be saved");
        folder_path(result, item);
    }
}

fn skipped_as_too_large(result: &ImportResult) -> usize {
    let warning = "items over 16 MiB not imported (count: ";
    result
        .warnings
        .iter()
        .find_map(|w| w.strip_prefix(warning)?.strip_suffix(')')?.parse().ok())
        .unwrap_or(0)
}

#[test]
fn an_item_too_large_to_be_saved_is_skipped_with_a_warning() {
    let note = |name: &str, notes: String| json!({ "type": 2, "name": name, "notes": notes });
    let data = json!({ "items": [
        note("small", "s".into()),
        note("large", "x".repeat(MAX_ITEM_PLAINTEXT_BYTES)),
        // Under the limit as text, over it once a quote is written as two bytes.
        note("quotes", "\"".repeat(MAX_ITEM_PLAINTEXT_BYTES / 2)),
        note("almost", "x".repeat(MAX_ITEM_PLAINTEXT_BYTES - 1024)),
    ] });
    let result = run(ImportFormat::BitwardenJson, data.to_string().as_bytes());
    let names: Vec<&str> = result.items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["small", "almost"]);
    assert_eq!(skipped_as_too_large(&result), 2, "{:?}", result.warnings);
    assert_can_be_saved(&result);

    // Nothing left: both warnings.
    let data = json!({ "items": [note("large", "x".repeat(MAX_ITEM_PLAINTEXT_BYTES))] });
    let result = run(ImportFormat::BitwardenJson, data.to_string().as_bytes());
    assert!(result.items.is_empty());
    assert_eq!(skipped_as_too_large(&result), 1);
    assert!(result.warnings.iter().any(|w| w == "no items found"));
}

#[test]
fn what_a_skipped_folder_holds_moves_to_its_parent() {
    // KeePass groups have notes, so a folder too can be too large. Two of them, nested.
    let notes = "x".repeat(MAX_ITEM_PLAINTEXT_BYTES);
    let entry = |title: &str| {
        format!("<Entry><String><Key>Title</Key><Value>{title}</Value></String></Entry>")
    };
    let xml = format!(
        "<KeePassFile><Root><Group><Name>root</Name>\
           <Group><Name>Work</Name>\
             <Group><Name>Big</Name><Notes>{notes}</Notes>{}\
               <Group><Name>Bigger</Name><Notes>{notes}</Notes>{}\
                 <Group><Name>Kept</Name>{}</Group>\
               </Group>\
             </Group>\
           </Group>\
         </Group></Root></KeePassFile>",
        entry("one"),
        entry("two"),
        entry("three")
    );
    let result = run(ImportFormat::KeePassXml, xml.as_bytes());
    assert_eq!(skipped_as_too_large(&result), 2, "{:?}", result.warnings);
    assert_eq!(folder_path(&result, find(&result, "one")), "Work");
    assert_eq!(folder_path(&result, find(&result, "two")), "Work");
    assert_eq!(folder_path(&result, find(&result, "three")), "Work/Kept");
    assert_can_be_saved(&result);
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
            { "type": 5, "name": "Key", "notes": "ssh", "sshKey": {
                "privateKey": "PRIVATE", "publicKey": "PUBLIC", "keyFingerprint": "FP" } },
            { "type": 9, "name": "Bank", "notes": "n", "bankAccount": { "iban": "IBAN-SECRET" } }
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
    let key = find(&result, "Key");
    assert_eq!(
        fields(key),
        [
            ("SSH private key", "PRIVATE", true),
            ("SSH public key", "PUBLIC", true),
            ("SSH key fingerprint", "FP", true)
        ]
    );
    assert_eq!(find(&result, "Bank").kind, ItemKind::SecureNote);
    assert_warns(&result, "type 9", 0);
    assert_warns(&result, "bankAccount", 1);
    assert_no_secret(&result, &["PRIVATE", "IBAN-SECRET"]);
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
        .filter(|i| matches!(i.kind, ItemKind::Folder))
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
    assert_eq!(result.warnings.len(), 2, "{:?}", result.warnings);
    assert_warns(&result, "recycle bin", 1);
    assert_warns(&result, "older versions", 1);
    assert_eq!(
        history(find(&result, "GitHub")),
        [("old-password", 1_709_294_400_000)]
    );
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
// Nothing is lost or altered silently
// ---------------------------------------------------------------------------

/// A warning containing `text`, with that count (0: the warning is not counted).
fn assert_warns(result: &ImportResult, text: &str, count: usize) {
    let suffix = format!("(count: {count})");
    assert!(
        result
            .warnings
            .iter()
            .any(|w| w.contains(text) && (count == 0 || w.ends_with(&suffix))),
        "no warning {text:?} x{count} in {:?}",
        result.warnings
    );
}

fn assert_no_secret(result: &ImportResult, secrets: &[&str]) {
    for warning in &result.warnings {
        assert!(secrets.iter().all(|s| !warning.contains(s)), "{warning}");
    }
}

fn fields(item: &Item) -> Vec<(&str, &str, bool)> {
    item.custom_fields
        .iter()
        .map(|f| (f.name.as_str(), f.value.as_str(), f.hidden))
        .collect()
}

fn history(item: &Item) -> Vec<(&str, u64)> {
    item.password_history
        .iter()
        .map(|h| (h.password.as_str(), h.changed_ms))
        .collect()
}

fn run_str(format: ImportFormat, data: &str) -> ImportResult {
    run(format, data.as_bytes())
}

#[test]
fn keepass_1_csv_uses_backslash_escapes() {
    let result = run(ImportFormat::KeePassCsv, KEEPASS1_CSV);
    assert_eq!(result.warnings, Vec::<String>::new());
    let quotes = find(&result, "Quotes");
    assert_eq!(login(quotes).password, "pa\"ss\\word");
    assert_eq!(login(quotes).uris, ["https://one.example"]);
    assert_eq!(quotes.notes, "say \"hi\"\nand \\ bye");
    assert_eq!(login(find(&result, "Trailing")).password, "ends\"");
    assert_eq!(login(find(&result, "Plain, comma")).password, "x\",y");
}

#[test]
fn keepassxc_root_group_is_not_a_folder() {
    let result = run(ImportFormat::KeePassCsv, KEEPASS_CSV);
    assert_eq!(find(&result, "GitHub").folder_id, None);
    assert!(result.items.iter().all(|i| i.name != "Root"));
}

#[test]
fn bitwarden_password_history_is_kept() {
    let result = run_str(
        ImportFormat::BitwardenJson,
        r#"{"items":[{"type":1,"name":"a","login":{"password":"new"},"passwordHistory":[
            {"password":"newer-old","lastUsedDate":"2024-03-01T12:00:00.000Z"},
            {"password":"older","lastUsedDate":"2023-01-01T00:00:00.000Z"},
            {"password":"undated"}]}]}"#,
    );
    assert_eq!(
        history(find(&result, "a")),
        [
            ("undated", 0),
            ("older", 1_672_531_200_000),
            ("newer-old", 1_709_294_400_000)
        ]
    );
    assert_warns(&result, "without a readable date", 1);
    assert_no_secret(&result, &["undated", "older"]);
}

#[test]
fn keepass_history_dates_each_password_by_its_replacement() {
    let version = |password: &str, year: u32| {
        format!(
            "<Times><LastModificationTime>{year}-01-01T00:00:00Z</LastModificationTime></Times>\
             <String><Key>Password</Key><Value>{password}</Value></String>"
        )
    };
    let data = keepass(&format!(
        "<Entry>{}<History><Entry>{}</Entry><Entry>{}</Entry><Entry>{}</Entry></History></Entry>",
        version("third", 2024),
        version("first", 2020),
        version("second", 2021),
        version("second", 2022),
    ));
    let result = run(ImportFormat::KeePassXml, &data);
    let item = &result.items[0];
    assert_eq!(login(item).password, "third");
    // 2021-01-01 and 2024-01-01.
    assert_eq!(
        history(item),
        [("first", 1_609_459_200_000), ("second", 1_704_067_200_000)]
    );
}

#[test]
fn csv_duplicate_and_alias_columns_are_not_dropped() {
    let result = run_str(
        ImportFormat::OnePasswordCsv,
        "title,url,website,username,password,notes,notesPlain,password\n\
         T,https://a.example,https://b.example,u,p,n,lost-note,lost-password\n\
         U,,https://c.example,u,p,,,\n",
    );
    assert_eq!(
        login(find(&result, "T")).uris,
        ["https://a.example", "https://b.example"]
    );
    assert_eq!(login(find(&result, "U")).uris, ["https://c.example"]);
    assert_warns(&result, "\"notesplain\"", 1);
    assert_warns(&result, "\"password\"", 1);
    assert_no_secret(&result, &["lost-note", "lost-password"]);
}

#[test]
fn onepassword_tags_archived_and_ambiguous_quotes() {
    let result = run_str(
        ImportFormat::OnePasswordCsv,
        "Title,Website,Username,Password,One-time password,Favorite status,Archived status,Tags,Notes\n\
         T,https://a.example,u,p,,true,true,\"bank,pro\",\"a \\\"\"b\"\n",
    );
    let item = find(&result, "T");
    assert!(item.favorite);
    assert_eq!(fields(item), [("Tags", "bank,pro", false)]);
    assert_eq!(item.notes, "a \\\"b");
    assert_warns(&result, "archived", 1);
    assert_warns(&result, "backslash before a quote", 1);
}

#[test]
fn keepass_tags_override_url_and_group_notes_are_kept() {
    let data = keepass(
        "<Notes>root note</Notes><Group><Name/><Notes>group note</Notes></Group>\
         <Entry><Tags>bank;pro</Tags><OverrideURL>cmd://x</OverrideURL>\
         <AutoType><Association/></AutoType>\
         <String><Key>Title</Key><Value>e</Value></String>\
         <String><Key>Password</Key><Value>one</Value></String>\
         <String><Key>Password</Key><Value>two</Value></String></Entry>",
    );
    let result = run(ImportFormat::KeePassXml, &data);
    let group = result
        .items
        .iter()
        .find(|i| matches!(i.kind, ItemKind::Folder))
        .unwrap();
    assert_eq!(
        (group.name.as_str(), group.notes.as_str()),
        ("Unnamed group", "group note")
    );
    assert_eq!(
        fields(find(&result, "e")),
        [
            ("Password", "two", true),
            ("Tags", "bank;pro", false),
            ("Override URL", "cmd://x", false)
        ]
    );
    assert_warns(&result, "root group", 1);
    assert_warns(&result, "auto-type", 1);
}

#[test]
fn wrong_typed_json_values_are_reported() {
    let result = run_str(
        ImportFormat::BitwardenJson,
        r#"{"folders":[7],"items":[5,{"type":1,"name":"a","notes":{"secret":"X1"},
            "fields":["X2"],"login":{"uris":"X3","username":["X4"],"password":"p"}}]}"#,
    );
    assert_eq!(result.items.len(), 1);
    assert_warns(&result, "unexpected type", 6);
    assert_no_secret(&result, &["X1", "X2", "X3", "X4"]);
}

#[test]
fn bitwarden_flags_and_unused_data_are_reported() {
    let result = run_str(
        ImportFormat::BitwardenJson,
        r#"{"items":[{"type":2,"name":"a","reprompt":1,"collectionIds":["c"],
            "deletedDate":"2024-01-01T00:00:00Z","login":{"password":"X1"},
            "fields":[{"name":"l","type":3,"linkedId":100}]},
            {"type":1,"name":"b","login":{"uris":[{"uri":"https://a","match":1}]}}]}"#,
    );
    for text in [
        "re-prompt",
        "collections",
        "trash",
        "do not fit",
        "link",
        "matching rules",
    ] {
        assert_warns(&result, text, 1);
    }
    assert_no_secret(&result, &["X1"]);
}

#[test]
fn bitwarden_csv_urls_and_custom_fields() {
    let result = run_str(
        ImportFormat::BitwardenCsv,
        "name,login_uri,fields\nx,\"a.com,b.com\",\"k: l1\nhttps://z\"\n\
         y,\"https://a.com,https://b.com/?q=1,2\",\n",
    );
    assert_eq!(login(find(&result, "x")).uris, ["a.com,b.com"]);
    assert_eq!(fields(find(&result, "x")), [("k", "l1\nhttps://z", true)]);
    assert_eq!(
        login(find(&result, "y")).uris,
        ["https://a.com", "https://b.com/?q=1,2"]
    );
    assert_warns(&result, "comma", 2);
    assert_warns(&result, "hidden", 1);
}

#[test]
fn an_unterminated_quote_is_an_error() {
    for (format, data) in [
        (ImportFormat::ChromeCsv, "name,password\nA,\"oops\nB,p2\n"),
        (ImportFormat::ChromeCsv, "name,\"password\nA,p\n"),
        (
            ImportFormat::KeePassCsv,
            "Account,Login Name,Password,Web Site,Comments\nA,u,\"x\\\"\n",
        ),
    ] {
        let error = import(format, data.as_bytes(), NOW).unwrap_err();
        assert!(matches!(error, CoreError::Import(_)), "{data:?}: {error}");
    }
}

#[test]
fn nested_work_is_bounded() {
    let too_big = |format, data: String| {
        let outcome = import(format, data.as_bytes(), NOW);
        assert!(
            matches!(outcome, Err(CoreError::Malformed(_))),
            "{:?}",
            outcome.map(|r| r.warnings)
        );
    };
    let list = |element: &str, n: usize| vec![element; n].join(",");
    let item = |body: String| format!("{{\"items\":[{{\"type\":1,{body}}}]}}");

    too_big(
        ImportFormat::BitwardenJson,
        item(format!("\"fields\":[{}]", list("{}", 257))),
    );
    too_big(
        ImportFormat::BitwardenJson,
        item(format!("\"login\":{{\"uris\":[{}]}}", list("{}", 257))),
    );
    too_big(
        ImportFormat::BitwardenJson,
        item(format!("\"passwordHistory\":[{}]", list("{}", 257))),
    );
    // The node budget, across items.
    let fields = format!("{{\"fields\":[{}]}}", list("{\"name\":1,\"value\":1}", 256));
    too_big(
        ImportFormat::BitwardenJson,
        format!("{{\"items\":[{}]}}", list(&fields, 6_000)),
    );

    let columns = ",x".repeat(256);
    too_big(ImportFormat::ChromeCsv, format!("name{columns}\n"));
    too_big(ImportFormat::ChromeCsv, format!("name\na{columns}\n"));
    too_big(
        ImportFormat::BitwardenCsv,
        format!("name,login_uri\na,\"{}\"\n", "u\n".repeat(257)),
    );
    too_big(
        ImportFormat::BitwardenCsv,
        format!("name,fields\na,\"{}\"\n", "k: v\n".repeat(257)),
    );
    let strings: String = (0..257)
        .map(|i| format!("<String><Key>k{i}</Key><Value>v</Value></String>"))
        .collect();
    too_big(
        ImportFormat::KeePassXml,
        String::from_utf8(keepass(&format!("<Entry>{strings}</Entry>"))).unwrap(),
    );
}

#[test]
fn unknown_json_values_are_not_retained_and_names_are_capped() {
    let unknown: Vec<String> = (0..1_000).map(|i| format!("\"k{i}\":1")).collect();
    let data = format!(
        "{{\"big\":[{}],\"items\":[{{\"type\":2,\"name\":\"a\",{}}}]}}",
        vec!["[]"; 100_000].join(","),
        unknown.join(",")
    );
    let result = run_str(ImportFormat::BitwardenJson, &data);
    assert!(result.warnings.len() <= 102, "{}", result.warnings.len());
    assert_warns(&result, "(others)", 901);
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
fn sanctum_v1_applies_neither_the_v2_floor_nor_nfc() {
    use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    // Far below the v2 floor, the shortest salt, and a password that NFC would change.
    let kdf = json!({
        "algorithm": "argon2id", "iterations": 1, "memory": 8, "parallelism": 1,
        "salt": "ab".repeat(16),
    });
    let (decomposed, composed) = ("cafe\u{301}", "caf\u{e9}");
    let iv = [7u8; 12];
    let mut protected = vec![9u8; 32];
    Aes256Gcm::new(&v1_vault_key(decomposed, &kdf).into())
        .encrypt_in_place(&iv.into(), &[], &mut protected)
        .unwrap();
    let export = json!({
        "version": 1,
        "kdfParams": kdf,
        "protectedSymmetricKey": STANDARD.encode([&iv[..], &protected].concat()),
        "items": [],
    })
    .to_string();

    let import = |password| import_sanctum_v1(export.as_bytes(), password, NOW);
    assert!(import(decomposed).unwrap().items.is_empty());
    assert_eq!(import(composed).unwrap_err(), CoreError::WrongPassword);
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
            (ImportFormat::KeePassCsv, KEEPASS1_CSV),
        ] {
            let mut data = fixture[..cut.index(fixture.len())].to_vec();
            data.push(noise);
            let _ = import(format, &data, NOW);
        }
    }
}

// ---------------------------------------------------------------------------
// Cap bypasses
// ---------------------------------------------------------------------------

#[test]
fn a_wide_header_after_blank_lines_or_boms_is_rejected() {
    let wide = ",x".repeat(256);
    for lead in [
        "\n",
        "\r\n",
        "\n\n\r\n\n",
        "\u{feff}\n",
        "\u{feff}\u{feff}\r\n",
    ] {
        let data = format!("{lead}name{wide}\n");
        let outcome = import(ImportFormat::ChromeCsv, data.as_bytes(), NOW);
        assert!(matches!(outcome, Err(CoreError::Malformed(_))), "{lead:?}");
    }
    let result = run_str(
        ImportFormat::ChromeCsv,
        "\u{feff}\r\n\nname,password\nA,p\n",
    );
    assert_eq!(login(find(&result, "A")).password, "p");
}

fn assert_malformed(format: ImportFormat, data: &[u8]) {
    let outcome = import(format, data, NOW);
    assert!(
        matches!(outcome, Err(CoreError::Malformed(_))),
        "{:?}",
        outcome.map(|r| (r.items.len(), r.warnings))
    );
}

#[test]
fn repeated_keepass_elements_are_capped() {
    for element in ["Tags", "OverrideURL"] {
        let many = format!("<{element}>v</{element}>").repeat(257);
        assert_malformed(
            ImportFormat::KeePassXml,
            &keepass(&format!("<Entry>{many}</Entry>")),
        );
    }
    let tags = "<Tags>v</Tags>".repeat(257);
    assert_malformed(
        ImportFormat::KeePassXml,
        &keepass(&format!("<Group>{tags}</Group>")),
    );
    // The import-wide total counts them too.
    let group = format!("<Group>{}</Group>", "<Tags>v</Tags>".repeat(256));
    assert_malformed(ImportFormat::KeePassXml, &keepass(&group.repeat(2_000)));

    // Below the caps, every occurrence is kept.
    let result = run(
        ImportFormat::KeePassXml,
        &keepass("<Entry><Tags>a</Tags><Tags>b</Tags></Entry>"),
    );
    assert_eq!(
        fields(&result.items[0]),
        [("Tags", "a", false), ("Tags", "b", false)]
    );
}

/// The key that wraps a v1 symmetric key, derived here with the parameters of `kdf`.
fn v1_vault_key(password: &str, kdf: &Value) -> [u8; 32] {
    use argon2::{Algorithm, Argon2, Params, Version};

    let number = |name: &str| u32::try_from(kdf[name].as_u64().unwrap()).unwrap();
    let salt_hex = kdf["salt"].as_str().unwrap();
    let salt: Vec<u8> = (0..salt_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&salt_hex[i..i + 2], 16).unwrap())
        .collect();
    let params = Params::new(
        number("memory"),
        number("iterations"),
        number("parallelism"),
        Some(32),
    )
    .unwrap();
    let mut master = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, &mut master)
        .unwrap();
    let mut vault_key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"sanctum-v1-vault-key"), &master)
        .expand(b"vault", &mut vault_key)
        .unwrap();
    vault_key
}

/// The fixture's key material with these plaintexts, sealed with its own key.
fn v1_export_with_items(plaintexts: &[String]) -> Vec<u8> {
    use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let mut export: Value = serde_json::from_slice(V1_EXPORT).unwrap();
    let vault_key = v1_vault_key(V1_PASSWORD, &export["kdfParams"]);
    let protected = STANDARD
        .decode(export["protectedSymmetricKey"].as_str().unwrap())
        .unwrap();
    let (iv, rest) = protected.split_at(12);
    let mut key = rest.to_vec();
    Aes256Gcm::new(&vault_key.into())
        .decrypt_in_place(&<[u8; 12]>::try_from(iv).unwrap().into(), &[], &mut key)
        .unwrap();
    let cipher = Aes256Gcm::new(&<[u8; 32]>::try_from(&key[..]).unwrap().into());

    let rows: Vec<Value> = plaintexts
        .iter()
        .map(|plaintext| {
            // A fixed IV is fine for a throwaway test vector.
            let iv = [7u8; 12];
            let mut sealed = plaintext.as_bytes().to_vec();
            cipher
                .encrypt_in_place(&iv.into(), &[], &mut sealed)
                .unwrap();
            let blob = [&iv[..], &sealed].concat();
            json!({ "type": "note", "encrypted_data": STANDARD.encode(blob) })
        })
        .collect();
    export["items"] = Value::Array(rows);
    export.to_string().into_bytes()
}

#[test]
fn unknown_names_are_capped_across_v1_items() {
    // Each row is its own JSON document with its own unknown names.
    let export = v1_export_with_items(
        &(0..3)
            .map(|item| {
                let keys: Vec<String> = (0..60).map(|k| format!("\"u{item}_{k}\":1")).collect();
                format!("{{\"type\":\"note\",\"name\":\"n\",{}}}", keys.join(","))
            })
            .collect::<Vec<_>>(),
    );
    let result = import_sanctum_v1(&export, V1_PASSWORD, NOW).unwrap();
    let unknown = result
        .warnings
        .iter()
        .filter(|w| w.contains("unknown field"))
        .count();
    assert_eq!(unknown, 101, "{:?}", result.warnings);
    assert_warns(&result, "(others)", 80);
}

fn keepass_versions(passwords: &[String]) -> Vec<u8> {
    let version =
        |password: &str| format!("<String><Key>Password</Key><Value>{password}</Value></String>");
    let history: String = passwords
        .iter()
        .map(|p| format!("<Entry>{}</Entry>", version(p)))
        .collect();
    keepass(&format!(
        "<Entry>{}<History>{history}</History></Entry>",
        version("current")
    ))
}

#[test]
fn unchanged_versions_do_not_count_towards_the_history_cap() {
    let mut passwords = vec!["same".to_owned(); 300];
    passwords.push("other".to_owned());
    let result = run(ImportFormat::KeePassXml, &keepass_versions(&passwords));
    let kept: Vec<&str> = history(&result.items[0]).iter().map(|h| h.0).collect();
    assert_eq!(kept, ["same", "other"]);
    assert!(result.warnings.iter().all(|w| !w.contains("left out")));
}

#[test]
fn a_long_history_keeps_the_most_recent_passwords() {
    let passwords: Vec<String> = (0..300).map(|i| format!("old{i:03}")).collect();
    let result = run(ImportFormat::KeePassXml, &keepass_versions(&passwords));
    let kept = history(&result.items[0]);
    assert_eq!(kept.len(), 256);
    assert_eq!((kept[0].0, kept[255].0), ("old044", "old299"));
    assert_warns(&result, "left out", 44);
    assert_warns(&result, "without a readable date", 256);
    assert_no_secret(&result, &["old0"]);
}

#[test]
fn keepass_expiry_dates_are_reported() {
    let entry = |expires: &str| {
        format!(
            "<Entry><Times><Expires>{expires}</Expires></Times>\
             <String><Key>Title</Key><Value>e</Value></String>\
             <History><Entry><Times><Expires>True</Expires></Times></Entry></History></Entry>"
        )
    };
    let data = keepass(&[entry("True"), entry("False"), entry("true")].concat());
    assert_warns(&run(ImportFormat::KeePassXml, &data), "expiry", 2);
}

#[test]
fn an_empty_unknown_column_is_not_reported() {
    let result = run_str(ImportFormat::ChromeCsv, "name,password,shoe size\nA,p,\n");
    assert_eq!(result.warnings, Vec::<String>::new());
}

#[test]
fn old_keepassxc_header_strips_a_shared_root_only() {
    let header = "Group,Title,Username,Password,URL,Notes\n";
    let paths = |rows: &str| {
        let result = run_str(ImportFormat::KeePassCsv, &format!("{header}{rows}"));
        ["a", "b", "c"].map(|name| folder_path(&result, find(&result, name)))
    };
    assert_eq!(
        paths("Root,a,,p,,\nRoot/Web,b,,p,,\n,c,,p,,\n"),
        ["", "Web", ""]
    );
    assert_eq!(
        paths("Mail,a,,p,,\nWeb/Sub,b,,p,,\n,c,,p,,\n"),
        ["Mail", "Web/Sub", ""]
    );
}
