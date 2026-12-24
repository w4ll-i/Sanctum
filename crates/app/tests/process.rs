//! Two processes on one vault.
//!
//! Apart from the other tests, which open vaults again at once: on Unix, a process
//! being started holds a copy of every open file for a moment, locks included, so
//! a vault just closed by another thread could still look in use.

mod common;

use std::path::Path;
use std::process::Command;

use common::*;
use sanctum_app::App;

const FOLDER_VARIABLE: &str = "SANCTUM_TEST_FOLDER";

/// Run by the next test, in another process.
#[test]
fn second_process() {
    if let Some(folder) = std::env::var_os(FOLDER_VARIABLE) {
        let error = App::open(Path::new(&folder)).err().expect("refused");
        assert_eq!(error.code(), "already_exists");
        assert!(error.message().contains("already running"));
    }
}

#[test]
fn a_second_process_is_told_so() {
    let run = |folder: &Path| {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "second_process"])
            .env(FOLDER_VARIABLE, folder)
            .output()
            .unwrap()
            .status
            .success()
    };
    let test = Test::new();
    assert!(run(test.folder.path()));
    // Also before there is a vault.
    let empty = tempfile::tempdir().unwrap();
    let app = open(empty.path(), &test.time);
    assert!(run(empty.path()));
    // And no longer once the first is closed.
    drop(app);
    assert!(!run(empty.path()));
}
