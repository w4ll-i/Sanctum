//! The one error type of the crate.

use std::borrow::Cow;
use std::fmt;

use sanctum_core::CoreError;
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

type Text = Cow<'static, str>;

/// Every failure, serialized as `{ "code", "message" }`.
///
/// Messages are plain English and hold no secret, name or path. The shell makes
/// [`AppError::Network`] and some [`AppError::Io`] itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppError {
    /// A wrong password or recovery code, or a file that needs a password.
    WrongPassword(Text),
    /// The vault is locked, or was locked while the operation ran.
    Locked,
    NotFound(Text),
    /// The input is not acceptable; nothing was changed.
    Invalid(Text),
    /// The file to import cannot be read.
    Import(Text),
    /// The disk or the vault file.
    Io(Text),
    Network(Text),
    AlreadyExists(Text),
    /// Made by a newer version, disabled, or not possible in this version.
    Unsupported(Text),
    Internal(Text),
}

impl AppError {
    /// The `code` of the contract.
    pub fn code(&self) -> &'static str {
        match self {
            Self::WrongPassword(_) => "wrong_password",
            Self::Locked => "locked",
            Self::NotFound(_) => "not_found",
            Self::Invalid(_) => "invalid",
            Self::Import(_) => "import",
            Self::Io(_) => "io",
            Self::Network(_) => "network",
            Self::AlreadyExists(_) => "already_exists",
            Self::Unsupported(_) => "unsupported",
            Self::Internal(_) => "internal",
        }
    }

    /// The `message` of the contract.
    pub fn message(&self) -> &str {
        match self {
            Self::Locked => "The vault is locked.",
            Self::WrongPassword(text)
            | Self::NotFound(text)
            | Self::Invalid(text)
            | Self::Import(text)
            | Self::Io(text)
            | Self::Network(text)
            | Self::AlreadyExists(text)
            | Self::Unsupported(text)
            | Self::Internal(text) => text,
        }
    }

    pub(crate) fn wrong_password() -> Self {
        Self::WrongPassword("Wrong password.".into())
    }

    pub(crate) fn no_item() -> Self {
        Self::NotFound("This item no longer exists.".into())
    }

    pub(crate) fn damaged() -> Self {
        Self::Io("The vault file is damaged.".into())
    }

    /// For the content of a file to import.
    pub(crate) fn from_import(error: CoreError) -> Self {
        match error {
            CoreError::WrongPassword => Self::wrong_password(),
            CoreError::Import(text) | CoreError::Malformed(text) => Self::Import(text.into()),
            other => Self::Import(other.to_string().into()),
        }
    }

    /// For what the user typed or chose.
    pub(crate) fn from_input(error: CoreError) -> Self {
        match error {
            CoreError::Malformed(text) => Self::Invalid(text.into()),
            other => other.into(),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for AppError {}

impl Serialize for AppError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = serializer.serialize_struct("AppError", 2)?;
        out.serialize_field("code", self.code())?;
        out.serialize_field("message", self.message())?;
        out.end()
    }
}

/// For the account and the stored records.
impl From<CoreError> for AppError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::WrongPassword => Self::wrong_password(),
            // Messages of the core hold no secret. Lack of memory is one of them.
            other => Self::Internal(other.to_string().into()),
        }
    }
}

impl From<rusqlite::Error> for AppError {
    fn from(error: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode;
        // The text of SQLite can name the file: only its number is kept.
        let Some(sqlite) = error.sqlite_error() else {
            return Self::damaged();
        };
        match sqlite.code {
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => Self::damaged(),
            ErrorCode::DiskFull => {
                Self::Io("The disk is full. Nothing was changed in the vault.".into())
            }
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => {
                Self::Io("Another program is using the vault file.".into())
            }
            ErrorCode::ReadOnly | ErrorCode::PermissionDenied => {
                Self::Io("The vault file is read-only.".into())
            }
            _ => Self::Io(
                format!(
                    "The vault file could not be read or written (SQLite error {}).",
                    sqlite.extended_code
                )
                .into(),
            ),
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(error: std::io::Error) -> Self {
        // `kind`, not the text: it can name a path.
        Self::Io(format!("The vault folder could not be used ({:?}).", error.kind()).into())
    }
}
