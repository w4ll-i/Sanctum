//! Copies secrets to the clipboard, and takes them back.
//!
//! On Windows the text is marked so that the clipboard history and the cloud
//! clipboard ignore it.

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// The text Sanctum put on the clipboard, until it is cleared.
#[derive(Default)]
pub struct Clipboard {
    held: Option<Held>,
}

struct Held {
    text: Zeroizing<String>,
    /// `None`: only cleared at lock and exit.
    until: Option<Instant>,
}

impl Clipboard {
    /// Copies `text`, to be cleared after `seconds` (0: never).
    pub fn copy(&mut self, text: Zeroizing<String>, seconds: u32) -> Result<(), arboard::Error> {
        let mut clipboard = arboard::Clipboard::new()?;
        let set = clipboard.set();
        #[cfg(windows)]
        let set = arboard::SetExtWindows::exclude_from_monitoring(set);
        set.text(text.as_str())?;
        let until = (seconds > 0).then(|| Instant::now() + Duration::from_secs(seconds.into()));
        self.held = Some(Held { text, until });
        Ok(())
    }

    /// Clears the clipboard if its time has come. Called every second.
    pub fn tick(&mut self) {
        let due = |h: &Held| h.until.is_some_and(|t| Instant::now() >= t);
        if self.held.as_ref().is_some_and(due) {
            self.clear();
        }
    }

    /// Clears the clipboard now, unless something else was copied since. If
    /// another program holds the clipboard, the next tick tries again.
    pub fn clear(&mut self) {
        let Some(held) = &mut self.held else { return };
        let done = (|| {
            let mut clipboard = arboard::Clipboard::new()?;
            match clipboard.get_text().map(Zeroizing::new) {
                Ok(now) if *now == *held.text => clipboard.clear(),
                Ok(_) | Err(arboard::Error::ContentNotAvailable) => Ok(()),
                Err(e) => Err(e),
            }
        })();
        if done.is_ok() {
            self.held = None;
        } else {
            held.until = Some(Instant::now());
        }
    }

    /// There is no next tick: tries for half a second.
    pub fn clear_before_exit(&mut self) {
        for _ in 0..10 {
            self.clear();
            if self.held.is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
